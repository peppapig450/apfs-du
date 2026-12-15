#include <fcntl.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vnode.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <expected>
#include <format>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/byte_cursor.hpp"
#include "core/unique_fd.hpp"
#include "phase0/attr_decoder.hpp"
#include "phase0/guard_policy.hpp"

namespace {

using apfsdu::ByteCursor;
using apfsdu::UniqueFd;
using apfsdu::phase0::decode_attr_record;
using apfsdu::phase0::DecodedAttrRecord;
using apfsdu::phase0::DecodeFailure;
using apfsdu::phase0::DecodeOptions;

constexpr std::size_t kAttrBufSize = 65536;

std::string errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

// ============================================================================
// Query helpers using tools/phase0/attr_decoder.hpp
// ============================================================================

std::expected<DecodedAttrRecord, std::string>
query_single(const char* path, struct attrlist req, bool pack_inval) {
    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    uint64_t opts = FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW | FSOPT_REPORT_FULLSIZE;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    errno = 0;
    if (::getattrlist(path, &req, buf.data(), buf.size(), opts) != 0) {
        const int err = errno;
        return std::unexpected(
            std::format("getattrlist({}) failed: errno={} ({})", path, err, errno_message(err))
        );
    }

    ByteCursor cur(std::span<const std::byte>{buf});
    return decode_attr_record(
               cur,
               req,
               DecodeOptions{.pack_inval = pack_inval, .is_bulk = false, .report_fullsize = true}
    )
        .transform_error([](DecodeFailure&& err) { return std::move(err.message); });
}

struct BulkSearchResult {
    DecodedAttrRecord target;
    std::size_t total_entries = 0;
    std::size_t batches       = 0;
};

std::expected<BulkSearchResult, std::string> query_bulk_find(
    const char* dir_path,
    std::string_view target_name,
    struct attrlist req,
    bool pack_inval
) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        return std::unexpected(
            std::format("open({}) failed: errno={} ({})", dir_path, err, errno_message(err))
        );
    }

    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    uint64_t opts = FSOPT_ATTR_CMN_EXTENDED;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    BulkSearchResult result{};
    bool found = false;

    for (;;) {
        errno       = 0;
        const int n = ::getattrlistbulk(dir_fd.get(), &req, buf.data(), buf.size(), opts);
        if (n < 0) {
            const int err = errno;
            return std::unexpected(
                std::format(
                    "getattrlistbulk({}) failed: errno={} ({})",
                    dir_path,
                    err,
                    errno_message(err)
                )
            );
        }
        if (n == 0) {
            break;
        }
        ++result.batches;
        ByteCursor cur(std::span<const std::byte>{buf});
        for (int i = 0; i < n; ++i) {
            auto rec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            if (!rec.has_value()) {
                return std::unexpected(std::move(rec.error().message));
            }
            ++result.total_entries;
            if (rec->name.has_value() && *rec->name == target_name) {
                result.target = std::move(*rec);
                found         = true;
            }
        }
    }

    if (!found) {
        return std::unexpected(
            std::format("target entry '{}' not found in {}", target_name, dir_path)
        );
    }
    return result;
}

std::string fmt_fsid(const std::optional<fsid_t>& fsid) {
    if (!fsid.has_value()) {
        return "unavail";
    }
    return std::format(
        "0x{:08x}:0x{:08x}({},{})",
        static_cast<uint32_t>(fsid->val[0]),
        static_cast<uint32_t>(fsid->val[1]),
        fsid->val[0],
        fsid->val[1]
    );
}

template <typename T>
std::string fmt_opt(const std::optional<T>& val, std::string_view fallback = "unavail") {
    if (!val.has_value()) {
        return std::string(fallback);
    }
    return std::format("{}", *val);
}

std::string fmt_opt_hex32(const std::optional<uint32_t>& val) {
    if (!val.has_value()) {
        return "unavail";
    }
    return std::format("0x{:08x}", *val);
}

std::string_view fmt_opt_flag_bit(const std::optional<uint32_t>& flags, uint32_t bit) {
    if (!flags.has_value()) {
        return "unavail";
    }
    return (*flags & bit) != 0 ? "1" : "0";
}

bool records_match(const DecodedAttrRecord& a, const DecodedAttrRecord& b) {
    // Under FSOPT_PACK_INVAL_ATTRS, getattrlistbulk sets ATTR_CMN_ERROR in
    // returned.commonattr with value 0 even when no entry error occurred,
    // whereas default layout omits ATTR_CMN_ERROR when error == 0.
    const bool masks_eq =
        ((a.returned.commonattr & ~ATTR_CMN_ERROR) == (b.returned.commonattr & ~ATTR_CMN_ERROR))
        && (a.returned.volattr == b.returned.volattr) && (a.returned.dirattr == b.returned.dirattr)
        && (a.returned.fileattr == b.returned.fileattr)
        && (a.returned.forkattr == b.returned.forkattr);
    const bool fsid_eq = (a.realfsid.has_value() == b.realfsid.has_value())
                         && (!a.realfsid.has_value()
                             || (a.realfsid->val[0] == b.realfsid->val[0]
                                 && a.realfsid->val[1] == b.realfsid->val[1]));
    return masks_eq && (a.entry_error.value_or(0) == b.entry_error.value_or(0))
           && (a.name == b.name) && (a.objtype == b.objtype) && (a.flags == b.flags)
           && (a.fileid == b.fileid) && (a.mountstatus == b.mountstatus)
           && (a.linkcount == b.linkcount) && (a.totalsize == b.totalsize)
           && (a.allocsize == b.allocsize) && (a.privatesize == b.privatesize)
           && (a.realdevid == b.realdevid) && fsid_eq && (a.cloneid == b.cloneid)
           && (a.ext_flags == b.ext_flags) && (a.clone_refcnt == b.clone_refcnt);
}

void print_g2_record(
    const char* mode,
    const char* layout,
    const char* path,
    const DecodedAttrRecord& r
) {
    std::println(
        "G2 mode={} layout={} path={} rec_len={}"
        " ret=(cmn=0x{:08x},dir=0x{:08x},file=0x{:08x},ext=0x{:08x})"
        " name={} objtype={} flags={} fileid={}"
        " total={} alloc={} priv={} err={}",
        mode,
        layout,
        path,
        r.record_len,
        r.returned.commonattr,
        r.returned.dirattr,
        r.returned.fileattr,
        r.returned.forkattr,
        r.name.has_value() ? std::string_view{*r.name} : std::string_view{"unavail"},
        fmt_opt(r.objtype),
        fmt_opt_hex32(r.flags),
        fmt_opt(r.fileid),
        fmt_opt(r.totalsize),
        fmt_opt(r.allocsize),
        fmt_opt(r.privatesize),
        fmt_opt(r.entry_error, "none")
    );
}

// ============================================================================
// G2: getattrlist + getattrlistbulk in default & FSOPT_PACK_INVAL_ATTRS layouts
// ============================================================================

bool run_g2_probe() {
    struct attrlist single_req{};
    single_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    single_req.reserved    = 0;
    single_req.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE
                             | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    single_req.dirattr     = ATTR_DIR_MOUNTSTATUS;
    single_req.fileattr    = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE;
    single_req.forkattr = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID
                          | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS | ATTR_CMNEXT_CLONE_REFCNT;

    struct attrlist bulk_req  = single_req;
    bulk_req.commonattr      |= ATTR_CMN_ERROR;

    const auto s_def = query_single("/bin/ls", single_req, false);
    if (!s_def.has_value()) {
        std::println(stderr, "G2 FAIL (single default): {}", s_def.error());
        return false;
    }
    const auto s_inv = query_single("/bin/ls", single_req, true);
    if (!s_inv.has_value()) {
        std::println(stderr, "G2 FAIL (single pack_inval): {}", s_inv.error());
        return false;
    }
    print_g2_record("single", "default", "/bin/ls", *s_def);
    print_g2_record("single", "pack_inval", "/bin/ls", *s_inv);

    if (!records_match(*s_def, *s_inv)) {
        std::println(stderr, "G2 FAIL: single default vs pack_inval decoded mismatch");
        return false;
    }

    const auto b_def = query_bulk_find("/bin", "ls", bulk_req, false);
    if (!b_def.has_value()) {
        std::println(stderr, "G2 FAIL (bulk default): {}", b_def.error());
        return false;
    }
    const auto b_inv = query_bulk_find("/bin", "ls", bulk_req, true);
    if (!b_inv.has_value()) {
        std::println(stderr, "G2 FAIL (bulk pack_inval): {}", b_inv.error());
        return false;
    }
    print_g2_record("bulk", "default", "/bin/ls", b_def->target);
    print_g2_record("bulk", "pack_inval", "/bin/ls", b_inv->target);
    std::println(
        "G2 bulk_summary dir=/bin default_entries={}(batches={}) pack_inval_entries={}(batches={})",
        b_def->total_entries,
        b_def->batches,
        b_inv->total_entries,
        b_inv->batches
    );

    if (!records_match(b_def->target, b_inv->target)) {
        std::println(stderr, "G2 FAIL: bulk default vs pack_inval decoded mismatch");
        return false;
    }

    std::println("G2 status=PASS");
    return true;
}

// ============================================================================
// G5: Volume identity (st_dev, REALDEVID, REALFSID) & firmlink detection
// ============================================================================

bool run_g5_probe() {
    struct attrlist id_req{};
    id_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    id_req.reserved    = 0;
    id_req.commonattr =
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    id_req.dirattr  = ATTR_DIR_MOUNTSTATUS;
    id_req.forkattr = ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID;

    constexpr const char* kPaths[] = {
        "/",
        "/System/Volumes/Data",
        "/Applications",
        "/Users",
        "/System/Volumes/Data/Users",
    };

    for (const char* path : kPaths) {
        struct stat st{};
        errno = 0;
        if (::lstat(path, &st) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "G5 FAIL: lstat({}) failed: errno={} ({})",
                path,
                err,
                errno_message(err)
            );
            return false;
        }

        const auto rec = query_single(path, id_req, false);
        if (!rec.has_value()) {
            std::println(stderr, "G5 FAIL: {}", rec.error());
            return false;
        }

        std::println(
            "G5 identity path={} st_dev={} st_ino={} fileid={} flags={} sf_firmlink={}"
            " mntstatus={} realdevid={} realfsid={}",
            path,
            static_cast<int32_t>(st.st_dev),
            static_cast<uint64_t>(st.st_ino),
            fmt_opt(rec->fileid),
            fmt_opt_hex32(rec->flags),
            fmt_opt_flag_bit(rec->flags, SF_FIRMLINK),
            fmt_opt_hex32(rec->mountstatus),
            fmt_opt(rec->realdevid),
            fmt_fsid(rec->realfsid)
        );
    }

    // Compare parent getattrlistbulk vs single getattrlist(FSOPT_NOFOLLOW) on /Applications &
    // /Users
    struct attrlist bulk_req  = id_req;
    bulk_req.commonattr      |= ATTR_CMN_NAME | ATTR_CMN_ERROR;

    struct FirmlinkCase {
        const char* full_path;
        const char* entry_name;
    };
    constexpr FirmlinkCase kFirmlinks[] = {
        {.full_path = "/Applications", .entry_name = "Applications"},
        {.full_path = "/Users", .entry_name = "Users"},
    };

    for (const FirmlinkCase& fc : kFirmlinks) {
        const auto single_rec = query_single(fc.full_path, id_req, false);
        if (!single_rec.has_value()) {
            std::println(stderr, "G5 FAIL (single {}): {}", fc.full_path, single_rec.error());
            return false;
        }
        const auto bulk_res = query_bulk_find("/", fc.entry_name, bulk_req, false);
        if (!bulk_res.has_value()) {
            std::println(stderr, "G5 FAIL (bulk {}): {}", fc.full_path, bulk_res.error());
            return false;
        }
        const DecodedAttrRecord& br = bulk_res->target;
        const DecodedAttrRecord& sr = *single_rec;

        std::println(
            "G5 firmlink_cmp path={} via=parent_bulk fileid={} flags={} sf_firmlink={}"
            " mntstatus={} realdevid={} realfsid={}",
            fc.full_path,
            fmt_opt(br.fileid),
            fmt_opt_hex32(br.flags),
            fmt_opt_flag_bit(br.flags, SF_FIRMLINK),
            fmt_opt_hex32(br.mountstatus),
            fmt_opt(br.realdevid),
            fmt_fsid(br.realfsid)
        );
        std::println(
            "G5 firmlink_cmp path={} via=single_nofollow fileid={} flags={} sf_firmlink={}"
            " mntstatus={} realdevid={} realfsid={}",
            fc.full_path,
            fmt_opt(sr.fileid),
            fmt_opt_hex32(sr.flags),
            fmt_opt_flag_bit(sr.flags, SF_FIRMLINK),
            fmt_opt_hex32(sr.mountstatus),
            fmt_opt(sr.realdevid),
            fmt_fsid(sr.realfsid)
        );
    }

    std::println("G5 status=PASS");
    return true;
}

// ============================================================================
// G1 atime-suppression worker subcommand (read-only)
// ============================================================================

bool set_and_verify_single_iopol(
    int iotype,
    int scope,
    int expected_value,
    const char* policy_name,
    const char* scope_name
) {
    errno = 0;
    if (::setiopolicy_np(iotype, scope, expected_value) != 0) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: setiopolicy_np({}, {}, {}) failed: errno={} ({})",
            policy_name,
            scope_name,
            expected_value,
            err,
            errno_message(err)
        );
        return false;
    }
    errno              = 0;
    const int readback = ::getiopolicy_np(iotype, scope);
    if (readback != expected_value) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: getiopolicy_np({}, {}) returned {} (expected {}, errno={})",
            policy_name,
            scope_name,
            readback,
            expected_value,
            err
        );
        return false;
    }
    return true;
}

bool verify_disposable_atime_target(int fd, const char* path) {
    struct statfs sfs{};
    errno = 0;
    if (::fstatfs(fd, &sfs) != 0) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: fstatfs({}) failed: errno={} ({})",
            path,
            err,
            errno_message(err)
        );
        return false;
    }
    const std::string_view mnt(static_cast<const char*>(sfs.f_mntonname));
    const bool is_nobrowse = (sfs.f_flags & MNT_DONTBROWSE) != 0;
    if (!is_nobrowse || mnt == "/" || mnt.starts_with("/System/Volumes/")) {
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: refusing atime-default read on non-disposable mount '{}'"
            " (f_flags=0x{:08x})",
            mnt,
            sfs.f_flags
        );
        return false;
    }
    return true;
}

int run_g1_atime_worker(std::string_view mode, const char* file_path, const char* dir_path) {
    int atime_policy = 0;
    if (mode == "atime-off") {
        atime_policy = IOPOL_ATIME_UPDATES_OFF;
    } else if (mode == "atime-default") {
        atime_policy = IOPOL_ATIME_UPDATES_DEFAULT;
    } else {
        std::println(
            stderr,
            "usage: phase0_probe g1-atime-worker <atime-off|atime-default> <file_path> <dir_path>"
        );
        return 64;
    }

    // Hold materialization policy constant (OFF) across both treatments so
    // IOPOL_TYPE_VFS_ATIME_UPDATES is the sole independent variable, and set
    // both policies explicitly before any path lookup.
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_PROCESS,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            "VFS_MATERIALIZE_DATALESS_FILES",
            "PROCESS"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_THREAD,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            "VFS_MATERIALIZE_DATALESS_FILES",
            "THREAD"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_ATIME_UPDATES,
            IOPOL_SCOPE_PROCESS,
            atime_policy,
            "VFS_ATIME_UPDATES",
            "PROCESS"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_ATIME_UPDATES,
            IOPOL_SCOPE_THREAD,
            atime_policy,
            "VFS_ATIME_UPDATES",
            "THREAD"
        )) {
        return 1;
    }

    // 1. Read-only file payload read (4096 bytes)
    errno = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd file_fd(::open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!file_fd.valid()) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: open({}) failed: errno={} ({})",
            file_path,
            err,
            errno_message(err)
        );
        return 1;
    }
    if (atime_policy == IOPOL_ATIME_UPDATES_DEFAULT
        && !verify_disposable_atime_target(file_fd.get(), file_path)) {
        return 1;
    }
    std::array<std::byte, 4096> file_buf{};
    std::size_t total_read = 0;
    while (total_read < file_buf.size()) {
        errno               = 0;
        const auto dst_span = std::span{file_buf}.subspan(total_read);
        const ssize_t n     = ::read(file_fd.get(), dst_span.data(), dst_span.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int err = errno;
            std::println(
                stderr,
                "G1_ATIME_WORKER FAIL: read({}) failed: errno={} ({})",
                file_path,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (n == 0) {
            break;
        }
        total_read += static_cast<std::size_t>(n);
    }

    // 2. Read-only directory enumeration via getattrlistbulk to EOF
    errno = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: open({}) failed: errno={} ({})",
            dir_path,
            err,
            errno_message(err)
        );
        return 1;
    }
    if (atime_policy == IOPOL_ATIME_UPDATES_DEFAULT
        && !verify_disposable_atime_target(dir_fd.get(), dir_path)) {
        return 1;
    }
    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.reserved    = 0;
    req.commonattr  = ATTR_BULK_REQUIRED | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID | ATTR_CMN_ERROR;

    alignas(8) std::vector<std::byte> bulk_buf(kAttrBufSize);
    std::size_t dir_entries = 0;
    std::size_t dir_batches = 0;
    for (;;) {
        errno       = 0;
        const int n = ::getattrlistbulk(
            dir_fd.get(),
            &req,
            bulk_buf.data(),
            bulk_buf.size(),
            FSOPT_ATTR_CMN_EXTENDED
        );
        if (n < 0) {
            const int err = errno;
            std::println(
                stderr,
                "G1_ATIME_WORKER FAIL: getattrlistbulk({}) failed: errno={} ({})",
                dir_path,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (n == 0) {
            break;
        }
        ++dir_batches;
        ByteCursor cur(std::span<const std::byte>{bulk_buf});
        for (int i = 0; i < n; ++i) {
            const auto rec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
            );
            if (!rec.has_value()) {
                std::println(
                    stderr,
                    "G1_ATIME_WORKER FAIL: decode_attr_record({}) failed: {}",
                    dir_path,
                    rec.error().message
                );
                return 1;
            }
            ++dir_entries;
        }
    }

    std::println(
        "G1_ATIME_WORKER mode={} mat_proc={} mat_thr={} atime_proc={} atime_thr={}"
        " file_bytes={} dir_entries={} dir_batches={} status=OK",
        mode,
        IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        atime_policy,
        atime_policy,
        total_read,
        dir_entries,
        dir_batches
    );
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const std::span<char*> args(argv, static_cast<std::size_t>(argc));
        if (argc > 1) {
            const std::string_view cmd = args[1] != nullptr ? std::string_view(args[1]) : "";
            if (cmd == "g1-atime-worker") {
                if (argc != 5 || args[2] == nullptr || args[3] == nullptr || args[4] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g1-atime-worker <atime-off|atime-default> <file_path> "
                        "<dir_path>"
                    );
                    return 64;
                }
                return run_g1_atime_worker(args[2], args[3], args[4]);
            }
            std::println(stderr, "phase0_probe: unknown subcommand '{}'", cmd);
            return 64;
        }

        // G1 MUST run before any path lookup or filesystem call.
        return apfsdu::phase0::run_with_g1_guards(apfsdu::phase0::darwin_policy_ops(), []() -> int {
            if (!run_g2_probe()) {
                return 2;
            }
            if (!run_g5_probe()) {
                return 3;
            }
            return 0;
        });
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "phase0_probe: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "phase0_probe: unknown unhandled exception\n");
        return 1;
    }
}
