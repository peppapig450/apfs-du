#include <fcntl.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vnode.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <expected>
#include <format>
#include <iostream>
#include <map>
#include <optional>
#include <print>
#include <set>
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
using apfsdu::phase0::DecodeStatus;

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

// ============================================================================
// G2 read-only sweep and pipe-synchronized vanish probes
// ============================================================================

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (const char ch : s) {
        const auto uch = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"' : out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (uch < 0x20U || uch >= 0x7FU) {
                    out += std::format("\\u{:04x}", static_cast<unsigned>(uch));
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

template <typename T>
std::string json_opt_num(const std::optional<T>& val) {
    if (!val.has_value()) {
        return "null";
    }
    return std::format("{}", *val);
}

std::string json_opt_str(const std::optional<std::string>& val) {
    if (!val.has_value()) {
        return "null";
    }
    return json_escape(*val);
}

std::string json_mask_obj(const attribute_set_t& m) {
    return std::format(
        "{{\"cmn\":\"0x{:08x}\",\"vol\":\"0x{:08x}\",\"dir\":\"0x{:08x}\","
        "\"file\":\"0x{:08x}\",\"ext\":\"0x{:08x}\"}}",
        m.commonattr,
        m.volattr,
        m.dirattr,
        m.fileattr,
        m.forkattr
    );
}

bool full_records_match(
    const DecodedAttrRecord& a,
    const DecodedAttrRecord& b,
    bool ignore_objtype = false
) {
    const auto ts_eq = [](const std::optional<struct timespec>& x,
                          const std::optional<struct timespec>& y) {
        if (x.has_value() != y.has_value()) {
            return false;
        }
        return !x.has_value() || (x->tv_sec == y->tv_sec && x->tv_nsec == y->tv_nsec);
    };
    const auto fsid_eq = [](const std::optional<fsid_t>& x, const std::optional<fsid_t>& y) {
        if (x.has_value() != y.has_value()) {
            return false;
        }
        return !x.has_value() || (x->val[0] == y->val[0] && x->val[1] == y->val[1]);
    };
    // Per getattrlist(2), ATTR_CMNEXT_NOFIRMLINKPATH may be ambiguous for hard links (nlink > 1).
    const bool is_hardlinked = (a.linkcount.value_or(1) > 1) || (b.linkcount.value_or(1) > 1);
    const bool nfp_eq = is_hardlinked
                            ? (a.nofirmlinkpath.has_value() == b.nofirmlinkpath.has_value()
                               && (!a.nofirmlinkpath.has_value()
                                   || (!a.nofirmlinkpath->empty() && !b.nofirmlinkpath->empty())))
                            : (a.nofirmlinkpath == b.nofirmlinkpath);

    const attrgroup_t cmn_ignore =
        ATTR_CMN_ERROR | (ignore_objtype ? ATTR_CMN_OBJTYPE : attrgroup_t{0});
    const bool masks_eq =
        ((a.returned.commonattr & ~cmn_ignore) == (b.returned.commonattr & ~cmn_ignore))
        && (a.returned.volattr == b.returned.volattr) && (a.returned.dirattr == b.returned.dirattr)
        && (a.returned.fileattr == b.returned.fileattr)
        && (a.returned.forkattr == b.returned.forkattr);

    return masks_eq && (a.entry_error.value_or(0) == b.entry_error.value_or(0))
           && (a.name == b.name) && (ignore_objtype || a.objtype == b.objtype)
           && (a.flags == b.flags) && (a.fileid == b.fileid) && (a.mountstatus == b.mountstatus)
           && (a.linkcount == b.linkcount) && (a.totalsize == b.totalsize)
           && (a.allocsize == b.allocsize) && (a.privatesize == b.privatesize)
           && (a.realdevid == b.realdevid) && fsid_eq(a.realfsid, b.realfsid)
           && (a.cloneid == b.cloneid) && (a.ext_flags == b.ext_flags)
           && (a.clone_refcnt == b.clone_refcnt) && (a.devid == b.devid) && fsid_eq(a.fsid, b.fsid)
           && ts_eq(a.chgtime, b.chgtime) && (a.datalength == b.datalength)
           && (a.dataallocsize == b.dataallocsize) && (a.rsrclength == b.rsrclength)
           && (a.rsrcallocsize == b.rsrcallocsize) && nfp_eq;
}

struct SingleAtResult {
    std::string status;  // "ok" | "insufficient_buffer" | "errno" | "decode_error"
    int err_no             = 0;
    uint32_t required_size = 0;
    std::string error_message;
    std::optional<DecodedAttrRecord> record;
};

SingleAtResult query_single_at(
    int dir_fd,
    const char* rel_name,
    struct attrlist req,
    bool pack_inval,
    std::size_t buf_size
) {
    alignas(8) std::vector<std::byte> buf(buf_size);
    unsigned long opts = FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW | FSOPT_REPORT_FULLSIZE;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    errno = 0;
    if (::getattrlistat(dir_fd, rel_name, &req, buf.data(), buf.size(), opts) != 0) {
        const int err = errno;
        return SingleAtResult{
            .status        = "errno",
            .err_no        = err,
            .error_message = errno_message(err),
        };
    }

    ByteCursor cur(std::span<const std::byte>{buf});
    auto dec = decode_attr_record(
        cur,
        req,
        DecodeOptions{.pack_inval = pack_inval, .is_bulk = false, .report_fullsize = true}
    );
    if (!dec.has_value()) {
        return SingleAtResult{
            .status        = (dec.error().status == DecodeStatus::insufficient_buffer)
                                 ? "insufficient_buffer"
                                 : "decode_error",
            .required_size = dec.error().required_size,
            .error_message = std::move(dec.error().message),
        };
    }
    return SingleAtResult{.status = "ok", .record = std::move(*dec)};
}

struct BulkEnumResult {
    std::string status;  // "ok" | "errno" | "decode_error"
    int err_no                    = 0;
    std::size_t batches           = 0;
    std::size_t max_rec_len       = 0;
    bool any_non_8b_final_rec_len = false;
    std::string error_message;
    std::vector<DecodedAttrRecord> entries;
};

BulkEnumResult enumerate_bulk_fresh(
    const char* dir_path,
    struct attrlist req,
    bool pack_inval,
    std::size_t buf_size
) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        return BulkEnumResult{
            .status        = "errno",
            .err_no        = err,
            .error_message = std::format("open: {}", errno_message(err)),
        };
    }

    alignas(8) std::vector<std::byte> buf(buf_size);
    uint64_t opts = FSOPT_ATTR_CMN_EXTENDED;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    BulkEnumResult res{.status = "ok"};
    for (;;) {
        errno       = 0;
        const int n = ::getattrlistbulk(dir_fd.get(), &req, buf.data(), buf.size(), opts);
        if (n < 0) {
            const int err     = errno;
            res.status        = "errno";
            res.err_no        = err;
            res.error_message = errno_message(err);
            return res;
        }
        if (n == 0) {
            break;
        }
        ++res.batches;
        ByteCursor cur(std::span<const std::byte>{buf});
        for (int i = 0; i < n; ++i) {
            auto rec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            if (!rec.has_value()) {
                res.status        = "decode_error";
                res.error_message = std::move(rec.error().message);
                return res;
            }
            res.max_rec_len = std::max(res.max_rec_len, static_cast<std::size_t>(rec->record_len));
            if (i + 1 == n && (rec->record_len % 8) != 0) {
                res.any_non_8b_final_rec_len = true;
            }
            res.entries.push_back(std::move(*rec));
        }
    }
    return res;
}

std::string query_vol_caps_json(const char* dir_path) {
    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.reserved    = 0;
    req.commonattr  = ATTR_CMN_RETURNED_ATTRS;
    req.volattr     = ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES | ATTR_VOL_ATTRIBUTES;

    alignas(8) std::array<std::byte, 256> buf{};
    errno = 0;
    if (::getattrlist(
            dir_path,
            &req,
            buf.data(),
            buf.size(),
            FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW | FSOPT_REPORT_FULLSIZE
        )
        != 0) {
        const int err = errno;
        return std::format("{{\"status\":\"errno\",\"errno\":{}}}", err);
    }

    ByteCursor outer(buf);
    const auto peek_len                 = outer.read<uint32_t>();
    constexpr std::size_t kMinVolRecLen = sizeof(uint32_t) + sizeof(attribute_set_t);
    if (!peek_len.has_value() || *peek_len < kMinVolRecLen || *peek_len > buf.size()) {
        return "{\"status\":\"decode_error\"}";
    }
    ByteCursor whole(buf);
    auto sub = whole.subcursor(*peek_len);
    if (!sub.has_value()) {
        return "{\"status\":\"decode_error\"}";
    }
    ByteCursor cur   = *sub;
    const auto len_r = cur.read<uint32_t>();
    const auto ret_r = cur.read<attribute_set_t>();
    if (!len_r.has_value() || !ret_r.has_value()) {
        return "{\"status\":\"decode_error\"}";
    }
    std::optional<vol_capabilities_attr_t> caps;
    if ((ret_r->volattr & ATTR_VOL_CAPABILITIES) != 0) {
        const auto c = cur.read<vol_capabilities_attr_t>();
        if (!c.has_value()) {
            return "{\"status\":\"decode_error\"}";
        }
        caps = *c;
    }
    std::optional<vol_attributes_attr_t> vattrs;
    if ((ret_r->volattr & ATTR_VOL_ATTRIBUTES) != 0) {
        const auto a = cur.read<vol_attributes_attr_t>();
        if (!a.has_value()) {
            return "{\"status\":\"decode_error\"}";
        }
        vattrs = *a;
    }

    const bool clone_valid =
        caps.has_value()
        && ((caps->valid[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_CLONE_MAPPING) != 0);
    const bool clone_set =
        caps.has_value()
        && ((caps->capabilities[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_CLONE_MAPPING) != 0);
    const std::string valid_json  = vattrs.has_value() ? json_mask_obj(vattrs->validattr) : "null";
    const std::string native_json = vattrs.has_value() ? json_mask_obj(vattrs->nativeattr) : "null";

    return std::format(
        "{{\"status\":\"ok\",\"clone_mapping_valid\":{},\"clone_mapping_set\":{},"
        "\"validattr\":{},\"nativeattr\":{}}}",
        clone_valid ? "true" : "false",
        clone_set ? "true" : "false",
        valid_json,
        native_json
    );
}

const char* mode_type_str(mode_t mode) noexcept {
    if (S_ISREG(mode)) {
        return "reg";
    }
    if (S_ISDIR(mode)) {
        return "dir";
    }
    if (S_ISLNK(mode)) {
        return "lnk";
    }
    if (S_ISFIFO(mode)) {
        return "fifo";
    }
    if (S_ISSOCK(mode)) {
        return "sock";
    }
    return "other";
}

int run_g2_sweep(const char* dir_path, const char* denied_dir, const char* denied_child) {
    // 1. Volume capabilities
    const std::string vol_caps_json = query_vol_caps_json(dir_path);

    // Build canonical minimal, base, and full request masks
    struct attrlist minimal_req{};
    minimal_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    minimal_req.commonattr =
        ATTR_BULK_REQUIRED | ATTR_CMN_ERROR | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;

    struct attrlist base_req = minimal_req;
    base_req.dirattr         = ATTR_DIR_MOUNTSTATUS;
    base_req.fileattr        = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE;

    struct attrlist full_req  = base_req;
    full_req.commonattr      |= ATTR_CMN_DEVID | ATTR_CMN_FSID | ATTR_CMN_CHGTIME;
    full_req.fileattr |= ATTR_FILE_DATALENGTH | ATTR_FILE_DATAALLOCSIZE | ATTR_FILE_RSRCLENGTH
                         | ATTR_FILE_RSRCALLOCSIZE;
    full_req.forkattr = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID
                        | ATTR_CMNEXT_REALFSID | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS
                        | ATTR_CMNEXT_CLONE_REFCNT;

    // 2. Full bulk enumeration (default layout) for 3-API comparison and representative targets
    const BulkEnumResult full_bulk = enumerate_bulk_fresh(dir_path, full_req, false, kAttrBufSize);
    if (full_bulk.status != "ok") {
        std::println(
            stderr,
            "G2_SWEEP FAIL: full bulk enumeration failed: {} ({})",
            full_bulk.status,
            full_bulk.error_message
        );
        return 1;
    }

    std::string rep_reg;
    std::string rep_dir;
    std::string rep_lnk;
    for (const DecodedAttrRecord& r : full_bulk.entries) {
        if (!r.name.has_value() || !r.objtype.has_value()) {
            continue;
        }
        if (rep_reg.empty() && *r.objtype == VREG) {
            rep_reg = *r.name;
        } else if (rep_dir.empty() && *r.objtype == VDIR) {
            rep_dir = *r.name;
        } else if (rep_lnk.empty() && *r.objtype == VLNK) {
            rep_lnk = *r.name;
        }
    }

    // 3. Buffer-size sweep (16 B through 1 MiB, fresh cursor per trial)
    constexpr std::array<std::size_t, 14> kBufSizes = {
        16,
        24,
        32,
        48,
        64,
        96,
        128,
        192,
        256,
        512,
        1024,
        4096,
        65536,
        1048576,
    };

    std::string bulk_sweep_json = "[";
    for (std::size_t idx = 0; idx < kBufSizes.size(); ++idx) {
        if (idx > 0) {
            bulk_sweep_json += ',';
        }
        const std::size_t sz    = kBufSizes[idx];
        const BulkEnumResult br = enumerate_bulk_fresh(dir_path, base_req, false, sz);
        std::set<std::string> unique_names;
        for (const DecodedAttrRecord& r : br.entries) {
            if (r.name.has_value()) {
                unique_names.insert(*r.name);
            }
        }
        std::string names_arr = "[";
        bool first_n          = true;
        for (const std::string& nm : unique_names) {
            if (!first_n) {
                names_arr += ',';
            }
            first_n    = false;
            names_arr += json_escape(nm);
        }
        names_arr += ']';

        bulk_sweep_json += std::format(
            "{{\"buf_size\":{},\"status\":{},\"errno\":{},\"batches\":{},\"entry_count\":{},"
            "\"unique_names\":{},\"max_rec_len\":{},\"any_non_8b_final_rec_len\":{},\"names\":{}}}",
            sz,
            json_escape(br.status),
            br.err_no,
            br.batches,
            br.entries.size(),
            unique_names.size(),
            br.max_rec_len,
            br.any_non_8b_final_rec_len ? "true" : "false",
            br.status == "ok" ? names_arr : "[]"
        );
    }
    bulk_sweep_json += ']';

    // Single-object getattrlistat buffer-size sweep (with FSOPT_REPORT_FULLSIZE)
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        std::println(stderr, "G2_SWEEP FAIL: open({}) failed: errno={}", dir_path, err);
        return 1;
    }

    struct attrlist single_base_req  = base_req;
    single_base_req.commonattr      &= ~ATTR_CMN_ERROR;
    std::string single_sweep_json    = "[";
    if (!rep_reg.empty()) {
        for (std::size_t idx = 0; idx < kBufSizes.size(); ++idx) {
            if (idx > 0) {
                single_sweep_json += ',';
            }
            const std::size_t sz = kBufSizes[idx];
            const SingleAtResult sr =
                query_single_at(dir_fd.get(), rep_reg.c_str(), single_base_req, false, sz);
            single_sweep_json += std::format(
                "{{\"buf_size\":{},\"status\":{},\"errno\":{},\"required_size\":{}}}",
                sz,
                json_escape(sr.status),
                sr.err_no,
                sr.required_size
            );
        }
    }
    single_sweep_json += ']';

    // 4. Individual and combined attribute mask matrix (default + FSOPT_PACK_INVAL_ATTRS)
    struct MaskCase {
        const char* name;
        struct attrlist req;
        bool needs_objtype_in_pack_inval = false;
    };

    const auto make_indiv =
        [](const char* name, attrgroup_t cmn, attrgroup_t dir, attrgroup_t file, attrgroup_t ext) {
            struct attrlist r{};
            r.bitmapcount = ATTR_BIT_MAP_COUNT;
            r.commonattr  = ATTR_BULK_REQUIRED | ATTR_CMN_ERROR | cmn;
            r.dirattr     = dir;
            r.fileattr    = file;
            r.forkattr    = ext;
            return MaskCase{
                .name                        = name,
                .req                         = r,
                .needs_objtype_in_pack_inval = (dir != 0 || file != 0),
            };
        };

    const std::vector<MaskCase> mask_cases = {
        {.name = "combined_minimal", .req = minimal_req},
        {.name = "combined_base", .req = base_req},
        {.name = "combined_full", .req = full_req},
        make_indiv("cmn_devid", ATTR_CMN_DEVID, 0, 0, 0),
        make_indiv("cmn_fsid", ATTR_CMN_FSID, 0, 0, 0),
        make_indiv("cmn_objtype", ATTR_CMN_OBJTYPE, 0, 0, 0),
        make_indiv("cmn_chgtime", ATTR_CMN_CHGTIME, 0, 0, 0),
        make_indiv("cmn_flags", ATTR_CMN_FLAGS, 0, 0, 0),
        make_indiv("cmn_fileid", ATTR_CMN_FILEID, 0, 0, 0),
        make_indiv("dir_mountstatus", 0, ATTR_DIR_MOUNTSTATUS, 0, 0),
        make_indiv("file_linkcount", 0, 0, ATTR_FILE_LINKCOUNT, 0),
        make_indiv("file_totalsize", 0, 0, ATTR_FILE_TOTALSIZE, 0),
        make_indiv("file_allocsize", 0, 0, ATTR_FILE_ALLOCSIZE, 0),
        make_indiv("file_datalength", 0, 0, ATTR_FILE_DATALENGTH, 0),
        make_indiv("file_dataallocsize", 0, 0, ATTR_FILE_DATAALLOCSIZE, 0),
        make_indiv("file_rsrclength", 0, 0, ATTR_FILE_RSRCLENGTH, 0),
        make_indiv("file_rsrcallocsize", 0, 0, ATTR_FILE_RSRCALLOCSIZE, 0),
        make_indiv("ext_privatesize", 0, 0, 0, ATTR_CMNEXT_PRIVATESIZE),
        make_indiv("ext_nofirmlinkpath", 0, 0, 0, ATTR_CMNEXT_NOFIRMLINKPATH),
        make_indiv("ext_realdevid", 0, 0, 0, ATTR_CMNEXT_REALDEVID),
        make_indiv("ext_realfsid", 0, 0, 0, ATTR_CMNEXT_REALFSID),
        make_indiv("ext_cloneid", 0, 0, 0, ATTR_CMNEXT_CLONEID),
        make_indiv("ext_ext_flags", 0, 0, 0, ATTR_CMNEXT_EXT_FLAGS),
        make_indiv("ext_clone_refcnt", 0, 0, 0, ATTR_CMNEXT_CLONE_REFCNT),
    };

    std::string mask_sweep_json = "[";
    bool first_m                = true;
    for (const MaskCase& mc : mask_cases) {
        std::map<std::string, DecodedAttrRecord> default_by_name;
        for (const bool pack_inval : {false, true}) {
            if (!first_m) {
                mask_sweep_json += ',';
            }
            first_m = false;

            struct attrlist bulk_r = mc.req;
            if (pack_inval && mc.needs_objtype_in_pack_inval) {
                bulk_r.commonattr |= ATTR_CMN_OBJTYPE;
            }
            struct attrlist single_r  = bulk_r;
            single_r.commonattr      &= ~ATTR_CMN_ERROR;

            const BulkEnumResult br =
                enumerate_bulk_fresh(dir_path, bulk_r, pack_inval, kAttrBufSize);
            std::map<std::string, DecodedAttrRecord> by_name;
            for (const DecodedAttrRecord& r : br.entries) {
                if (r.name.has_value()) {
                    by_name[*r.name] = r;
                }
            }
            if (!pack_inval) {
                default_by_name = by_name;
            }

            const auto cmp_rep = [&](const std::string& rep_name) -> std::string {
                if (rep_name.empty()) {
                    return "null";
                }
                const auto it = by_name.find(rep_name);
                if (it == by_name.end()) {
                    return "{\"status\":\"missing_in_bulk\"}";
                }
                const SingleAtResult sr = query_single_at(
                    dir_fd.get(),
                    rep_name.c_str(),
                    single_r,
                    pack_inval,
                    kAttrBufSize
                );
                if (sr.status != "ok" || !sr.record.has_value()) {
                    return std::format(
                        "{{\"status\":{},\"errno\":{},\"bulk_ret\":{}}}",
                        json_escape(sr.status),
                        sr.err_no,
                        json_mask_obj(it->second.returned)
                    );
                }
                const bool match       = full_records_match(it->second, *sr.record);
                std::string layout_cmp = "null";
                if (pack_inval) {
                    const auto dit = default_by_name.find(rep_name);
                    if (dit != default_by_name.end()) {
                        const bool def_vs_inv = full_records_match(
                            dit->second,
                            it->second,
                            mc.needs_objtype_in_pack_inval
                        );
                        layout_cmp = def_vs_inv ? "true" : "false";
                    } else {
                        layout_cmp = "false";
                    }
                }
                return std::format(
                    "{{\"status\":\"ok\",\"bulk_ret\":{},\"single_ret\":{},\"match\":{},"
                    "\"default_vs_pack_inval_match\":{}}}",
                    json_mask_obj(it->second.returned),
                    json_mask_obj(sr.record->returned),
                    match ? "true" : "false",
                    layout_cmp
                );
            };

            mask_sweep_json += std::format(
                "{{\"mask\":{},\"layout\":{},\"bulk_status\":{},\"bulk_errno\":{},"
                "\"bulk_entries\":{},\"unique_names\":{},\"reg\":{},\"dir\":{},\"lnk\":{}}}",
                json_escape(mc.name),
                json_escape(pack_inval ? "pack_inval" : "default"),
                json_escape(br.status),
                br.err_no,
                br.entries.size(),
                by_name.size(),
                cmp_rep(rep_reg),
                cmp_rep(rep_dir),
                cmp_rep(rep_lnk)
            );
        }
    }
    mask_sweep_json += ']';

    // 5. 3-API comparison across all entries in dir_path (bulk vs getattrlistat vs fstatat)
    struct attrlist full_single_req  = full_req;
    full_single_req.commonattr      &= ~ATTR_CMN_ERROR;

    std::string entries_json = "[";
    std::map<std::string, std::optional<uint64_t>> pass1_fileids;
    for (std::size_t idx = 0; idx < full_bulk.entries.size(); ++idx) {
        if (idx > 0) {
            entries_json += ',';
        }
        const DecodedAttrRecord& br = full_bulk.entries[idx];
        const std::string nm        = br.name.value_or("");
        pass1_fileids[nm]           = br.fileid;

        const SingleAtResult sr =
            query_single_at(dir_fd.get(), nm.c_str(), full_single_req, false, kAttrBufSize);
        const bool bulk_single_match =
            sr.status == "ok" && sr.record.has_value() && full_records_match(br, *sr.record);

        struct stat st{};
        errno            = 0;
        const int st_rc  = ::fstatat(dir_fd.get(), nm.c_str(), &st, AT_SYMLINK_NOFOLLOW);
        const int st_err = st_rc == 0 ? 0 : errno;

        const std::string fstatat_json =
            st_rc == 0
                ? std::format(
                      "{{\"errno\":0,\"type\":{},\"st_ino\":{},\"st_nlink\":{},\"st_size\":{},"
                      "\"st_blocks_bytes\":{},\"st_flags\":{},\"st_dev\":{}}}",
                      json_escape(mode_type_str(st.st_mode)),
                      static_cast<uint64_t>(st.st_ino),
                      static_cast<uint64_t>(st.st_nlink),
                      static_cast<int64_t>(st.st_size),
                      static_cast<uint64_t>(st.st_blocks) * 512ULL,
                      static_cast<uint32_t>(st.st_flags),
                      static_cast<int32_t>(st.st_dev)
                  )
                : std::format("{{\"errno\":{}}}", st_err);

        entries_json += std::format(
            "{{\"name\":{},\"bulk\":{{\"ret\":{},\"objtype\":{},\"flags\":{},\"fileid\":{},"
            "\"linkcount\":{},\"totalsize\":{},\"allocsize\":{},\"datalength\":{},"
            "\"dataallocsize\":{},\"rsrclength\":{},\"rsrcallocsize\":{},\"privatesize\":{},"
            "\"nofirmlinkpath\":{},\"realdevid\":{},\"cloneid\":{},\"ext_flags\":{},"
            "\"clone_refcnt\":{},\"entry_error\":{}}},"
            "\"single_status\":{},\"single_errno\":{},\"bulk_single_match\":{},"
            "\"fstatat\":{}}}",
            json_escape(nm),
            json_mask_obj(br.returned),
            json_opt_num(br.objtype),
            json_opt_num(br.flags),
            json_opt_num(br.fileid),
            json_opt_num(br.linkcount),
            json_opt_num(br.totalsize),
            json_opt_num(br.allocsize),
            json_opt_num(br.datalength),
            json_opt_num(br.dataallocsize),
            json_opt_num(br.rsrclength),
            json_opt_num(br.rsrcallocsize),
            json_opt_num(br.privatesize),
            json_opt_str(br.nofirmlinkpath),
            json_opt_num(br.realdevid),
            json_opt_num(br.cloneid),
            json_opt_num(br.ext_flags),
            json_opt_num(br.clone_refcnt),
            json_opt_num(br.entry_error),
            json_escape(sr.status),
            sr.err_no,
            bulk_single_match ? "true" : "false",
            fstatat_json
        );
    }
    entries_json += ']';

    // 6. Reopen fresh FD and verify fileid stability (and no duplicates/omissions)
    const BulkEnumResult reopen_bulk =
        enumerate_bulk_fresh(dir_path, minimal_req, false, kAttrBufSize);
    bool reopen_id_stable =
        (reopen_bulk.status == "ok") && (reopen_bulk.entries.size() == pass1_fileids.size());
    if (reopen_id_stable) {
        std::set<std::string> seen_reopen;
        for (const DecodedAttrRecord& r : reopen_bulk.entries) {
            const std::string nm = r.name.value_or("");
            if (!seen_reopen.insert(nm).second) {
                reopen_id_stable = false;
                break;
            }
            const auto it = pass1_fileids.find(nm);
            if (it == pass1_fileids.end() || it->second != r.fileid) {
                reopen_id_stable = false;
                break;
            }
        }
    }

    // 7. Optional denied-dir / denied-child probes
    std::string denied_json = "null";
    if (denied_dir != nullptr && denied_child != nullptr) {
        errno = 0;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX openat(2)
        const UniqueFd dfd(
            ::openat(dir_fd.get(), denied_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        );
        const int open_err = dfd.valid() ? 0 : errno;

        const SingleAtResult child_sr =
            query_single_at(dir_fd.get(), denied_child, single_base_req, false, kAttrBufSize);

        struct stat child_st{};
        errno = 0;
        const int child_st_rc =
            ::fstatat(dir_fd.get(), denied_child, &child_st, AT_SYMLINK_NOFOLLOW);
        const int child_st_err = child_st_rc == 0 ? 0 : errno;

        denied_json = std::format(
            "{{\"denied_dir\":{},\"openat_errno\":{},\"denied_child\":{},"
            "\"getattrlistat_status\":{},\"getattrlistat_errno\":{},\"fstatat_errno\":{}}}",
            json_escape(denied_dir),
            open_err,
            json_escape(denied_child),
            json_escape(child_sr.status),
            child_sr.err_no,
            child_st_err
        );
    }

    std::println(
        "{{\"vol_caps\":{},\"bulk_sweep\":{},\"single_sweep\":{},\"mask_sweep\":{},"
        "\"entries\":{},\"reopen_id_stable\":{},\"denied\":{}}}",
        vol_caps_json,
        bulk_sweep_json,
        single_sweep_json,
        mask_sweep_json,
        entries_json,
        reopen_id_stable ? "true" : "false",
        denied_json
    );
    return 0;
}

int run_g2_vanish(const char* dir_path, std::string_view mode) {
    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.commonattr  = ATTR_BULK_REQUIRED | ATTR_CMN_ERROR | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;

    struct attrlist single_req  = req;
    single_req.commonattr      &= ~ATTR_CMN_ERROR;

    if (mode == "after-bulk") {
        const BulkEnumResult br = enumerate_bulk_fresh(dir_path, req, false, kAttrBufSize);
        if (br.status != "ok") {
            std::println(stderr, "G2_VANISH FAIL: bulk failed: {}", br.error_message);
            return 1;
        }
        std::println("READY_AFTER_BULK entries={}", br.entries.size());
        (void)std::fflush(stdout);

        std::string ack;
        if (!std::getline(std::cin, ack)) {
            std::println(stderr, "G2_VANISH FAIL: EOF waiting for GO");
            return 1;
        }

        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
        const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!dir_fd.valid()) {
            std::println(stderr, "G2_VANISH FAIL: open({}) failed: errno={}", dir_path, errno);
            return 1;
        }

        std::string out = "{\"mode\":\"after-bulk\",\"entries\":[";
        for (std::size_t i = 0; i < br.entries.size(); ++i) {
            if (i > 0) {
                out += ',';
            }
            const std::string nm = br.entries[i].name.value_or("");
            const SingleAtResult sr =
                query_single_at(dir_fd.get(), nm.c_str(), single_req, false, kAttrBufSize);
            struct stat st{};
            errno             = 0;
            const int st_rc   = ::fstatat(dir_fd.get(), nm.c_str(), &st, AT_SYMLINK_NOFOLLOW);
            const int st_err  = st_rc == 0 ? 0 : errno;
            out              += std::format(
                "{{\"name\":{},\"single_status\":{},\"single_errno\":{},\"fstatat_errno\":{}}}",
                json_escape(nm),
                json_escape(sr.status),
                sr.err_no,
                st_err
            );
        }
        out += "]}";
        std::println("{}", out);
        return 0;
    }

    if (mode == "after-batch1") {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
        const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!dir_fd.valid()) {
            std::println(stderr, "G2_VANISH FAIL: open({}) failed: errno={}", dir_path, errno);
            return 1;
        }
        // Small buffer forces multiple batches on a 12-entry directory.
        alignas(8) std::array<std::byte, 256> small_buf{};
        std::vector<DecodedAttrRecord> all;
        std::size_t batches = 0;
        bool paused         = false;

        for (;;) {
            errno       = 0;
            const int n = ::getattrlistbulk(
                dir_fd.get(),
                &req,
                small_buf.data(),
                small_buf.size(),
                FSOPT_ATTR_CMN_EXTENDED
            );
            if (n < 0) {
                const int err = errno;
                std::println(stderr, "G2_VANISH FAIL: getattrlistbulk errno={}", err);
                return 1;
            }
            if (n == 0) {
                break;
            }
            ++batches;
            ByteCursor cur(small_buf);
            std::string batch_names;
            for (int i = 0; i < n; ++i) {
                auto rec = decode_attr_record(
                    cur,
                    req,
                    DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
                );
                if (!rec.has_value()) {
                    std::println(stderr, "G2_VANISH FAIL: decode error: {}", rec.error().message);
                    return 1;
                }
                if (i > 0) {
                    batch_names += ',';
                }
                batch_names += rec->name.value_or("");
                all.push_back(std::move(*rec));
            }
            if (!paused) {
                paused = true;
                std::println("READY_AFTER_BATCH1 count={} names={}", n, batch_names);
                (void)std::fflush(stdout);
                std::string ack;
                if (!std::getline(std::cin, ack)) {
                    std::println(stderr, "G2_VANISH FAIL: EOF waiting for GO");
                    return 1;
                }
            }
        }

        std::string out =
            std::format("{{\"mode\":\"after-batch1\",\"batches\":{},\"entries\":[", batches);
        for (std::size_t i = 0; i < all.size(); ++i) {
            if (i > 0) {
                out += ',';
            }
            out += std::format(
                "{{\"name\":{},\"entry_error\":{}}}",
                json_escape(all[i].name.value_or("")),
                json_opt_num(all[i].entry_error)
            );
        }
        out += "]}";
        std::println("{}", out);
        return 0;
    }

    std::println(stderr, "usage: phase0_probe g2-vanish <dir_path> <after-bulk|after-batch1>");
    return 64;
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
            if (cmd == "g2-sweep") {
                if ((argc != 3 && argc != 5) || args[2] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g2-sweep <dir_path> [<denied_dir> <denied_child>]"
                    );
                    return 64;
                }
                const char* denied_dir              = (argc == 5) ? args[3] : nullptr;
                const char* denied_child            = (argc == 5) ? args[4] : nullptr;
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return run_g2_sweep(args[2], denied_dir, denied_child);
                });
            }
            if (cmd == "g2-vanish") {
                if (argc != 4 || args[2] == nullptr || args[3] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g2-vanish <dir_path> <after-bulk|after-batch1>"
                    );
                    return 64;
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return run_g2_vanish(args[2], args[3]);
                });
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
