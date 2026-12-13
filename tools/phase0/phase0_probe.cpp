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
#include <thread>
#include <vector>

#include "core/byte_cursor.hpp"
#include "core/unique_fd.hpp"

namespace {

using apfsdu::ByteCursor;
using apfsdu::CursorError;
using apfsdu::UniqueFd;

constexpr std::size_t kAttrBufSize = 65536;

std::string errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

// ============================================================================
// G1: Nonmaterialization and atime guards (fail-closed, before any path lookup)
// ============================================================================

struct PolicyCheck {
    int type;
    int expected_value;
    const char* name;
};

constexpr PolicyCheck kGuardPolicies[] = {
    {
        .type           = IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        .expected_value = IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        .name           = "VFS_MATERIALIZE_DATALESS_FILES",
    },
    {
        .type           = IOPOL_TYPE_VFS_ATIME_UPDATES,
        .expected_value = IOPOL_ATIME_UPDATES_OFF,
        .name           = "VFS_ATIME_UPDATES",
    },
};

bool set_and_verify_policy(const char* actor, int scope, const char* scope_name) {
    for (const PolicyCheck& pol : kGuardPolicies) {
        errno = 0;
        if (::setiopolicy_np(pol.type, scope, pol.expected_value) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "G1 FAIL: {} setiopolicy_np({}, {}, {}) failed: errno={} ({})",
                actor,
                pol.name,
                scope_name,
                pol.expected_value,
                err,
                errno_message(err)
            );
            return false;
        }
        errno              = 0;
        const int readback = ::getiopolicy_np(pol.type, scope);
        if (readback != pol.expected_value) {
            const int err = errno;
            std::println(
                stderr,
                "G1 FAIL: {} getiopolicy_np({}, {}) returned {} (expected {}, errno={})",
                actor,
                pol.name,
                scope_name,
                readback,
                pol.expected_value,
                err
            );
            return false;
        }
        std::println(
            "G1 actor={} scope={} policy={} set={} readback={} status=OK",
            actor,
            scope_name,
            pol.name,
            pol.expected_value,
            readback
        );
    }
    return true;
}

bool verify_policy_readback_only(const char* actor, int scope, const char* scope_name) {
    for (const PolicyCheck& pol : kGuardPolicies) {
        errno              = 0;
        const int readback = ::getiopolicy_np(pol.type, scope);
        if (readback != pol.expected_value) {
            const int err = errno;
            std::println(
                stderr,
                "G1 FAIL: {} getiopolicy_np({}, {}) readback={} (expected {}, errno={})",
                actor,
                pol.name,
                scope_name,
                readback,
                pol.expected_value,
                err
            );
            return false;
        }
        std::println(
            "G1 actor={} scope={} policy={} readback={} status=OK",
            actor,
            scope_name,
            pol.name,
            readback
        );
    }
    return true;
}

bool run_g1_guards() {
    if (!set_and_verify_policy("main", IOPOL_SCOPE_PROCESS, "PROCESS")) {
        return false;
    }
    if (!set_and_verify_policy("main", IOPOL_SCOPE_THREAD, "THREAD")) {
        return false;
    }

    bool worker_ok = false;
    std::thread worker([&worker_ok]() {
        const bool proc_ok = verify_policy_readback_only("worker", IOPOL_SCOPE_PROCESS, "PROCESS");
        const bool thr_ok  = set_and_verify_policy("worker", IOPOL_SCOPE_THREAD, "THREAD");
        worker_ok          = proc_ok && thr_ok;
    });
    worker.join();

    if (!worker_ok) {
        return false;
    }
    std::println("G1 uid={} status=PASS", static_cast<unsigned>(::getuid()));
    return true;
}

// ============================================================================
// Wire decoder for getattrlist / getattrlistbulk via ByteCursor
// ============================================================================

struct DecodedAttrRecord {
    uint32_t record_len = 0;
    attribute_set_t returned{};
    std::optional<uint32_t> entry_error;
    std::optional<std::string> name;
    std::optional<fsobj_type_t> objtype;
    std::optional<uint32_t> flags;
    std::optional<uint64_t> fileid;
    std::optional<uint32_t> mountstatus;
    std::optional<uint32_t> linkcount;
    std::optional<off_t> totalsize;
    std::optional<off_t> allocsize;
    std::optional<off_t> privatesize;
    std::optional<dev_t> realdevid;
    std::optional<fsid_t> realfsid;
    std::optional<uint64_t> cloneid;
    std::optional<uint64_t> ext_flags;
    std::optional<uint32_t> clone_refcnt;
};

struct DecodeError {
    std::string message;
};

const char* cursor_error_str(CursorError err) {
    switch (err) {
        case CursorError::out_of_bounds    : return "out_of_bounds";
        case CursorError::invalid_alignment: return "invalid_alignment";
    }
    return "unknown";
}

std::expected<std::string, DecodeError> decode_cstr_name(std::span<const std::byte> slice) {
    if (slice.empty()) {
        return std::unexpected(DecodeError{"empty ATTR_CMN_NAME slice"});
    }
    if (slice.back() != std::byte{0}) {
        return std::unexpected(DecodeError{"ATTR_CMN_NAME missing NUL terminator"});
    }
    const std::span<const std::byte> body = slice.first(slice.size() - 1);
    std::string out;
    out.reserve(body.size());
    for (const std::byte b : body) {
        if (b == std::byte{0}) {
            return std::unexpected(DecodeError{"ATTR_CMN_NAME contains embedded NUL"});
        }
        out.push_back(static_cast<char>(std::to_integer<unsigned char>(b)));
    }
    return out;
}

template <typename T>
std::expected<void, DecodeError> decode_field(
    ByteCursor& cur,
    attrgroup_t pack_mask,
    attrgroup_t ret_mask,
    attrgroup_t bit,
    std::optional<T>& dst,
    const char* field_name
) {
    if ((pack_mask & bit) == 0) {
        return {};
    }
    if ((cur.position() % 4) != 0) {
        return std::unexpected(DecodeError{std::format("unaligned cursor before {}", field_name)});
    }
    const auto val = cur.read<T>();
    if (!val.has_value()) {
        return std::unexpected(
            DecodeError{
                std::format("failed reading {}: {}", field_name, cursor_error_str(val.error()))
            }
        );
    }
    if ((ret_mask & bit) != 0) {
        dst = *val;
    }
    return {};
}

std::expected<DecodedAttrRecord, DecodeError> decode_attr_record(
    ByteCursor& buf_cursor,
    const struct attrlist& req,
    bool pack_inval,
    bool is_bulk
) {
    if (is_bulk && (buf_cursor.position() % 8) != 0) {
        return std::unexpected(DecodeError{"bulk record start not 8-byte aligned"});
    }
    if ((buf_cursor.position() % 4) != 0) {
        return std::unexpected(DecodeError{"record start not 4-byte aligned"});
    }

    ByteCursor peek      = buf_cursor;
    const auto len_check = peek.read<uint32_t>();
    if (!len_check.has_value()) {
        return std::unexpected(
            DecodeError{
                std::format("missing record length: {}", cursor_error_str(len_check.error()))
            }
        );
    }
    const uint32_t rec_len              = *len_check;
    constexpr std::size_t kMinRecordLen = sizeof(uint32_t) + sizeof(attribute_set_t);
    if (rec_len < kMinRecordLen) {
        return std::unexpected(DecodeError{"record length smaller than header"});
    }
    if (rec_len > buf_cursor.remaining()) {
        return std::unexpected(DecodeError{"record length exceeds buffer"});
    }

    auto rec_cur_exp = buf_cursor.subcursor(rec_len);
    if (!rec_cur_exp.has_value()) {
        return std::unexpected(
            DecodeError{std::format("subcursor failed: {}", cursor_error_str(rec_cur_exp.error()))}
        );
    }
    ByteCursor rec_cur = *rec_cur_exp;

    DecodedAttrRecord out;
    const auto len_read = rec_cur.read<uint32_t>();
    if (!len_read.has_value()) {
        return std::unexpected(DecodeError{"failed reading record_len"});
    }
    out.record_len = *len_read;

    const auto ret_read = rec_cur.read<attribute_set_t>();
    if (!ret_read.has_value()) {
        return std::unexpected(DecodeError{"failed reading ATTR_CMN_RETURNED_ATTRS"});
    }
    out.returned = *ret_read;

    const attrgroup_t cmn_pack = pack_inval ? req.commonattr : out.returned.commonattr;
    const attrgroup_t ext_pack = pack_inval ? req.forkattr : out.returned.forkattr;

    // In getattrlistbulk(2), ATTR_CMN_ERROR immediately follows ATTR_CMN_RETURNED_ATTRS.
    if (const auto r = decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_ERROR,
            out.entry_error,
            "ATTR_CMN_ERROR"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    std::size_t name_ref_offset = 0;
    std::optional<attrreference_t> name_ref;
    if ((cmn_pack & ATTR_CMN_NAME) != 0) {
        if ((rec_cur.position() % 4) != 0) {
            return std::unexpected(DecodeError{"unaligned cursor before ATTR_CMN_NAME"});
        }
        if ((out.returned.commonattr & ATTR_CMN_NAME) != 0) {
            name_ref_offset      = rec_cur.position();
            const auto ref_value = rec_cur.read<attrreference_t>();
            if (!ref_value.has_value()) {
                return std::unexpected(
                    DecodeError{std::format(
                        "failed reading ATTR_CMN_NAME: {}",
                        cursor_error_str(ref_value.error())
                    )}
                );
            }
            name_ref = *ref_value;
        } else if (
            const auto skipped = rec_cur.skip(sizeof(attrreference_t)); !skipped.has_value()
        ) {
            return std::unexpected(
                DecodeError{std::format(
                    "failed skipping ATTR_CMN_NAME placeholder: {}",
                    cursor_error_str(skipped.error())
                )}
            );
        }
    }

    const auto resolve_name = [&](std::size_t fixed_end) -> std::expected<void, DecodeError> {
        if (!name_ref.has_value()) {
            return {};
        }
        const auto name_slice = rec_cur.slice_attrref(name_ref_offset, *name_ref);
        if (!name_slice.has_value()) {
            return std::unexpected(
                DecodeError{std::format(
                    "ATTR_CMN_NAME attrref error: {}",
                    cursor_error_str(name_slice.error())
                )}
            );
        }
        // Variable data must not overlap the header or decoded fixed fields.
        // Note: target > fixed_end is valid (e.g., default getattrlistbulk leaves a
        // 4-byte gap for an omitted ATTR_CMN_ERROR slot, and error records can leave
        // trailing fixed placeholders).
        if (name_ref->attr_dataoffset < 0) {
            return std::unexpected(
                DecodeError{std::format(
                    "ATTR_CMN_NAME negative offset {} overlaps fixed area",
                    name_ref->attr_dataoffset
                )}
            );
        }
        const std::size_t target =
            name_ref_offset + static_cast<std::size_t>(name_ref->attr_dataoffset);
        if (target < fixed_end) {
            return std::unexpected(
                DecodeError{std::format(
                    "ATTR_CMN_NAME target {} precedes fixed area end {}",
                    target,
                    fixed_end
                )}
            );
        }
        const auto decoded = decode_cstr_name(*name_slice);
        if (!decoded.has_value()) {
            return std::unexpected(decoded.error());
        }
        out.name = *decoded;
        return {};
    };

    // Per getattrlistbulk(2) and XNU get_error_attributes(), a non-zero per-entry
    // ATTR_CMN_ERROR record may omit ATTR_CMN_OBJTYPE and other fields; surface the
    // error (and name, if returned) before selecting a directory or file layout.
    if (out.entry_error.has_value() && *out.entry_error != 0) {
        if (const auto r = resolve_name(rec_cur.position()); !r.has_value()) {
            return std::unexpected(r.error());
        }
        return out;
    }

    if (const auto r = decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_OBJTYPE,
            out.objtype,
            "ATTR_CMN_OBJTYPE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_FLAGS,
            out.flags,
            "ATTR_CMN_FLAGS"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_FILEID,
            out.fileid,
            "ATTR_CMN_FILEID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    // In XNU vfs_attrlist, dirattr is only packed for VDIR objects and fileattr
    // is only packed for non-VDIR objects, even under FSOPT_PACK_INVAL_ATTRS.
    if (pack_inval && (req.dirattr != 0 || req.fileattr != 0) && !out.objtype.has_value()) {
        return std::unexpected(
            DecodeError{std::format(
                "missing ATTR_CMN_OBJTYPE in pack_inval mode (ret.cmn=0x{:08x})",
                out.returned.commonattr
            )}
        );
    }
    const bool is_dir           = out.objtype.has_value() && (*out.objtype == VDIR);
    const attrgroup_t dir_pack  = (pack_inval && is_dir) ? req.dirattr : out.returned.dirattr;
    const attrgroup_t file_pack = (pack_inval && !is_dir) ? req.fileattr : out.returned.fileattr;

    // Directory attributes
    if (const auto r = decode_field(
            rec_cur,
            dir_pack,
            out.returned.dirattr,
            ATTR_DIR_MOUNTSTATUS,
            out.mountstatus,
            "ATTR_DIR_MOUNTSTATUS"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    // File attributes
    if (const auto r = decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_LINKCOUNT,
            out.linkcount,
            "ATTR_FILE_LINKCOUNT"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_TOTALSIZE,
            out.totalsize,
            "ATTR_FILE_TOTALSIZE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_ALLOCSIZE,
            out.allocsize,
            "ATTR_FILE_ALLOCSIZE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    // Extended common attributes (passed in forkattr with FSOPT_ATTR_CMN_EXTENDED)
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_PRIVATESIZE,
            out.privatesize,
            "ATTR_CMNEXT_PRIVATESIZE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_REALDEVID,
            out.realdevid,
            "ATTR_CMNEXT_REALDEVID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_REALFSID,
            out.realfsid,
            "ATTR_CMNEXT_REALFSID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_CLONEID,
            out.cloneid,
            "ATTR_CMNEXT_CLONEID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_EXT_FLAGS,
            out.ext_flags,
            "ATTR_CMNEXT_EXT_FLAGS"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = decode_field(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_CLONE_REFCNT,
            out.clone_refcnt,
            "ATTR_CMNEXT_CLONE_REFCNT"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    if (const auto r = resolve_name(rec_cur.position()); !r.has_value()) {
        return std::unexpected(r.error());
    }

    return out;
}

std::expected<DecodedAttrRecord, DecodeError>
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
            DecodeError{
                std::format("getattrlist({}) failed: errno={} ({})", path, err, errno_message(err))
            }
        );
    }

    ByteCursor cur(std::span<const std::byte>{buf});
    return decode_attr_record(cur, req, pack_inval, false);
}

struct BulkSearchResult {
    DecodedAttrRecord target;
    std::size_t total_entries = 0;
    std::size_t batches       = 0;
};

std::expected<BulkSearchResult, DecodeError> query_bulk_find(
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
            DecodeError{
                std::format("open({}) failed: errno={} ({})", dir_path, err, errno_message(err))
            }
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
                DecodeError{std::format(
                    "getattrlistbulk({}) failed: errno={} ({})",
                    dir_path,
                    err,
                    errno_message(err)
                )}
            );
        }
        if (n == 0) {
            break;
        }
        ++result.batches;
        ByteCursor cur(std::span<const std::byte>{buf});
        for (int i = 0; i < n; ++i) {
            const auto rec = decode_attr_record(cur, req, pack_inval, true);
            if (!rec.has_value()) {
                return std::unexpected(rec.error());
            }
            ++result.total_entries;
            if (rec->name.has_value() && *rec->name == target_name) {
                result.target = *rec;
                found         = true;
            }
        }
    }

    if (!found) {
        return std::unexpected(
            DecodeError{std::format("target entry '{}' not found in {}", target_name, dir_path)}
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
        " name={} objtype={} flags=0x{:08x} fileid={}"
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
        r.flags.value_or(0),
        r.fileid.value_or(0),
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
        std::println(stderr, "G2 FAIL (single default): {}", s_def.error().message);
        return false;
    }
    const auto s_inv = query_single("/bin/ls", single_req, true);
    if (!s_inv.has_value()) {
        std::println(stderr, "G2 FAIL (single pack_inval): {}", s_inv.error().message);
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
        std::println(stderr, "G2 FAIL (bulk default): {}", b_def.error().message);
        return false;
    }
    const auto b_inv = query_bulk_find("/bin", "ls", bulk_req, true);
    if (!b_inv.has_value()) {
        std::println(stderr, "G2 FAIL (bulk pack_inval): {}", b_inv.error().message);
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
            std::println(stderr, "G5 FAIL: {}", rec.error().message);
            return false;
        }

        std::println(
            "G5 identity path={} st_dev={} st_ino={} fileid={} flags=0x{:08x} sf_firmlink={}"
            " mntstatus=0x{:08x} realdevid={} realfsid={}",
            path,
            static_cast<int32_t>(st.st_dev),
            static_cast<uint64_t>(st.st_ino),
            rec->fileid.value_or(0),
            rec->flags.value_or(0),
            (rec->flags.value_or(0) & SF_FIRMLINK) != 0 ? 1 : 0,
            rec->mountstatus.value_or(0),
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
            std::println(
                stderr,
                "G5 FAIL (single {}): {}",
                fc.full_path,
                single_rec.error().message
            );
            return false;
        }
        const auto bulk_res = query_bulk_find("/", fc.entry_name, bulk_req, false);
        if (!bulk_res.has_value()) {
            std::println(stderr, "G5 FAIL (bulk {}): {}", fc.full_path, bulk_res.error().message);
            return false;
        }
        const DecodedAttrRecord& br = bulk_res->target;
        const DecodedAttrRecord& sr = *single_rec;

        std::println(
            "G5 firmlink_cmp path={} via=parent_bulk fileid={} flags=0x{:08x} sf_firmlink={}"
            " mntstatus=0x{:08x} realdevid={} realfsid={}",
            fc.full_path,
            br.fileid.value_or(0),
            br.flags.value_or(0),
            (br.flags.value_or(0) & SF_FIRMLINK) != 0 ? 1 : 0,
            br.mountstatus.value_or(0),
            fmt_opt(br.realdevid),
            fmt_fsid(br.realfsid)
        );
        std::println(
            "G5 firmlink_cmp path={} via=single_nofollow fileid={} flags=0x{:08x} sf_firmlink={}"
            " mntstatus=0x{:08x} realdevid={} realfsid={}",
            fc.full_path,
            sr.fileid.value_or(0),
            sr.flags.value_or(0),
            (sr.flags.value_or(0) & SF_FIRMLINK) != 0 ? 1 : 0,
            sr.mountstatus.value_or(0),
            fmt_opt(sr.realdevid),
            fmt_fsid(sr.realfsid)
        );
    }

    std::println("G5 status=PASS");
    return true;
}

}  // namespace

int main() {
    try {
        // G1 MUST run before any path lookup or filesystem call.
        if (!run_g1_guards()) {
            return 1;
        }
        if (!run_g2_probe()) {
            return 2;
        }
        if (!run_g5_probe()) {
            return 3;
        }
        return 0;
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "phase0_probe: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "phase0_probe: unknown unhandled exception\n");
        return 1;
    }
}
