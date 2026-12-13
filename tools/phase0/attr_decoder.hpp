#pragma once

#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vnode.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "core/byte_cursor.hpp"

namespace apfsdu::phase0 {

// Phase 0 investigative wire decoder for Darwin getattrlist(2) / getattrlistbulk(2).
// Decodes wire fields via apfsdu::ByteCursor without applying production accounting
// policies (e.g., signed off_t values are preserved verbatim for observation).

static_assert(sizeof(struct timespec) == 16);
static_assert(offsetof(struct timespec, tv_sec) == 0);
static_assert(offsetof(struct timespec, tv_nsec) == 8);

inline constexpr attrgroup_t kSupportedCommonAttrs =
    ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_FSID
    | ATTR_CMN_OBJTYPE | ATTR_CMN_CHGTIME | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;

inline constexpr attrgroup_t kSupportedDirAttrs = ATTR_DIR_MOUNTSTATUS;

inline constexpr attrgroup_t kSupportedFileAttrs =
    ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH
    | ATTR_FILE_DATAALLOCSIZE | ATTR_FILE_RSRCLENGTH | ATTR_FILE_RSRCALLOCSIZE;

inline constexpr attrgroup_t kSupportedExtAttrs =
    ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID
    | ATTR_CMNEXT_REALFSID | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS | ATTR_CMNEXT_CLONE_REFCNT;

struct DecodedAttrRecord {
    uint32_t record_len = 0;
    attribute_set_t returned{};
    std::optional<uint32_t> entry_error;
    std::optional<std::string> name;
    std::optional<dev_t> devid;
    std::optional<fsid_t> fsid;
    std::optional<fsobj_type_t> objtype;
    std::optional<struct timespec> chgtime;
    std::optional<uint32_t> flags;
    std::optional<uint64_t> fileid;
    std::optional<uint32_t> mountstatus;
    std::optional<uint32_t> linkcount;
    std::optional<off_t> totalsize;
    std::optional<off_t> allocsize;
    std::optional<off_t> datalength;
    std::optional<off_t> dataallocsize;
    std::optional<off_t> rsrclength;
    std::optional<off_t> rsrcallocsize;
    std::optional<off_t> privatesize;
    std::optional<std::string> nofirmlinkpath;
    std::optional<dev_t> realdevid;
    std::optional<fsid_t> realfsid;
    std::optional<uint64_t> cloneid;
    std::optional<uint64_t> ext_flags;
    std::optional<uint32_t> clone_refcnt;
};

enum class DecodeStatus {
    insufficient_buffer,
    malformed,
};

struct DecodeFailure {
    DecodeStatus status    = DecodeStatus::malformed;
    uint32_t required_size = 0;
    std::string message;
};

struct DecodeOptions {
    bool pack_inval      = false;
    bool is_bulk         = false;
    bool report_fullsize = false;
};

namespace detail {

[[nodiscard]] inline const char* cursor_error_str(CursorError err) noexcept {
    switch (err) {
        case CursorError::out_of_bounds    : return "out_of_bounds";
        case CursorError::invalid_alignment: return "invalid_alignment";
    }
    return "unknown";
}

[[nodiscard]] inline std::expected<std::string, DecodeFailure>
decode_cstr_attr(std::span<const std::byte> slice, const char* field_name) {
    if (slice.empty()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format("empty {} slice", field_name),
            }
        );
    }
    if (slice.back() != std::byte{0}) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format("{} missing NUL terminator", field_name),
            }
        );
    }
    const std::span<const std::byte> body = slice.first(slice.size() - 1);
    std::string out;
    out.reserve(body.size());
    for (const std::byte b : body) {
        if (b == std::byte{0}) {
            return std::unexpected(
                DecodeFailure{
                    .status  = DecodeStatus::malformed,
                    .message = std::format("{} contains embedded NUL", field_name),
                }
            );
        }
        out.push_back(static_cast<char>(std::to_integer<unsigned char>(b)));
    }
    return out;
}

template <typename T>
[[nodiscard]] inline std::expected<void, DecodeFailure> decode_field(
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
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format("unaligned cursor before {}", field_name),
            }
        );
    }
    const auto val = cur.read<T>();
    if (!val.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status = DecodeStatus::malformed,
                .message =
                    std::format("failed reading {}: {}", field_name, cursor_error_str(val.error())),
            }
        );
    }
    if ((ret_mask & bit) != 0) {
        dst = *val;
    }
    return {};
}

struct PendingAttrRef {
    std::size_t field_offset = 0;
    attrreference_t ref{};
};

[[nodiscard]] inline std::expected<void, DecodeFailure> read_pending_attrref(
    ByteCursor& cur,
    attrgroup_t pack_mask,
    attrgroup_t ret_mask,
    attrgroup_t bit,
    std::optional<PendingAttrRef>& dst,
    const char* field_name
) {
    if ((pack_mask & bit) == 0) {
        return {};
    }
    if ((cur.position() % 4) != 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format("unaligned cursor before {}", field_name),
            }
        );
    }
    if ((ret_mask & bit) != 0) {
        const std::size_t field_offset = cur.position();
        const auto ref_val             = cur.read<attrreference_t>();
        if (!ref_val.has_value()) {
            return std::unexpected(
                DecodeFailure{
                    .status  = DecodeStatus::malformed,
                    .message = std::format(
                        "failed reading {}: {}",
                        field_name,
                        cursor_error_str(ref_val.error())
                    ),
                }
            );
        }
        dst = PendingAttrRef{.field_offset = field_offset, .ref = *ref_val};
        return {};
    }
    if (const auto skipped = cur.skip(sizeof(attrreference_t)); !skipped.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "failed skipping {} placeholder: {}",
                    field_name,
                    cursor_error_str(skipped.error())
                ),
            }
        );
    }
    return {};
}

[[nodiscard]] inline std::expected<void, DecodeFailure> resolve_cstr_attrref(
    const ByteCursor& rec_cur,
    const std::optional<PendingAttrRef>& pending,
    std::size_t fixed_end,
    const char* field_name,
    std::optional<std::string>& dst
) {
    if (!pending.has_value()) {
        return {};
    }
    const auto slice = rec_cur.slice_attrref(pending->field_offset, pending->ref);
    if (!slice.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::
                    format("{} attrref error: {}", field_name, cursor_error_str(slice.error())),
            }
        );
    }
    // Variable data must not overlap the header or decoded fixed fields.
    // Note: target > fixed_end is valid (e.g., default getattrlistbulk leaves a
    // 4-byte gap for an omitted ATTR_CMN_ERROR slot, and error records can leave
    // trailing fixed placeholders).
    if (pending->ref.attr_dataoffset < 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "{} negative offset {} overlaps fixed area",
                    field_name,
                    pending->ref.attr_dataoffset
                ),
            }
        );
    }
    const std::size_t target =
        pending->field_offset + static_cast<std::size_t>(pending->ref.attr_dataoffset);
    if (target < fixed_end) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "{} target {} precedes fixed area end {}",
                    field_name,
                    target,
                    fixed_end
                ),
            }
        );
    }
    const auto decoded = decode_cstr_attr(*slice, field_name);
    if (!decoded.has_value()) {
        return std::unexpected(decoded.error());
    }
    dst = *decoded;
    return {};
}

}  // namespace detail

[[nodiscard]] inline std::expected<DecodedAttrRecord, DecodeFailure>
decode_attr_record(ByteCursor& buf_cursor, const struct attrlist& req, DecodeOptions opts) {
    if ((req.commonattr & ATTR_CMN_RETURNED_ATTRS) == 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = "request missing ATTR_CMN_RETURNED_ATTRS",
            }
        );
    }
    if ((req.commonattr & ~kSupportedCommonAttrs) != 0 || req.volattr != 0
        || (req.dirattr & ~kSupportedDirAttrs) != 0 || (req.fileattr & ~kSupportedFileAttrs) != 0
        || (req.forkattr & ~kSupportedExtAttrs) != 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "unsupported requested attr bits "
                    "(cmn=0x{:08x},vol=0x{:08x},dir=0x{:08x},file=0x{:08x},ext=0x{:08x})",
                    req.commonattr,
                    req.volattr,
                    req.dirattr,
                    req.fileattr,
                    req.forkattr
                ),
            }
        );
    }

    if (opts.is_bulk && (buf_cursor.position() % 8) != 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = "bulk record start not 8-byte aligned",
            }
        );
    }
    if ((buf_cursor.position() % 4) != 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = "record start not 4-byte aligned",
            }
        );
    }

    ByteCursor next_cursor = buf_cursor;
    const auto len_check   = next_cursor.read<uint32_t>();
    if (!len_check.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "missing record length: {}",
                    detail::cursor_error_str(len_check.error())
                ),
            }
        );
    }
    const uint32_t rec_len              = *len_check;
    constexpr std::size_t kMinRecordLen = sizeof(uint32_t) + sizeof(attribute_set_t);
    if (rec_len < kMinRecordLen) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format("record length {} smaller than header", rec_len),
            }
        );
    }
    if (rec_len > buf_cursor.remaining()) {
        if (!opts.is_bulk && opts.report_fullsize) {
            return std::unexpected(
                DecodeFailure{
                    .status        = DecodeStatus::insufficient_buffer,
                    .required_size = rec_len,
                    .message       = std::format(
                        "FSOPT_REPORT_FULLSIZE requires {} bytes (buffer has {})",
                        rec_len,
                        buf_cursor.remaining()
                    ),
                }
            );
        }
        return std::unexpected(
            DecodeFailure{
                .status        = DecodeStatus::malformed,
                .required_size = rec_len,
                .message       = std::format(
                    "record length {} exceeds remaining buffer {}",
                    rec_len,
                    buf_cursor.remaining()
                ),
            }
        );
    }

    // Rewind next_cursor to record start and carve out the exact record slice.
    // buf_cursor is only updated once the entire record decodes cleanly.
    next_cursor      = buf_cursor;
    auto rec_cur_exp = next_cursor.subcursor(rec_len);
    if (!rec_cur_exp.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::
                    format("subcursor failed: {}", detail::cursor_error_str(rec_cur_exp.error())),
            }
        );
    }
    ByteCursor rec_cur = *rec_cur_exp;

    DecodedAttrRecord out;
    const auto len_read = rec_cur.read<uint32_t>();
    if (!len_read.has_value()) {
        return std::unexpected(
            DecodeFailure{.status = DecodeStatus::malformed, .message = "failed reading record_len"}
        );
    }
    out.record_len = *len_read;

    const auto ret_read = rec_cur.read<attribute_set_t>();
    if (!ret_read.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = "failed reading ATTR_CMN_RETURNED_ATTRS",
            }
        );
    }
    out.returned = *ret_read;

    if ((out.returned.commonattr & ATTR_CMN_RETURNED_ATTRS) == 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "returned.commonattr missing ATTR_CMN_RETURNED_ATTRS (cmn=0x{:08x})",
                    out.returned.commonattr
                ),
            }
        );
    }
    if ((out.returned.commonattr & ~req.commonattr) != 0
        || (out.returned.volattr & ~req.volattr) != 0 || (out.returned.dirattr & ~req.dirattr) != 0
        || (out.returned.fileattr & ~req.fileattr) != 0
        || (out.returned.forkattr & ~req.forkattr) != 0) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "unrequested returned attr bits "
                    "ret=(cmn=0x{:08x},vol=0x{:08x},dir=0x{:08x},file=0x{:08x},ext=0x{:08x}) "
                    "req=(cmn=0x{:08x},vol=0x{:08x},dir=0x{:08x},file=0x{:08x},ext=0x{:08x})",
                    out.returned.commonattr,
                    out.returned.volattr,
                    out.returned.dirattr,
                    out.returned.fileattr,
                    out.returned.forkattr,
                    req.commonattr,
                    req.volattr,
                    req.dirattr,
                    req.fileattr,
                    req.forkattr
                ),
            }
        );
    }

    const attrgroup_t cmn_pack = opts.pack_inval ? req.commonattr : out.returned.commonattr;
    const attrgroup_t ext_pack = opts.pack_inval ? req.forkattr : out.returned.forkattr;

    // In getattrlistbulk(2), ATTR_CMN_ERROR immediately follows ATTR_CMN_RETURNED_ATTRS.
    if (const auto r = detail::decode_field(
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

    // Per getattrlistbulk(2) and XNU get_error_attributes(), a non-zero per-entry
    // ATTR_CMN_ERROR record may omit ATTR_CMN_NAME, ATTR_CMN_OBJTYPE, and other
    // fields even under FSOPT_PACK_INVAL_ATTRS; surface the error (and name, only
    // if actually returned) before selecting a directory or file layout.
    if (out.entry_error.has_value() && *out.entry_error != 0) {
        std::optional<detail::PendingAttrRef> err_name_ref;
        if (const auto r = detail::read_pending_attrref(
                rec_cur,
                out.returned.commonattr,
                out.returned.commonattr,
                ATTR_CMN_NAME,
                err_name_ref,
                "ATTR_CMN_NAME"
            );
            !r.has_value()) {
            return std::unexpected(r.error());
        }
        if (const auto r = detail::resolve_cstr_attrref(
                rec_cur,
                err_name_ref,
                rec_cur.position(),
                "ATTR_CMN_NAME",
                out.name
            );
            !r.has_value()) {
            return std::unexpected(r.error());
        }
        buf_cursor = next_cursor;
        return out;
    }

    std::optional<detail::PendingAttrRef> name_ref;
    if (const auto r = detail::read_pending_attrref(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_NAME,
            name_ref,
            "ATTR_CMN_NAME"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    if (const auto r = detail::decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_DEVID,
            out.devid,
            "ATTR_CMN_DEVID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_FSID,
            out.fsid,
            "ATTR_CMN_FSID"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
            rec_cur,
            cmn_pack,
            out.returned.commonattr,
            ATTR_CMN_CHGTIME,
            out.chgtime,
            "ATTR_CMN_CHGTIME"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (opts.pack_inval && (req.dirattr != 0 || req.fileattr != 0) && !out.objtype.has_value()) {
        return std::unexpected(
            DecodeFailure{
                .status  = DecodeStatus::malformed,
                .message = std::format(
                    "missing ATTR_CMN_OBJTYPE in pack_inval mode (ret.cmn=0x{:08x})",
                    out.returned.commonattr
                ),
            }
        );
    }
    const bool is_dir          = out.objtype.has_value() && (*out.objtype == VDIR);
    const attrgroup_t dir_pack = (opts.pack_inval && is_dir) ? req.dirattr : out.returned.dirattr;
    const attrgroup_t file_pack =
        (opts.pack_inval && !is_dir) ? req.fileattr : out.returned.fileattr;

    // Directory attributes
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_DATALENGTH,
            out.datalength,
            "ATTR_FILE_DATALENGTH"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_DATAALLOCSIZE,
            out.dataallocsize,
            "ATTR_FILE_DATAALLOCSIZE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_RSRCLENGTH,
            out.rsrclength,
            "ATTR_FILE_RSRCLENGTH"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::decode_field(
            rec_cur,
            file_pack,
            out.returned.fileattr,
            ATTR_FILE_RSRCALLOCSIZE,
            out.rsrcallocsize,
            "ATTR_FILE_RSRCALLOCSIZE"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    // Extended common attributes (passed in forkattr with FSOPT_ATTR_CMN_EXTENDED)
    if (const auto r = detail::decode_field(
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

    std::optional<detail::PendingAttrRef> nofirmlinkpath_ref;
    if (const auto r = detail::read_pending_attrref(
            rec_cur,
            ext_pack,
            out.returned.forkattr,
            ATTR_CMNEXT_NOFIRMLINKPATH,
            nofirmlinkpath_ref,
            "ATTR_CMNEXT_NOFIRMLINKPATH"
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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
    if (const auto r = detail::decode_field(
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

    const std::size_t fixed_end = rec_cur.position();
    if (const auto r =
            detail::resolve_cstr_attrref(rec_cur, name_ref, fixed_end, "ATTR_CMN_NAME", out.name);
        !r.has_value()) {
        return std::unexpected(r.error());
    }
    if (const auto r = detail::resolve_cstr_attrref(
            rec_cur,
            nofirmlinkpath_ref,
            fixed_end,
            "ATTR_CMNEXT_NOFIRMLINKPATH",
            out.nofirmlinkpath
        );
        !r.has_value()) {
        return std::unexpected(r.error());
    }

    buf_cursor = next_cursor;
    return out;
}

}  // namespace apfsdu::phase0
