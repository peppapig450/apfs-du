#include "phase0/probe/g5_firmlink.hpp"

#include <fcntl.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vnode.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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
#include "phase0/probe/common.hpp"

namespace {

using apfsdu::ByteCursor;
using apfsdu::UniqueFd;
using apfsdu::phase0::decode_attr_record;
using apfsdu::phase0::DecodedAttrRecord;
using apfsdu::phase0::DecodeOptions;
using apfsdu::phase0::probe::errno_message;
using apfsdu::phase0::probe::fmt_opt;
using apfsdu::phase0::probe::fmt_opt_hex32;
using apfsdu::phase0::probe::kAttrBufSize;
using apfsdu::phase0::probe::query_bulk_find;
using apfsdu::phase0::probe::query_single;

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

std::string json_opt_fsid(const std::optional<fsid_t>& fsid) {
    if (!fsid.has_value()) {
        return "null";
    }
    return json_escape(fmt_fsid(fsid));
}

struct FdAttrResult {
    int err_no = 0;
    std::string decode_error;
    std::optional<DecodedAttrRecord> rec;
};

FdAttrResult query_fgetattr(int fd, struct attrlist req) {
    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    errno = 0;
    if (::fgetattrlist(
            fd,
            &req,
            buf.data(),
            buf.size(),
            FSOPT_ATTR_CMN_EXTENDED | FSOPT_REPORT_FULLSIZE
        )
        != 0) {
        return FdAttrResult{.err_no = errno};
    }
    ByteCursor cur(std::span<const std::byte>{buf});
    auto dec = decode_attr_record(
        cur,
        req,
        DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = true}
    );
    if (!dec.has_value()) {
        return FdAttrResult{.decode_error = std::move(dec.error().message)};
    }
    return FdAttrResult{.rec = std::move(*dec)};
}

FdAttrResult query_getattr_at(int dir_fd, const char* rel_name, struct attrlist req) {
    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    errno = 0;
    if (::getattrlistat(
            dir_fd,
            rel_name,
            &req,
            buf.data(),
            buf.size(),
            FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW | FSOPT_REPORT_FULLSIZE
        )
        != 0) {
        return FdAttrResult{.err_no = errno};
    }
    ByteCursor cur(std::span<const std::byte>{buf});
    auto dec = decode_attr_record(
        cur,
        req,
        DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = true}
    );
    if (!dec.has_value()) {
        return FdAttrResult{.decode_error = std::move(dec.error().message)};
    }
    return FdAttrResult{.rec = std::move(*dec)};
}

std::string_view fmt_opt_flag_bit(const std::optional<uint32_t>& flags, uint32_t bit) {
    if (!flags.has_value()) {
        return "unavail";
    }
    return (*flags & bit) != 0 ? "1" : "0";
}

}  // namespace

namespace apfsdu::phase0::probe {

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

int run_g5_host_ext() {
    struct attrlist id_req{};
    id_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    id_req.commonattr =
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    id_req.dirattr  = ATTR_DIR_MOUNTSTATUS;
    id_req.forkattr = ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID
                      | ATTR_CMNEXT_EXT_FLAGS;

    constexpr const char* kPaths[] = {
        "/",
        "/System/Volumes/Data",
        "/Applications",
        "/Users",
        "/System/Volumes/Data/Users",
    };

    std::string ids_json = "[";
    bool first           = true;
    for (const char* path : kPaths) {
        if (!first) {
            ids_json += ',';
        }
        first = false;

        struct stat st{};
        errno            = 0;
        const int st_rc  = ::lstat(path, &st);
        const int st_err = st_rc == 0 ? 0 : errno;
        const auto rec   = query_single(path, id_req, false);
        if (!rec.has_value()) {
            ids_json += std::format(
                "{{\"path\":{},\"lstat_errno\":{},\"error\":{}}}",
                json_escape(path),
                st_err,
                json_escape(rec.error())
            );
            continue;
        }
        ids_json += std::format(
            "{{\"path\":{},\"lstat_errno\":{},\"st_dev\":{},\"st_ino\":{},\"fileid\":{},"
            "\"flags\":{},\"sf_firmlink\":{},\"mntstatus\":{},\"realdevid\":{},\"realfsid\":{},"
            "\"ext_flags\":{},\"nofirmlinkpath\":{}}}",
            json_escape(path),
            st_err,
            static_cast<int32_t>(st.st_dev),
            static_cast<uint64_t>(st.st_ino),
            json_opt_num(rec->fileid),
            json_opt_num(rec->flags),
            rec->flags.has_value() ? (((*rec->flags & SF_FIRMLINK) != 0) ? "true" : "false")
                                   : "null",
            json_opt_num(rec->mountstatus),
            json_opt_num(rec->realdevid),
            json_opt_fsid(rec->realfsid),
            json_opt_num(rec->ext_flags),
            json_opt_str(rec->nofirmlinkpath)
        );
    }
    ids_json += ']';

    struct attrlist bulk_req  = id_req;
    bulk_req.commonattr      |= ATTR_CMN_NAME | ATTR_CMN_ERROR;

    struct BulkTarget {
        const char* parent;
        const char* entry;
    };
    constexpr BulkTarget kBulkTargets[] = {
        {.parent = "/", .entry = "Applications"},
        {.parent = "/", .entry = "Users"},
        {.parent = "/System/Volumes/Data", .entry = "home"},
    };

    std::string bulk_json = "[";
    bool first_b          = true;
    for (const BulkTarget& bt : kBulkTargets) {
        if (!first_b) {
            bulk_json += ',';
        }
        first_b = false;

        const auto res = query_bulk_find(bt.parent, bt.entry, bulk_req, false);
        if (!res.has_value()) {
            bulk_json += std::format(
                "{{\"parent\":{},\"entry\":{},\"status\":\"error\",\"error\":{}}}",
                json_escape(bt.parent),
                json_escape(bt.entry),
                json_escape(res.error())
            );
            continue;
        }
        const DecodedAttrRecord& r  = res->target;
        bulk_json                  += std::format(
            "{{\"parent\":{},\"entry\":{},\"status\":\"ok\",\"fileid\":{},\"flags\":{},"
            "\"sf_firmlink\":{},\"mntstatus\":{},\"realdevid\":{},\"realfsid\":{},"
            "\"ext_flags\":{},\"nofirmlinkpath\":{}}}",
            json_escape(bt.parent),
            json_escape(bt.entry),
            json_opt_num(r.fileid),
            json_opt_num(r.flags),
            r.flags.has_value() ? (((*r.flags & SF_FIRMLINK) != 0) ? "true" : "false") : "null",
            json_opt_num(r.mountstatus),
            json_opt_num(r.realdevid),
            json_opt_fsid(r.realfsid),
            json_opt_num(r.ext_flags),
            json_opt_str(r.nofirmlinkpath)
        );
    }
    bulk_json += ']';

    std::println("{{\"identities\":{},\"parent_bulk\":{}}}", ids_json, bulk_json);
    return 0;
}

int run_g5_walk(const char* root_path, bool cross_mounts, bool reverse_order) {
    struct attrlist fd_req{};
    fd_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    fd_req.commonattr =
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    fd_req.dirattr  = ATTR_DIR_MOUNTSTATUS;
    fd_req.forkattr = ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_REALFSID;

    struct attrlist bulk_req  = fd_req;
    bulk_req.commonattr      |= ATTR_CMN_NAME | ATTR_CMN_ERROR;

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    UniqueFd root_fd(::open(root_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!root_fd.valid()) {
        std::println(stderr, "G5_WALK FAIL: open({}) failed: errno={}", root_path, errno);
        return 1;
    }
    const FdAttrResult root_attr = query_fgetattr(root_fd.get(), fd_req);
    if (!root_attr.rec.has_value() || !root_attr.rec->realdevid.has_value()
        || !root_attr.rec->fileid.has_value()) {
        std::println(stderr, "G5_WALK FAIL: fgetattrlist({}) failed", root_path);
        return 1;
    }

    struct DirFrame {
        UniqueFd fd;
        std::string rel_path;
        dev_t realdevid = 0;
        uint64_t fileid = 0;
        std::vector<std::string> ancestors;
    };

    struct NodeObs {
        std::string rel_path;
        dev_t realdevid      = 0;
        uint64_t fileid      = 0;
        fsobj_type_t objtype = VNON;
    };

    struct EdgeObs {
        std::string from_path;
        std::string entry;
        std::string disposition;
        std::optional<uint32_t> mntstatus;
        std::optional<uint32_t> flags;
        dev_t from_dev   = 0;
        uint64_t from_id = 0;
        std::optional<dev_t> to_dev;
        std::optional<uint64_t> to_id;
    };

    struct ErrObs {
        std::string rel_path;
        std::string operation;
        int err_no = 0;
    };

    std::set<std::pair<dev_t, uint64_t>> visited_dirs;
    std::map<dev_t, std::vector<NodeObs>> seg_dirs;
    std::map<dev_t, std::vector<NodeObs>> seg_files;
    std::vector<EdgeObs> edges;
    std::vector<ErrObs> errors;
    std::set<std::string> partial_dirs;

    const auto mark_partial = [&](const std::vector<std::string>& ancestors,
                                  const std::string& cur_path) {
        partial_dirs.insert(cur_path);
        for (const std::string& anc : ancestors) {
            partial_dirs.insert(anc);
        }
    };

    const dev_t root_dev   = *root_attr.rec->realdevid;
    const uint64_t root_id = *root_attr.rec->fileid;
    visited_dirs.insert({root_dev, root_id});
    seg_dirs[root_dev].push_back(
        NodeObs{.rel_path = ".", .realdevid = root_dev, .fileid = root_id, .objtype = VDIR}
    );

    std::vector<DirFrame> stack;
    stack.push_back(
        DirFrame{
            .fd        = std::move(root_fd),
            .rel_path  = ".",
            .realdevid = root_dev,
            .fileid    = root_id,
            .ancestors = {},
        }
    );

    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    while (!stack.empty()) {
        DirFrame cur = std::move(stack.back());
        stack.pop_back();

        std::vector<DecodedAttrRecord> children;
        bool bulk_failed = false;
        for (;;) {
            errno       = 0;
            const int n = ::getattrlistbulk(
                cur.fd.get(),
                &bulk_req,
                buf.data(),
                buf.size(),
                FSOPT_ATTR_CMN_EXTENDED
            );
            if (n < 0) {
                errors.push_back(
                    ErrObs{
                        .rel_path  = cur.rel_path,
                        .operation = "getattrlistbulk",
                        .err_no    = errno
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                bulk_failed = true;
                break;
            }
            if (n == 0) {
                break;
            }
            ByteCursor bc(std::span<const std::byte>{buf});
            for (int i = 0; i < n; ++i) {
                auto rec = decode_attr_record(
                    bc,
                    bulk_req,
                    DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
                );
                if (!rec.has_value()) {
                    std::println(stderr, "G5_WALK FAIL: decode error: {}", rec.error().message);
                    return 1;
                }
                children.push_back(std::move(*rec));
            }
        }
        if (bulk_failed) {
            continue;
        }

        std::sort(
            children.begin(),
            children.end(),
            [reverse_order](const DecodedAttrRecord& a, const DecodedAttrRecord& b) {
                const std::string_view na = a.name.has_value() ? std::string_view{*a.name} : "";
                const std::string_view nb = b.name.has_value() ? std::string_view{*b.name} : "";
                return reverse_order ? (na > nb) : (na < nb);
            }
        );

        std::vector<DirFrame> next_frames;
        for (const DecodedAttrRecord& ch : children) {
            if (!ch.name.has_value() || ch.name->empty()) {
                errors.push_back(
                    ErrObs{
                        .rel_path  = cur.rel_path,
                        .operation = "bulk_missing_name",
                        .err_no    = 0,
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }
            const std::string& nm   = *ch.name;
            const std::string cpath = (cur.rel_path == ".") ? nm : (cur.rel_path + "/" + nm);

            if (ch.entry_error.has_value() && *ch.entry_error != 0) {
                errors.push_back(
                    ErrObs{
                        .rel_path  = cpath,
                        .operation = "getattrlistbulk_entry",
                        .err_no    = static_cast<int>(*ch.entry_error),
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }
            if (!ch.objtype.has_value()) {
                errors.push_back(
                    ErrObs{
                        .rel_path  = cpath,
                        .operation = "bulk_missing_objtype",
                        .err_no    = 0,
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }
            const fsobj_type_t otype = *ch.objtype;
            if (otype != VREG && otype != VDIR) {
                continue;
            }
            if (!ch.realdevid.has_value() || !ch.fileid.has_value()) {
                errors.push_back(
                    ErrObs{
                        .rel_path  = cpath,
                        .operation = "bulk_missing_identity",
                        .err_no    = 0,
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }
            const dev_t cdev   = *ch.realdevid;
            const uint64_t cid = *ch.fileid;

            if (otype == VREG) {
                seg_files[cdev].push_back(
                    NodeObs{.rel_path = cpath, .realdevid = cdev, .fileid = cid, .objtype = VREG}
                );
                continue;
            }

            const DirBoundaryAction action = classify_g5_dir_boundary(
                cur.realdevid,
                cdev,
                ch.mountstatus,
                ch.flags,
                cross_mounts
            );
            if (action == DirBoundaryAction::skip_ambiguous) {
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "ambiguous_boundary",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                    }
                );
                errors.push_back(
                    ErrObs{
                        .rel_path  = cpath,
                        .operation = "bulk_missing_boundary_attrs",
                        .err_no    = 0,
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }
            if (action == DirBoundaryAction::skip_trigger) {
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "trigger_skipped",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                    }
                );
                continue;
            }
            if (action == DirBoundaryAction::exclude_boundary) {
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "excluded",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                    }
                );
                continue;
            }

            errno = 0;
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX openat(2)
            UniqueFd child_fd(
                ::openat(cur.fd.get(), nm.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            );
            if (!child_fd.valid()) {
                errors.push_back(ErrObs{.rel_path = cpath, .operation = "openat", .err_no = errno});
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }

            const FdAttrResult cattr = query_fgetattr(child_fd.get(), fd_req);
            if (!cattr.rec.has_value() || !cattr.rec->realdevid.has_value()
                || !cattr.rec->fileid.has_value()) {
                const char* op = "fgetattrlist_missing_identity";
                if (cattr.err_no != 0) {
                    op = "fgetattrlist";
                } else if (!cattr.decode_error.empty()) {
                    op = "fgetattrlist_decode";
                }
                errors.push_back(
                    ErrObs{
                        .rel_path  = cpath,
                        .operation = op,
                        .err_no    = cattr.err_no,
                    }
                );
                mark_partial(cur.ancestors, cur.rel_path);
                continue;
            }

            const dev_t opened_dev   = *cattr.rec->realdevid;
            const uint64_t opened_id = *cattr.rec->fileid;

            const bool post_open_crossed = (opened_dev != cur.realdevid);
            if (action == DirBoundaryAction::descend && post_open_crossed) {
                if (!cross_mounts) {
                    edges.push_back(
                        EdgeObs{
                            .from_path   = cur.rel_path,
                            .entry       = nm,
                            .disposition = "post_open_excluded",
                            .mntstatus   = ch.mountstatus,
                            .flags       = ch.flags,
                            .from_dev    = cur.realdevid,
                            .from_id     = cur.fileid,
                            .to_dev      = opened_dev,
                            .to_id       = opened_id,
                        }
                    );
                    continue;
                }
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "crossed",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                        .to_dev      = opened_dev,
                        .to_id       = opened_id,
                    }
                );
            } else if (action == DirBoundaryAction::cross_boundary) {
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "crossed",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                        .to_dev      = opened_dev,
                        .to_id       = opened_id,
                    }
                );
            }

            if (!visited_dirs.insert({opened_dev, opened_id}).second) {
                edges.push_back(
                    EdgeObs{
                        .from_path   = cur.rel_path,
                        .entry       = nm,
                        .disposition = "alias",
                        .mntstatus   = ch.mountstatus,
                        .flags       = ch.flags,
                        .from_dev    = cur.realdevid,
                        .from_id     = cur.fileid,
                        .to_dev      = opened_dev,
                        .to_id       = opened_id,
                    }
                );
                continue;
            }

            seg_dirs[opened_dev].push_back(
                NodeObs{
                    .rel_path  = cpath,
                    .realdevid = opened_dev,
                    .fileid    = opened_id,
                    .objtype   = VDIR,
                }
            );
            std::vector<std::string> child_anc = cur.ancestors;
            child_anc.push_back(cur.rel_path);
            next_frames.push_back(
                DirFrame{
                    .fd        = std::move(child_fd),
                    .rel_path  = cpath,
                    .realdevid = opened_dev,
                    .fileid    = opened_id,
                    .ancestors = std::move(child_anc),
                }
            );
        }

        // Push in reverse so stack pops in the selected child order.
        for (auto it = next_frames.rbegin(); it != next_frames.rend(); ++it) {
            stack.push_back(std::move(*it));
        }
    }

    // Serialize JSON output
    std::string segs_json = "[";
    bool first_seg        = true;
    std::set<dev_t> all_devs;
    for (const auto& [d, _] : seg_dirs) {
        all_devs.insert(d);
    }
    for (const auto& [d, _] : seg_files) {
        all_devs.insert(d);
    }
    for (const dev_t d : all_devs) {
        if (!first_seg) {
            segs_json += ',';
        }
        first_seg = false;

        const auto fmt_nodes = [](const std::vector<NodeObs>& nodes) {
            std::string s = "[";
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                if (i > 0) {
                    s += ',';
                }
                s += std::format(
                    "{{\"path\":{},\"realdevid\":{},\"fileid\":{}}}",
                    json_escape(nodes[i].rel_path),
                    nodes[i].realdevid,
                    nodes[i].fileid
                );
            }
            s += ']';
            return s;
        };

        const auto dit  = seg_dirs.find(d);
        const auto fit  = seg_files.find(d);
        segs_json      += std::format(
            "{{\"realdevid\":{},\"dirs\":{},\"files\":{}}}",
            d,
            dit != seg_dirs.end() ? fmt_nodes(dit->second) : "[]",
            fit != seg_files.end() ? fmt_nodes(fit->second) : "[]"
        );
    }
    segs_json += ']';

    std::string edges_json = "[";
    for (std::size_t i = 0; i < edges.size(); ++i) {
        if (i > 0) {
            edges_json += ',';
        }
        const EdgeObs& e  = edges[i];
        edges_json       += std::format(
            "{{\"from_path\":{},\"entry\":{},\"disposition\":{},\"mntstatus\":{},\"flags\":{},"
            "\"from_dev\":{},\"from_id\":{},\"to_dev\":{},\"to_id\":{}}}",
            json_escape(e.from_path),
            json_escape(e.entry),
            json_escape(e.disposition),
            json_opt_num(e.mntstatus),
            json_opt_num(e.flags),
            e.from_dev,
            e.from_id,
            json_opt_num(e.to_dev),
            json_opt_num(e.to_id)
        );
    }
    edges_json += ']';

    std::string errs_json = "[";
    for (std::size_t i = 0; i < errors.size(); ++i) {
        if (i > 0) {
            errs_json += ',';
        }
        errs_json += std::format(
            "{{\"path\":{},\"operation\":{},\"errno\":{}}}",
            json_escape(errors[i].rel_path),
            json_escape(errors[i].operation),
            errors[i].err_no
        );
    }
    errs_json += ']';

    std::string partial_json = "[";
    bool first_p             = true;
    for (const std::string& p : partial_dirs) {
        if (!first_p) {
            partial_json += ',';
        }
        first_p       = false;
        partial_json += json_escape(p);
    }
    partial_json += ']';

    std::println(
        "{{\"root\":{{\"realdevid\":{},\"fileid\":{}}},\"cross_mounts\":{},\"reverse_order\":{},"
        "\"segments\":{},\"edges\":{},\"errors\":{},\"partial_dirs\":{}}}",
        root_dev,
        root_id,
        cross_mounts ? "true" : "false",
        reverse_order ? "true" : "false",
        segs_json,
        edges_json,
        errs_json,
        partial_json
    );
    return 0;
}

int run_g5_race(const char* parent_dir, const char* target_name, std::string_view mode) {
    if (mode != "after-bulk" && mode != "after-lookup") {
        std::println(
            stderr,
            "usage: phase0_probe g5-race <parent_dir> <target_name> <after-bulk|after-lookup>"
        );
        return 64;
    }

    struct attrlist base_req{};
    base_req.bitmapcount = ATTR_BIT_MAP_COUNT;
    base_req.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE | ATTR_CMN_CHGTIME
                           | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    base_req.forkattr    = ATTR_CMNEXT_REALDEVID;

    struct attrlist bulk_req  = base_req;
    bulk_req.commonattr      |= ATTR_CMN_NAME | ATTR_CMN_ERROR;

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd parent_fd(::open(parent_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!parent_fd.valid()) {
        std::println(stderr, "G5_RACE FAIL: open({}) failed: errno={}", parent_dir, errno);
        return 1;
    }

    // Stage 1: bulk enumeration to find target_name
    const auto bulk_res = query_bulk_find(parent_dir, target_name, bulk_req, false);
    if (!bulk_res.has_value()) {
        std::println(stderr, "G5_RACE FAIL: {}", bulk_res.error());
        return 1;
    }
    const DecodedAttrRecord& br = bulk_res->target;

    if (mode == "after-bulk") {
        std::println("READY_AFTER_BULK target={} bulk_fileid={}", target_name, fmt_opt(br.fileid));
        (void)std::fflush(stdout);
        std::string ack;
        if (!std::getline(std::cin, ack)) {
            std::println(stderr, "G5_RACE FAIL: EOF waiting for GO");
            return 1;
        }
    }

    // Stage 2: relative lookup via getattrlistat(FSOPT_NOFOLLOW)
    const FdAttrResult lookup_res = query_getattr_at(parent_fd.get(), target_name, base_req);

    if (mode == "after-lookup") {
        std::println(
            "READY_AFTER_LOOKUP target={} bulk_fileid={} lookup_errno={} lookup_fileid={}",
            target_name,
            fmt_opt(br.fileid),
            lookup_res.err_no,
            lookup_res.rec.has_value() ? fmt_opt(lookup_res.rec->fileid) : "unavail"
        );
        (void)std::fflush(stdout);
        std::string ack;
        if (!std::getline(std::cin, ack)) {
            std::println(stderr, "G5_RACE FAIL: EOF waiting for GO");
            return 1;
        }
    }

    // Stage 3: openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) + fgetattrlist
    errno = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX openat(2)
    const UniqueFd child_fd(
        ::openat(parent_fd.get(), target_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    );
    const int open_errno = child_fd.valid() ? 0 : errno;
    FdAttrResult open_res{};
    std::optional<int> open_fgetattr_errno;
    if (child_fd.valid()) {
        open_res            = query_fgetattr(child_fd.get(), base_req);
        open_fgetattr_errno = open_res.err_no;
    }

    const std::optional<uint64_t> lookup_fid =
        lookup_res.rec.has_value() ? lookup_res.rec->fileid : std::nullopt;
    const std::optional<fsobj_type_t> lookup_type =
        lookup_res.rec.has_value() ? lookup_res.rec->objtype : std::nullopt;
    const std::optional<uint64_t> open_fid =
        open_res.rec.has_value() ? open_res.rec->fileid : std::nullopt;
    const std::optional<fsobj_type_t> open_type =
        open_res.rec.has_value() ? open_res.rec->objtype : std::nullopt;

    const std::string lookup_dec_err =
        lookup_res.decode_error.empty() ? "null" : json_escape(lookup_res.decode_error);
    const std::string open_dec_err =
        open_res.decode_error.empty() ? "null" : json_escape(open_res.decode_error);

    std::println(
        "{{\"mode\":{},\"target\":{},\"bulk_fileid\":{},\"bulk_objtype\":{},"
        "\"lookup_errno\":{},\"lookup_decode_error\":{},\"lookup_fileid\":{},\"lookup_objtype\":{},"
        "\"open_errno\":{},\"open_fgetattr_errno\":{},\"open_decode_error\":{},"
        "\"open_fileid\":{},\"open_objtype\":{}}}",
        json_escape(mode),
        json_escape(target_name),
        json_opt_num(br.fileid),
        json_opt_num(br.objtype),
        lookup_res.err_no,
        lookup_dec_err,
        json_opt_num(lookup_fid),
        json_opt_num(lookup_type),
        open_errno,
        json_opt_num(open_fgetattr_errno),
        open_dec_err,
        json_opt_num(open_fid),
        json_opt_num(open_type)
    );
    return 0;
}

int run_g5_restart(const char* dir_path, std::string_view mode) {
    if (mode != "reopen" && mode != "lseek") {
        std::println(stderr, "usage: phase0_probe g5-restart <dir_path> <reopen|lseek>");
        return 64;
    }

    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.commonattr  = ATTR_BULK_REQUIRED | ATTR_CMN_ERROR | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        std::println(stderr, "G5_RESTART FAIL: open({}) failed: errno={}", dir_path, errno);
        return 1;
    }

    // Small 256-byte buffer forces multiple batches on a 24-file directory.
    alignas(8) std::array<std::byte, 256> small_buf{};
    errno              = 0;
    const int b1_count = ::getattrlistbulk(
        dir_fd.get(),
        &req,
        small_buf.data(),
        small_buf.size(),
        FSOPT_ATTR_CMN_EXTENDED
    );
    if (b1_count <= 0) {
        std::println(
            stderr,
            "G5_RESTART FAIL: batch1 getattrlistbulk returned {} (errno={})",
            b1_count,
            errno
        );
        return 1;
    }

    std::optional<int64_t> lseek_ret;
    std::optional<int> lseek_errno;
    bool run_restarted_bulk = true;
    if (mode == "reopen") {
        dir_fd.reset();
        errno = 0;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
        dir_fd.reset(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!dir_fd.valid()) {
            std::println(stderr, "G5_RESTART FAIL: reopen({}) failed: errno={}", dir_path, errno);
            return 1;
        }
    } else {
        errno           = 0;
        const off_t ret = ::lseek(dir_fd.get(), 0, SEEK_SET);
        lseek_ret       = static_cast<int64_t>(ret);
        if (ret < 0) {
            lseek_errno        = errno;
            run_restarted_bulk = false;
        } else {
            lseek_errno = 0;
        }
    }

    std::size_t batches = 0;
    std::vector<std::string> names;
    std::set<std::string> unique_names;
    std::optional<int> bulk_errno;
    if (run_restarted_bulk) {
        bulk_errno = 0;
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
                bulk_errno = errno;
                break;
            }
            if (n == 0) {
                break;
            }
            ++batches;
            ByteCursor bc(small_buf);
            for (int i = 0; i < n; ++i) {
                const auto rec = decode_attr_record(
                    bc,
                    req,
                    DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
                );
                if (!rec.has_value()) {
                    std::println(stderr, "G5_RESTART FAIL: decode error: {}", rec.error().message);
                    return 1;
                }
                if (rec->entry_error.has_value() && *rec->entry_error != 0) {
                    std::println(stderr, "G5_RESTART FAIL: entry_error={}", *rec->entry_error);
                    return 1;
                }
                if (!rec->name.has_value() || rec->name->empty()) {
                    std::println(stderr, "G5_RESTART FAIL: bulk record missing ATTR_CMN_NAME");
                    return 1;
                }
                names.push_back(*rec->name);
                unique_names.insert(*rec->name);
            }
        }
    }

    std::string names_json = "[";
    for (std::size_t i = 0; i < names.size(); ++i) {
        if (i > 0) {
            names_json += ',';
        }
        names_json += json_escape(names[i]);
    }
    names_json += ']';

    std::println(
        "{{\"mode\":{},\"batch1_count\":{},\"lseek_ret\":{},\"lseek_errno\":{},"
        "\"bulk_errno\":{},\"restart_batches\":{},\"restart_entry_count\":{},"
        "\"restart_unique_names\":{},\"restart_names\":{}}}",
        json_escape(mode),
        b1_count,
        json_opt_num(lseek_ret),
        json_opt_num(lseek_errno),
        json_opt_num(bulk_errno),
        batches,
        names.size(),
        unique_names.size(),
        names_json
    );
    return 0;
}

}  // namespace apfsdu::phase0::probe
