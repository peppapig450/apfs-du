#include "phase0/probe/g5_firmlink.hpp"

#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <format>
#include <optional>
#include <print>
#include <string>
#include <string_view>

#include "phase0/attr_decoder.hpp"
#include "phase0/probe/common.hpp"

namespace {

using apfsdu::phase0::DecodedAttrRecord;
using apfsdu::phase0::probe::errno_message;
using apfsdu::phase0::probe::fmt_opt;
using apfsdu::phase0::probe::fmt_opt_hex32;
using apfsdu::phase0::probe::query_bulk_find;
using apfsdu::phase0::probe::query_single;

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

}  // namespace apfsdu::phase0::probe
