#include "phase0/attr_decoder.hpp"

#include <sys/attr.h>
#include <sys/errno.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/vnode.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <exception>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/byte_cursor.hpp"

namespace {

using apfsdu::ByteCursor;
using apfsdu::phase0::decode_attr_record;
using apfsdu::phase0::DecodedAttrRecord;
using apfsdu::phase0::DecodeOptions;
using apfsdu::phase0::DecodeStatus;

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

// Independent raw wire-buffer writer for synthetic Darwin attrlist records.
class WireWriter {
public:
    template <typename T>
    std::size_t write(const T& value) {
        const std::size_t off = buf_.size();
        buf_.resize(off + sizeof(T));
        std::memcpy(std::span{buf_}.subspan(off, sizeof(T)).data(), &value, sizeof(T));
        return off;
    }

    template <typename T>
    void patch(std::size_t off, const T& value) {
        std::memcpy(std::span{buf_}.subspan(off, sizeof(T)).data(), &value, sizeof(T));
    }

    std::size_t write_poison(std::size_t count, uint8_t byte_val = 0xA5U) {
        const std::size_t off = buf_.size();
        buf_.insert(buf_.end(), count, static_cast<std::byte>(byte_val));
        return off;
    }

    std::size_t write_cstr(std::string_view s) {
        const std::size_t off = buf_.size();
        for (const char ch : s) {
            buf_.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
        }
        buf_.push_back(std::byte{0});
        return off;
    }

    void align_to(std::size_t alignment) {
        const std::size_t rem = buf_.size() % alignment;
        if (rem != 0) {
            buf_.insert(buf_.end(), alignment - rem, std::byte{0});
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] std::vector<std::byte>& bytes() noexcept { return buf_; }
    [[nodiscard]] const std::vector<std::byte>& bytes() const noexcept { return buf_; }

private:
    std::vector<std::byte> buf_;
};

struct FixtureValues {
    uint32_t entry_error = 0;
    std::string name     = "sample.bin";
    dev_t devid          = 16777232;
    fsid_t fsid          = {.val = {16777232, 26}};
    fsobj_type_t objtype = VREG;
    struct timespec chgtime{
        .tv_sec  = 1700000000,
        .tv_nsec = 123456789,
    };
    uint32_t flags         = UF_COMPRESSED | SF_RESTRICTED;
    uint64_t fileid        = 9876543210ULL;
    uint32_t mountstatus   = DIR_MNTSTATUS_MNTPOINT;
    uint32_t linkcount     = 2;
    off_t totalsize        = 65536;
    off_t allocsize        = 16384;
    off_t datalength       = 60000;
    off_t dataallocsize    = 12288;
    off_t rsrclength       = 5536;
    off_t rsrcallocsize    = 4096;
    off_t privatesize      = 8192;
    std::string nofirmlink = "/System/Volumes/Data/Users/sample.bin";
    dev_t realdevid        = 16777235;
    fsid_t realfsid        = {.val = {16777235, 26}};
    uint64_t cloneid       = 555666777ULL;
    uint64_t ext_flags     = EF_MAY_SHARE_BLOCKS | EF_SHARES_ALL_BLOCKS;
    uint32_t clone_refcnt  = 3;
};

struct attrlist make_full_req(bool with_error) {
    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.reserved    = 0;
    req.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_FSID
                      | ATTR_CMN_OBJTYPE | ATTR_CMN_CHGTIME | ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
    if (with_error) {
        req.commonattr |= ATTR_CMN_ERROR;
    }
    req.dirattr  = ATTR_DIR_MOUNTSTATUS;
    req.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE
                   | ATTR_FILE_DATALENGTH | ATTR_FILE_DATAALLOCSIZE | ATTR_FILE_RSRCLENGTH
                   | ATTR_FILE_RSRCALLOCSIZE;
    req.forkattr = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID
                   | ATTR_CMNEXT_REALFSID | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS
                   | ATTR_CMNEXT_CLONE_REFCNT;
    return req;
}

// Builds a single record following Darwin wire rules for either default or
// FSOPT_PACK_INVAL_ATTRS mode, inserting poison bytes in invalid slots when pack_inval=true.
std::vector<std::byte> build_record(
    const struct attrlist& req,
    const attribute_set_t& ret,
    const FixtureValues& vals,
    bool pack_inval,
    std::size_t trailing_align  = 8,
    std::size_t extra_fixed_gap = 0
) {
    WireWriter w;
    const std::size_t len_off = w.write<uint32_t>(0);
    w.write<attribute_set_t>(ret);

    const attrgroup_t cmn_pack = pack_inval ? req.commonattr : ret.commonattr;
    const bool is_dir = ((ret.commonattr & ATTR_CMN_OBJTYPE) != 0) && (vals.objtype == VDIR);
    const attrgroup_t dir_pack  = (pack_inval && is_dir) ? req.dirattr : ret.dirattr;
    const attrgroup_t file_pack = (pack_inval && !is_dir) ? req.fileattr : ret.fileattr;
    const attrgroup_t ext_pack  = pack_inval ? req.forkattr : ret.forkattr;

    const auto emit_scalar =
        [&]<typename T>(attrgroup_t pack, attrgroup_t rmask, attrgroup_t bit, const T& v) {
            if ((pack & bit) == 0) {
                return;
            }
            if ((rmask & bit) != 0) {
                w.write<T>(v);
            } else {
                w.write_poison(sizeof(T));
            }
        };

    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_ERROR, vals.entry_error);

    std::size_t name_ref_off = 0;
    bool has_name_ref        = false;
    if ((cmn_pack & ATTR_CMN_NAME) != 0) {
        if ((ret.commonattr & ATTR_CMN_NAME) != 0) {
            name_ref_off = w.write<attrreference_t>(attrreference_t{});
            has_name_ref = true;
        } else {
            w.write_poison(sizeof(attrreference_t));
        }
    }

    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_DEVID, vals.devid);
    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_FSID, vals.fsid);
    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_OBJTYPE, vals.objtype);
    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_CHGTIME, vals.chgtime);
    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_FLAGS, vals.flags);
    emit_scalar(cmn_pack, ret.commonattr, ATTR_CMN_FILEID, vals.fileid);

    emit_scalar(dir_pack, ret.dirattr, ATTR_DIR_MOUNTSTATUS, vals.mountstatus);

    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_LINKCOUNT, vals.linkcount);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_TOTALSIZE, vals.totalsize);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_ALLOCSIZE, vals.allocsize);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_DATALENGTH, vals.datalength);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_DATAALLOCSIZE, vals.dataallocsize);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_RSRCLENGTH, vals.rsrclength);
    emit_scalar(file_pack, ret.fileattr, ATTR_FILE_RSRCALLOCSIZE, vals.rsrcallocsize);

    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_PRIVATESIZE, vals.privatesize);

    std::size_t nfp_ref_off = 0;
    bool has_nfp_ref        = false;
    if ((ext_pack & ATTR_CMNEXT_NOFIRMLINKPATH) != 0) {
        if ((ret.forkattr & ATTR_CMNEXT_NOFIRMLINKPATH) != 0) {
            nfp_ref_off = w.write<attrreference_t>(attrreference_t{});
            has_nfp_ref = true;
        } else {
            w.write_poison(sizeof(attrreference_t));
        }
    }

    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_REALDEVID, vals.realdevid);
    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_REALFSID, vals.realfsid);
    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_CLONEID, vals.cloneid);
    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_EXT_FLAGS, vals.ext_flags);
    emit_scalar(ext_pack, ret.forkattr, ATTR_CMNEXT_CLONE_REFCNT, vals.clone_refcnt);

    if (extra_fixed_gap > 0) {
        w.write_poison(extra_fixed_gap, 0x00U);
    }

    if (has_name_ref) {
        w.align_to(4);
        const std::size_t data_off = w.write_cstr(vals.name);
        const attrreference_t ref{
            .attr_dataoffset = static_cast<int32_t>(data_off - name_ref_off),
            .attr_length     = static_cast<uint32_t>(vals.name.size() + 1),
        };
        w.patch<attrreference_t>(name_ref_off, ref);
    }
    if (has_nfp_ref) {
        w.align_to(4);
        const std::size_t data_off = w.write_cstr(vals.nofirmlink);
        const attrreference_t ref{
            .attr_dataoffset = static_cast<int32_t>(data_off - nfp_ref_off),
            .attr_length     = static_cast<uint32_t>(vals.nofirmlink.size() + 1),
        };
        w.patch<attrreference_t>(nfp_ref_off, ref);
    }

    w.align_to(trailing_align);
    w.patch<uint32_t>(len_off, static_cast<uint32_t>(w.size()));
    return w.bytes();
}

void test_full_records_and_bulk_batch() {
    const struct attrlist req = make_full_req(true);
    const FixtureValues file_vals{};

    attribute_set_t file_ret{};
    file_ret.commonattr = req.commonattr & ~ATTR_CMN_ERROR;  // omitted when error==0 in default
    file_ret.dirattr    = 0;
    file_ret.fileattr   = req.fileattr;
    file_ret.forkattr   = req.forkattr;

    // Default bulk record with realistic 4-byte gap for omitted ATTR_CMN_ERROR
    const auto rec_def = build_record(req, file_ret, file_vals, false, 8, 4);
    {
        ByteCursor cur(rec_def);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(dec.has_value());
        CHECK(cur.position() == rec_def.size());
        if (dec.has_value()) {
            CHECK(!dec->entry_error.has_value());
            CHECK(dec->name == file_vals.name);
            CHECK(dec->devid == file_vals.devid);
            CHECK(
                dec->fsid.has_value() && dec->fsid->val[0] == 16777232 && dec->fsid->val[1] == 26
            );
            CHECK(dec->objtype == VREG);
            CHECK(
                dec->chgtime.has_value() && dec->chgtime->tv_sec == 1700000000
                && dec->chgtime->tv_nsec == 123456789
            );
            CHECK(dec->flags == file_vals.flags);
            CHECK(dec->fileid == file_vals.fileid);
            CHECK(!dec->mountstatus.has_value());
            CHECK(dec->linkcount == file_vals.linkcount);
            CHECK(dec->totalsize == file_vals.totalsize);
            CHECK(dec->allocsize == file_vals.allocsize);
            CHECK(dec->datalength == file_vals.datalength);
            CHECK(dec->dataallocsize == file_vals.dataallocsize);
            CHECK(dec->rsrclength == file_vals.rsrclength);
            CHECK(dec->rsrcallocsize == file_vals.rsrcallocsize);
            CHECK(dec->privatesize == file_vals.privatesize);
            CHECK(dec->nofirmlinkpath == file_vals.nofirmlink);
            CHECK(dec->realdevid == file_vals.realdevid);
            CHECK(
                dec->realfsid.has_value() && dec->realfsid->val[0] == 16777235
                && dec->realfsid->val[1] == 26
            );
            CHECK(dec->cloneid == file_vals.cloneid);
            CHECK(dec->ext_flags == file_vals.ext_flags);
            CHECK(dec->clone_refcnt == file_vals.clone_refcnt);
        }
    }

    // Same file in FSOPT_PACK_INVAL_ATTRS mode with ATTR_CMN_ERROR returned as 0
    attribute_set_t file_ret_inv = file_ret;
    file_ret_inv.commonattr      = req.commonattr;
    const auto rec_inv           = build_record(req, file_ret_inv, file_vals, true, 8, 0);
    {
        ByteCursor cur(rec_inv);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = true, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(dec.has_value());
        CHECK(cur.position() == rec_inv.size());
        if (dec.has_value()) {
            CHECK(dec->entry_error.has_value() && *dec->entry_error == 0);
            CHECK(dec->name == file_vals.name);
            CHECK(dec->nofirmlinkpath == file_vals.nofirmlink);
            CHECK(!dec->mountstatus.has_value());
            CHECK(dec->totalsize == file_vals.totalsize);
        }
    }

    // Directory record (VDIR): dirattr packed, fileattr omitted even in pack_inval
    FixtureValues dir_vals = file_vals;
    dir_vals.name          = "subdir";
    dir_vals.objtype       = VDIR;
    dir_vals.mountstatus   = DIR_MNTSTATUS_MNTPOINT;
    attribute_set_t dir_ret{};
    dir_ret.commonattr = req.commonattr;
    dir_ret.dirattr    = req.dirattr;
    dir_ret.fileattr   = 0;
    dir_ret.forkattr   = req.forkattr;

    // Multi-record bulk batch: file record (8-byte aligned) followed by dir record
    // whose final length is 4-byte aligned (valid start alignment, no unverified
    // assumption about final trailing 8-byte padding).
    const auto dir_rec = build_record(req, dir_ret, dir_vals, true, 4, 0);
    std::vector<std::byte> batch;
    batch.insert(batch.end(), rec_inv.begin(), rec_inv.end());
    batch.insert(batch.end(), dir_rec.begin(), dir_rec.end());
    {
        ByteCursor cur(batch);
        const auto r1 = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = true, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(r1.has_value() && r1->name == "sample.bin" && r1->objtype == VREG);
        CHECK(cur.position() == rec_inv.size());
        const auto r2 = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = true, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(r2.has_value());
        CHECK(cur.position() == batch.size());
        if (r2.has_value()) {
            CHECK(r2->name == "subdir");
            CHECK(r2->objtype == VDIR);
            CHECK(r2->mountstatus == DIR_MNTSTATUS_MNTPOINT);
            CHECK(!r2->linkcount.has_value());
            CHECK(!r2->totalsize.has_value());
            CHECK(!r2->allocsize.has_value());
        }
    }

    // Single getattrlist("/") legitimately returns "/" in ATTR_CMN_NAME
    FixtureValues root_vals          = dir_vals;
    root_vals.name                   = "/";
    const struct attrlist single_req = make_full_req(false);
    attribute_set_t root_ret         = dir_ret;
    root_ret.commonattr              = single_req.commonattr;
    const auto root_rec              = build_record(single_req, root_ret, root_vals, false, 4, 0);
    {
        ByteCursor cur(root_rec);
        const auto dec = decode_attr_record(
            cur,
            single_req,
            DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = true}
        );
        CHECK(dec.has_value() && dec->name == "/");
    }
}

void test_deliberate_field_omission_both_layouts() {
    const struct attrlist req = make_full_req(true);
    const FixtureValues file_vals{};

    attribute_set_t base_file_ret{};
    base_file_ret.commonattr = req.commonattr;
    base_file_ret.dirattr    = 0;
    base_file_ret.fileattr   = req.fileattr;
    base_file_ret.forkattr   = req.forkattr;

    struct FieldCheck {
        enum class Group { common, dir, file, ext };
        Group group;
        attrgroup_t bit;
        bool (*is_present)(const DecodedAttrRecord&);
    };

    constexpr FieldCheck kFileChecks[] = {
        {FieldCheck::Group::common,
         ATTR_CMN_ERROR,
         [](const DecodedAttrRecord& r) { return r.entry_error.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_NAME,
         [](const DecodedAttrRecord& r) { return r.name.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_DEVID,
         [](const DecodedAttrRecord& r) { return r.devid.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_FSID,
         [](const DecodedAttrRecord& r) { return r.fsid.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_CHGTIME,
         [](const DecodedAttrRecord& r) { return r.chgtime.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_FLAGS,
         [](const DecodedAttrRecord& r) { return r.flags.has_value(); }},
        {FieldCheck::Group::common,
         ATTR_CMN_FILEID,
         [](const DecodedAttrRecord& r) { return r.fileid.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_LINKCOUNT,
         [](const DecodedAttrRecord& r) { return r.linkcount.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_TOTALSIZE,
         [](const DecodedAttrRecord& r) { return r.totalsize.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_ALLOCSIZE,
         [](const DecodedAttrRecord& r) { return r.allocsize.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_DATALENGTH,
         [](const DecodedAttrRecord& r) { return r.datalength.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_DATAALLOCSIZE,
         [](const DecodedAttrRecord& r) { return r.dataallocsize.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_RSRCLENGTH,
         [](const DecodedAttrRecord& r) { return r.rsrclength.has_value(); }},
        {FieldCheck::Group::file,
         ATTR_FILE_RSRCALLOCSIZE,
         [](const DecodedAttrRecord& r) { return r.rsrcallocsize.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_PRIVATESIZE,
         [](const DecodedAttrRecord& r) { return r.privatesize.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_NOFIRMLINKPATH,
         [](const DecodedAttrRecord& r) { return r.nofirmlinkpath.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_REALDEVID,
         [](const DecodedAttrRecord& r) { return r.realdevid.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_REALFSID,
         [](const DecodedAttrRecord& r) { return r.realfsid.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_CLONEID,
         [](const DecodedAttrRecord& r) { return r.cloneid.has_value(); }},
        {FieldCheck::Group::ext,
         ATTR_CMNEXT_EXT_FLAGS,
         [](const DecodedAttrRecord& r) { return r.ext_flags.has_value(); }},
        {FieldCheck::Group::ext, ATTR_CMNEXT_CLONE_REFCNT, [](const DecodedAttrRecord& r) {
             return r.clone_refcnt.has_value();
         }},
    };

    for (const bool pack_inval : {false, true}) {
        for (const FieldCheck& omit : kFileChecks) {
            attribute_set_t ret = base_file_ret;
            switch (omit.group) {
                case FieldCheck::Group::common: ret.commonattr &= ~omit.bit; break;
                case FieldCheck::Group::dir   : ret.dirattr &= ~omit.bit; break;
                case FieldCheck::Group::file  : ret.fileattr &= ~omit.bit; break;
                case FieldCheck::Group::ext   : ret.forkattr &= ~omit.bit; break;
            }
            const auto rec = build_record(req, ret, file_vals, pack_inval, 8, 0);
            ByteCursor cur(rec);
            const auto dec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            CHECK(dec.has_value());
            if (dec.has_value()) {
                for (const FieldCheck& fc : kFileChecks) {
                    const bool expect_present = !(fc.group == omit.group && fc.bit == omit.bit);
                    CHECK(fc.is_present(*dec) == expect_present);
                }
                // Spot-check that trailing field after omitted slot wasn't misaligned
                if (!(omit.group == FieldCheck::Group::ext
                      && omit.bit == ATTR_CMNEXT_CLONE_REFCNT)) {
                    CHECK(dec->clone_refcnt == file_vals.clone_refcnt);
                }
            }
        }
    }

    // Also test valid omission of ATTR_CMN_OBJTYPE in default mode (pack_inval = false)
    {
        attribute_set_t ret  = base_file_ret;
        ret.commonattr      &= ~ATTR_CMN_OBJTYPE;
        const auto rec       = build_record(req, ret, file_vals, false, 8, 0);
        ByteCursor cur(rec);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(dec.has_value());
        if (dec.has_value()) {
            CHECK(!dec->objtype.has_value());
            CHECK(dec->fileid == file_vals.fileid);
            CHECK(dec->totalsize == file_vals.totalsize);
            CHECK(dec->clone_refcnt == file_vals.clone_refcnt);
        }
    }

    // Also test omitting ATTR_DIR_MOUNTSTATUS on a VDIR in both layouts
    FixtureValues dir_vals = file_vals;
    dir_vals.objtype       = VDIR;
    attribute_set_t dir_ret{};
    dir_ret.commonattr = req.commonattr;
    dir_ret.dirattr    = 0;
    dir_ret.fileattr   = 0;
    dir_ret.forkattr   = req.forkattr;
    for (const bool pack_inval : {false, true}) {
        const auto rec = build_record(req, dir_ret, dir_vals, pack_inval, 8, 0);
        ByteCursor cur(rec);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(dec.has_value());
        if (dec.has_value()) {
            CHECK(!dec->mountstatus.has_value());
            CHECK(dec->clone_refcnt == dir_vals.clone_refcnt);
            CHECK(dec->nofirmlinkpath == dir_vals.nofirmlink);
        }
    }
}

void test_signed_off_t_and_genuine_zero_preservation() {
    const struct attrlist req = make_full_req(false);
    FixtureValues vals{};
    vals.flags       = 0;
    vals.fileid      = 0;
    vals.totalsize   = -1;
    vals.allocsize   = 0;
    vals.privatesize = -4096;

    attribute_set_t ret{};
    ret.commonattr = req.commonattr;
    ret.fileattr   = req.fileattr;
    ret.forkattr   = req.forkattr;

    const auto rec = build_record(req, ret, vals, false, 4, 0);
    ByteCursor cur(rec);
    const auto dec = decode_attr_record(
        cur,
        req,
        DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = true}
    );
    CHECK(dec.has_value());
    if (dec.has_value()) {
        // Phase 0 wire decoder preserves raw signed off_t and genuine zeros verbatim
        CHECK(dec->flags.has_value() && *dec->flags == 0);
        CHECK(dec->fileid.has_value() && *dec->fileid == 0);
        CHECK(dec->totalsize.has_value() && *dec->totalsize == -1);
        CHECK(dec->allocsize.has_value() && *dec->allocsize == 0);
        CHECK(dec->privatesize.has_value() && *dec->privatesize == -4096);
    }
}

void test_report_fullsize_vs_malformed_oversize() {
    const struct attrlist req = make_full_req(false);
    std::array<std::byte, 16> small_buf{};
    const uint32_t needed = 112;
    std::memcpy(small_buf.data(), &needed, sizeof(needed));

    // Single call with FSOPT_REPORT_FULLSIZE -> insufficient_buffer
    {
        ByteCursor cur(small_buf);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = true}
        );
        CHECK(!dec.has_value());
        if (!dec.has_value()) {
            CHECK(dec.error().status == DecodeStatus::insufficient_buffer);
            CHECK(dec.error().required_size == 112);
        }
        CHECK(cur.position() == 0);
    }

    // Single call without FSOPT_REPORT_FULLSIZE -> malformed
    {
        ByteCursor cur(small_buf);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = false, .report_fullsize = false}
        );
        CHECK(!dec.has_value() && dec.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // Bulk call -> always malformed even if report_fullsize were set
    {
        ByteCursor cur(small_buf);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = true}
        );
        CHECK(!dec.has_value() && dec.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }
}

void test_malformed_records() {
    const struct attrlist req = make_full_req(true);
    const DecodeOptions bulk_def{.pack_inval = false, .is_bulk = true, .report_fullsize = false};
    const DecodeOptions bulk_inv{.pack_inval = true, .is_bulk = true, .report_fullsize = false};

    // 1. Request missing ATTR_CMN_RETURNED_ATTRS
    {
        struct attrlist bad_req  = req;
        bad_req.commonattr      &= ~ATTR_CMN_RETURNED_ATTRS;
        std::array<std::byte, 32> buf{};
        ByteCursor cur(buf);
        const auto r = decode_attr_record(cur, bad_req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
    }

    // 2. Request containing unsupported attr bit
    {
        struct attrlist bad_req  = req;
        bad_req.commonattr      |= ATTR_CMN_CRTIME;
        std::array<std::byte, 32> buf{};
        ByteCursor cur(buf);
        const auto r = decode_attr_record(cur, bad_req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
    }

    // 3. Truncated buffer (< 4 bytes)
    {
        std::array<std::byte, 3> buf{};
        ByteCursor cur(buf);
        const auto r = decode_attr_record(cur, req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 4. Record length smaller than header (< 24 bytes)
    for (const uint32_t bad_len : {uint32_t{0}, uint32_t{4}, uint32_t{20}}) {
        std::array<std::byte, 32> buf{};
        std::memcpy(buf.data(), &bad_len, sizeof(bad_len));
        ByteCursor cur(buf);
        const auto r = decode_attr_record(cur, req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 5. Bulk record start not 8-byte aligned (cursor at offset 4)
    {
        std::array<std::byte, 64> buf{};
        ByteCursor cur(buf);
        CHECK(cur.skip(4).has_value());
        const auto r = decode_attr_record(cur, req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 4);
    }

    // 6. returned.commonattr missing ATTR_CMN_RETURNED_ATTRS
    {
        WireWriter w;
        w.write<uint32_t>(24);
        const attribute_set_t bad_ret{};
        w.write<attribute_set_t>(bad_ret);
        ByteCursor cur(w.bytes());
        const auto r = decode_attr_record(cur, req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 7. Unrequested bit set in returned (common, vol, dir, file, ext)
    {
        struct attrlist min_req{};
        min_req.bitmapcount = ATTR_BIT_MAP_COUNT;
        min_req.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE;

        const std::array<attribute_set_t, 5> bad_rets = {{
            {.commonattr = min_req.commonattr | ATTR_CMN_FLAGS},
            {.commonattr = min_req.commonattr, .volattr = ATTR_VOL_INFO},
            {.commonattr = min_req.commonattr, .dirattr = ATTR_DIR_MOUNTSTATUS},
            {.commonattr = min_req.commonattr, .fileattr = ATTR_FILE_TOTALSIZE},
            {.commonattr = min_req.commonattr, .forkattr = ATTR_CMNEXT_PRIVATESIZE},
        }};
        for (const attribute_set_t& unreq_ret : bad_rets) {
            WireWriter w;
            w.write<uint32_t>(32);
            w.write<attribute_set_t>(unreq_ret);
            w.write<uint32_t>(VREG);
            w.write<uint32_t>(0);
            ByteCursor cur(w.bytes());
            const auto r = decode_attr_record(cur, min_req, bulk_def);
            CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
            if (!r.has_value()) {
                // Preserve raw hex mask in diagnostic message
                CHECK(r.error().message.find("0x") != std::string::npos);
            }
            CHECK(cur.position() == 0);
        }
    }

    // 8. Truncated fixed field inside record length
    {
        struct attrlist small_req{};
        small_req.bitmapcount = ATTR_BIT_MAP_COUNT;
        small_req.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FILEID;
        WireWriter w;
        w.write<uint32_t>(28);  // only 4 bytes left for 8-byte uint64_t fileid
        attribute_set_t ret{};
        ret.commonattr = small_req.commonattr;
        w.write<attribute_set_t>(ret);
        w.write<uint32_t>(0);
        ByteCursor cur(w.bytes());
        const auto r = decode_attr_record(cur, small_req, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 9. pack_inval with fileattr/dirattr requested but ATTR_CMN_OBJTYPE omitted
    {
        attribute_set_t ret{};
        ret.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME;
        const auto rec = build_record(req, ret, FixtureValues{}, true, 8, 0);
        ByteCursor cur(rec);
        const auto r = decode_attr_record(cur, req, bulk_inv);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 10. Malformed attrreference_t variants for ATTR_CMN_NAME
    const auto make_name_ref_case = [&](attrreference_t bad_ref, std::span<const std::byte> tail) {
        struct attrlist nreq{};
        nreq.bitmapcount = ATTR_BIT_MAP_COUNT;
        nreq.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE;
        attribute_set_t nret{};
        nret.commonattr = nreq.commonattr;

        WireWriter w;
        const std::size_t loff = w.write<uint32_t>(0);
        w.write<attribute_set_t>(nret);
        w.write<attrreference_t>(bad_ref);
        w.write<fsobj_type_t>(VREG);
        for (const std::byte b : tail) {
            w.bytes().push_back(b);
        }
        w.patch<uint32_t>(loff, static_cast<uint32_t>(w.size()));

        ByteCursor cur(w.bytes());
        const auto r = decode_attr_record(cur, nreq, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    };

    const std::array<std::byte, 8> valid_str{
        std::byte{'a'},
        std::byte{'b'},
        std::byte{'c'},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0},
    };
    // Negative offset
    make_name_ref_case(attrreference_t{.attr_dataoffset = -4, .attr_length = 4}, valid_str);
    // INT32_MIN offset (must not UB-overflow)
    make_name_ref_case(
        attrreference_t{.attr_dataoffset = std::numeric_limits<int32_t>::min(), .attr_length = 1},
        valid_str
    );
    // INT32_MAX offset
    make_name_ref_case(
        attrreference_t{.attr_dataoffset = std::numeric_limits<int32_t>::max(), .attr_length = 1},
        valid_str
    );
    // UINT32_MAX length
    make_name_ref_case(
        attrreference_t{.attr_dataoffset = 12, .attr_length = std::numeric_limits<uint32_t>::max()},
        valid_str
    );
    // Unaligned attr_dataoffset (% 4 != 0)
    make_name_ref_case(attrreference_t{.attr_dataoffset = 13, .attr_length = 3}, valid_str);
    // Overlaps fixed area (points at OBJTYPE at +8 instead of >= +12)
    make_name_ref_case(attrreference_t{.attr_dataoffset = 8, .attr_length = 4}, valid_str);
    // Empty slice (attr_length == 0)
    make_name_ref_case(attrreference_t{.attr_dataoffset = 12, .attr_length = 0}, valid_str);
    // Missing NUL terminator
    const std::array<std::byte, 4>
        no_nul{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'}};
    make_name_ref_case(attrreference_t{.attr_dataoffset = 12, .attr_length = 4}, no_nul);
    // Embedded NUL
    const std::array<std::byte, 4>
        emb_nul{std::byte{'a'}, std::byte{0}, std::byte{'b'}, std::byte{0}};
    make_name_ref_case(attrreference_t{.attr_dataoffset = 12, .attr_length = 4}, emb_nul);

    // 11. Small attrreference_t overrun past rec_len into trailing buffer bytes beyond the
    // record boundary (verifies subcursor(rec_len) isolates each record from subsequent bytes)
    {
        struct attrlist nreq{};
        nreq.bitmapcount = ATTR_BIT_MAP_COUNT;
        nreq.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE;
        attribute_set_t nret{};
        nret.commonattr = nreq.commonattr;

        WireWriter w;
        const std::size_t loff = w.write<uint32_t>(0);
        w.write<attribute_set_t>(nret);
        // Claims 8 bytes starting at +12 (offset 36..44), but rec_len is only 40
        w.write<attrreference_t>(attrreference_t{.attr_dataoffset = 12, .attr_length = 8});
        w.write<fsobj_type_t>(VREG);
        w.bytes().push_back(std::byte{'a'});
        w.bytes().push_back(std::byte{'b'});
        w.bytes().push_back(std::byte{'c'});
        w.bytes().push_back(std::byte{'d'});
        w.patch<uint32_t>(loff, static_cast<uint32_t>(w.size()));  // rec_len = 40

        // Append trailing buffer bytes right after rec_len (beyond the current record boundary)
        w.write_cstr("efg");
        w.align_to(8);

        ByteCursor cur(w.bytes());
        const auto r = decode_attr_record(cur, nreq, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }

    // 12. Malformed ATTR_CMNEXT_NOFIRMLINKPATH overlapping fixed area
    {
        struct attrlist nfpreq{};
        nfpreq.bitmapcount = ATTR_BIT_MAP_COUNT;
        nfpreq.commonattr  = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE;
        nfpreq.forkattr    = ATTR_CMNEXT_NOFIRMLINKPATH | ATTR_CMNEXT_REALDEVID;
        attribute_set_t nfpret{};
        nfpret.commonattr = nfpreq.commonattr;
        nfpret.forkattr   = nfpreq.forkattr;

        WireWriter w;
        const std::size_t loff = w.write<uint32_t>(0);
        w.write<attribute_set_t>(nfpret);
        w.write<fsobj_type_t>(VDIR);
        // Points at +8 (REALDEVID) instead of >= +12
        w.write<attrreference_t>(attrreference_t{.attr_dataoffset = 8, .attr_length = 4});
        w.write<dev_t>(0);
        w.write_cstr("/ok");
        w.patch<uint32_t>(loff, static_cast<uint32_t>(w.size()));

        ByteCursor cur(w.bytes());
        const auto r = decode_attr_record(cur, nfpreq, bulk_def);
        CHECK(!r.has_value() && r.error().status == DecodeStatus::malformed);
        CHECK(cur.position() == 0);
    }
}

void test_mocked_smbfs_nfs_wire_records() {
    const struct attrlist req = make_full_req(true);

    // Case 1: Remote FS omits ATTR_CMN_FILEID and all APFS forkattr bits
    {
        FixtureValues vals{};
        vals.name      = "remote_no_id.dat";
        vals.totalsize = 4096;
        vals.allocsize = 4096;
        attribute_set_t ret{};
        ret.commonattr =
            ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS;
        ret.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE;
        ret.forkattr = 0;

        for (const bool pack_inval : {false, true}) {
            const auto rec = build_record(req, ret, vals, pack_inval, 8, 0);
            ByteCursor cur(rec);
            const auto dec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            CHECK(dec.has_value());
            if (dec.has_value()) {
                CHECK(dec->name == "remote_no_id.dat");
                CHECK(!dec->fileid.has_value());
                CHECK(!dec->privatesize.has_value());
                CHECK(!dec->cloneid.has_value());
                CHECK(!dec->realdevid.has_value());
                CHECK(!dec->realfsid.has_value());
                CHECK(dec->totalsize == 4096);
            }
        }
    }

    // Case 2: Remote FS returns ATTR_CMN_FILEID == 0 (distinguishable from omitted)
    {
        FixtureValues vals{};
        vals.name   = "remote_zero_id.dat";
        vals.fileid = 0;
        attribute_set_t ret{};
        ret.commonattr =
            ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
        ret.fileattr = ATTR_FILE_TOTALSIZE;
        ret.forkattr = 0;

        const auto rec = build_record(req, ret, vals, false, 8, 0);
        ByteCursor cur(rec);
        const auto dec = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(dec.has_value());
        if (dec.has_value()) {
            CHECK(dec->fileid.has_value() && *dec->fileid == 0);
            CHECK(!dec->allocsize.has_value());
        }
    }

    // Case 3: Per-entry ATTR_CMN_ERROR == ESTALE and EACCES with OBJTYPE omitted
    // (mirrors XNU get_error_attributes() in both default and pack_inval modes),
    // followed by a normal sibling record in the same batch.
    for (const uint32_t err_code : {static_cast<uint32_t>(ESTALE), static_cast<uint32_t>(EACCES)}) {
        for (const bool pack_inval : {false, true}) {
            WireWriter err_w;
            const std::size_t loff = err_w.write<uint32_t>(0);
            attribute_set_t err_ret{};
            err_ret.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR | ATTR_CMN_NAME;
            err_w.write<attribute_set_t>(err_ret);
            err_w.write<uint32_t>(err_code);
            const std::size_t name_ref_off = err_w.write<attrreference_t>(attrreference_t{});
            // In pack_inval mode, kernel may leave trailing fixed placeholders before name bytes
            if (pack_inval) {
                err_w.write_poison(16);
            }
            err_w.align_to(4);
            const std::string_view err_name = (err_code == ESTALE) ? "stale_entry" : "denied_entry";
            const std::size_t str_off       = err_w.write_cstr(err_name);
            err_w.patch<attrreference_t>(
                name_ref_off,
                attrreference_t{
                    .attr_dataoffset = static_cast<int32_t>(str_off - name_ref_off),
                    .attr_length     = static_cast<uint32_t>(err_name.size() + 1),
                }
            );
            err_w.align_to(8);
            err_w.patch<uint32_t>(loff, static_cast<uint32_t>(err_w.size()));

            FixtureValues sib_vals{};
            sib_vals.name = "healthy_sibling";
            attribute_set_t sib_ret{};
            sib_ret.commonattr = req.commonattr;
            sib_ret.fileattr   = req.fileattr;
            sib_ret.forkattr   = 0;
            const auto sib_rec = build_record(req, sib_ret, sib_vals, pack_inval, 8, 0);

            std::vector<std::byte> batch;
            batch.insert(batch.end(), err_w.bytes().begin(), err_w.bytes().end());
            batch.insert(batch.end(), sib_rec.begin(), sib_rec.end());

            ByteCursor cur(batch);
            const auto r_err = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            CHECK(r_err.has_value());
            if (r_err.has_value()) {
                CHECK(r_err->entry_error == err_code);
                CHECK(r_err->name == err_name);
                CHECK(!r_err->objtype.has_value());
                CHECK(!r_err->fileid.has_value());
            }
            CHECK(cur.position() == err_w.size());

            const auto r_sib = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            CHECK(r_sib.has_value() && r_sib->name == "healthy_sibling");
            CHECK(cur.position() == batch.size());
        }
    }

    // Case 4: Minimal per-entry ATTR_CMN_ERROR != 0 record with ATTR_CMN_NAME omitted
    // (32 bytes = 4 len + 20 ret + 4 err + 4 pad) in both default and pack_inval modes.
    for (const bool pack_inval : {false, true}) {
        WireWriter err_w;
        err_w.write<uint32_t>(32);
        attribute_set_t err_ret{};
        err_ret.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR;
        err_w.write<attribute_set_t>(err_ret);
        err_w.write<uint32_t>(static_cast<uint32_t>(ESTALE));
        err_w.write<uint32_t>(0);

        ByteCursor cur(err_w.bytes());
        const auto r_err = decode_attr_record(
            cur,
            req,
            DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
        );
        CHECK(r_err.has_value());
        if (r_err.has_value()) {
            CHECK(r_err->entry_error == static_cast<uint32_t>(ESTALE));
            CHECK(!r_err->name.has_value());
            CHECK(!r_err->objtype.has_value());
        }
        CHECK(cur.position() == err_w.size());
    }
}

}  // namespace

int main() {
    try {
        test_full_records_and_bulk_batch();
        test_deliberate_field_omission_both_layouts();
        test_signed_off_t_and_genuine_zero_preservation();
        test_report_fullsize_vs_malformed_oversize();
        test_malformed_records();
        test_mocked_smbfs_nfs_wire_records();
        return g_failures == 0 ? 0 : 1;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION: %s\n", ex.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION\n");
        return 1;
    }
}
