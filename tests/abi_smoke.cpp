#include <sys/attr.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/snapshot.h>
#include <sys/stat.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <type_traits>

// ============================================================================
// Toolchain, libc++ hardening, and architecture assumptions (macOS 15+ LP64)
// ============================================================================

static_assert(__cplusplus >= 202302L, "apfs-du requires C++23 or newer");

#if !defined(_LIBCPP_VERSION)
#error "apfs-du requires Apple libc++"
#endif

#if !defined(_LIBCPP_HARDENING_MODE) || \
    (_LIBCPP_HARDENING_MODE != _LIBCPP_HARDENING_MODE_EXTENSIVE)
#error "apfs-du requires _LIBCPP_HARDENING_MODE_EXTENSIVE"
#endif

// Target architecture assumptions: 64-bit little-endian LP64 (arm64 primary;
// x86_64 shares these scalar widths and struct layouts on macOS).
static_assert(sizeof(void*) == 8, "Expected 64-bit LP64 pointer width on macOS");
static_assert(std::endian::native == std::endian::little,
              "Expected little-endian byte order on macOS");
static_assert(alignof(std::max_align_t) >= 8,
              "Expected >= 8-byte max alignment for getattrlistbulk record buffers");

// ============================================================================
// Darwin ABI struct layouts & alignment assumptions (design doc §3)
// ============================================================================

// attrreference_t: relative signed 32-bit byte offset + unsigned 32-bit length.
static_assert(sizeof(attrreference_t) == 8,
              "attrreference_t must be 8 bytes");
static_assert(alignof(attrreference_t) == 4,
              "attrreference_t must be 4-byte aligned");
static_assert(offsetof(attrreference_t, attr_dataoffset) == 0,
              "attrreference_t::attr_dataoffset must be at offset 0");
static_assert(offsetof(attrreference_t, attr_length) == 4,
              "attrreference_t::attr_length must be at offset 4");
static_assert(std::is_same_v<decltype(attrreference_t::attr_dataoffset), int32_t>,
              "attrreference_t::attr_dataoffset must be signed int32_t");
static_assert(std::is_same_v<decltype(attrreference_t::attr_length), uint32_t>,
              "attrreference_t::attr_length must be unsigned uint32_t");

// struct attrlist: 5 attribute groups (bitmapcount = 5, reserved = 0).
static_assert(ATTR_BIT_MAP_COUNT == 5,
              "ATTR_BIT_MAP_COUNT must be 5");
static_assert(sizeof(attrgroup_t) == 4,
              "attrgroup_t must be 4 bytes");
static_assert(sizeof(struct attrlist) == 24,
              "struct attrlist must be 24 bytes");
static_assert(alignof(struct attrlist) == 4,
              "struct attrlist must be 4-byte aligned");
static_assert(offsetof(struct attrlist, bitmapcount) == 0,
              "attrlist::bitmapcount must be at offset 0");
static_assert(offsetof(struct attrlist, reserved) == 2,
              "attrlist::reserved must be at offset 2");
static_assert(offsetof(struct attrlist, commonattr) == 4,
              "attrlist::commonattr must be at offset 4");
static_assert(offsetof(struct attrlist, volattr) == 8,
              "attrlist::volattr must be at offset 8");
static_assert(offsetof(struct attrlist, dirattr) == 12,
              "attrlist::dirattr must be at offset 12");
static_assert(offsetof(struct attrlist, fileattr) == 16,
              "attrlist::fileattr must be at offset 16");
static_assert(offsetof(struct attrlist, forkattr) == 20,
              "attrlist::forkattr must be at offset 20");

// attribute_set_t: returned-attribute bitmap packed in ATTR_CMN_RETURNED_ATTRS.
static_assert(sizeof(attribute_set_t) == 20,
              "attribute_set_t must be 20 bytes");
static_assert(alignof(attribute_set_t) == 4,
              "attribute_set_t must be 4-byte aligned");
static_assert(offsetof(attribute_set_t, commonattr) == 0,
              "attribute_set_t::commonattr must be at offset 0");
static_assert(offsetof(attribute_set_t, volattr) == 4,
              "attribute_set_t::volattr must be at offset 4");
static_assert(offsetof(attribute_set_t, dirattr) == 8,
              "attribute_set_t::dirattr must be at offset 8");
static_assert(offsetof(attribute_set_t, fileattr) == 12,
              "attribute_set_t::fileattr must be at offset 12");
static_assert(offsetof(attribute_set_t, forkattr) == 16,
              "attribute_set_t::forkattr must be at offset 16");

// Volume capability & attribute structs (ATTR_VOL_CAPABILITIES / ATTR_VOL_ATTRIBUTES).
static_assert(sizeof(vol_capabilities_set_t) == 16,
              "vol_capabilities_set_t must be 16 bytes (4 x uint32_t)");
static_assert(sizeof(vol_capabilities_attr_t) == 32,
              "vol_capabilities_attr_t must be 32 bytes");
static_assert(alignof(vol_capabilities_attr_t) == 4,
              "vol_capabilities_attr_t must be 4-byte aligned");
static_assert(offsetof(vol_capabilities_attr_t, capabilities) == 0,
              "vol_capabilities_attr_t::capabilities must be at offset 0");
static_assert(offsetof(vol_capabilities_attr_t, valid) == 16,
              "vol_capabilities_attr_t::valid must be at offset 16");
static_assert(sizeof(vol_attributes_attr_t) == 40,
              "vol_attributes_attr_t must be 40 bytes");
static_assert(alignof(vol_attributes_attr_t) == 4,
              "vol_attributes_attr_t must be 4-byte aligned");
static_assert(offsetof(vol_attributes_attr_t, validattr) == 0,
              "vol_attributes_attr_t::validattr must be at offset 0");
static_assert(offsetof(vol_attributes_attr_t, nativeattr) == 20,
              "vol_attributes_attr_t::nativeattr must be at offset 20");

// Wire scalar types used inside getattrlist / getattrlistbulk records (§3):
// single-result fields align to 4 bytes; bulk records start on 8-byte boundaries
// with a leading uint32_t record length followed by attribute_set_t.
static_assert(sizeof(off_t) == 8 && std::is_signed_v<off_t>,
              "off_t must be signed 64-bit");
static_assert(sizeof(dev_t) == 4 && std::is_signed_v<dev_t>,
              "dev_t must be signed 32-bit");
static_assert(sizeof(fsid_t) == 8 && alignof(fsid_t) == 4,
              "fsid_t must be 8 bytes with 4-byte alignment");
static_assert(sizeof(fsobj_type_t) == 4 && std::is_unsigned_v<fsobj_type_t>,
              "fsobj_type_t must be unsigned 32-bit");
static_assert((sizeof(uint32_t) % 4) == 0 && (sizeof(attribute_set_t) % 4) == 0,
              "getattrlistbulk record prefix and returned-attrs mask must preserve 4-byte field alignment");

// struct log2phys: explicitly 4-byte packed in <sys/fcntl.h> (#pragma pack(4)).
// Without 4-byte packing, 64-bit off_t fields would pad l2p_contigbytes to offset 8.
static_assert(sizeof(struct log2phys) == 20,
              "struct log2phys must be 20 bytes under #pragma pack(4)");
static_assert(alignof(struct log2phys) == 4,
              "struct log2phys must be 4-byte aligned under #pragma pack(4)");
static_assert(offsetof(struct log2phys, l2p_flags) == 0,
              "log2phys::l2p_flags must be at offset 0");
static_assert(offsetof(struct log2phys, l2p_contigbytes) == 4,
              "log2phys::l2p_contigbytes must be at offset 4");
static_assert(offsetof(struct log2phys, l2p_devoffset) == 12,
              "log2phys::l2p_devoffset must be at offset 12");

// ============================================================================
// Required Darwin selector, option, and flag constants (design doc §3)
// ============================================================================

// getattrlist / getattrlistbulk options
static_assert(FSOPT_NOFOLLOW == 0x00000001u,
              "FSOPT_NOFOLLOW must equal 0x00000001");
static_assert(FSOPT_REPORT_FULLSIZE == 0x00000004u,
              "FSOPT_REPORT_FULLSIZE must equal 0x00000004");
static_assert(FSOPT_PACK_INVAL_ATTRS == 0x00000008u,
              "FSOPT_PACK_INVAL_ATTRS must equal 0x00000008");
static_assert(FSOPT_ATTR_CMN_EXTENDED == 0x00000020u,
              "FSOPT_ATTR_CMN_EXTENDED must equal 0x00000020");

// Common attribute selectors
static_assert(ATTR_CMN_NAME == 0x00000001u,
              "ATTR_CMN_NAME must equal 0x00000001");
static_assert(ATTR_CMN_OBJTYPE == 0x00000008u,
              "ATTR_CMN_OBJTYPE must equal 0x00000008");
static_assert(ATTR_CMN_FLAGS == 0x00040000u,
              "ATTR_CMN_FLAGS must equal 0x00040000");
static_assert(ATTR_CMN_FILEID == 0x02000000u,
              "ATTR_CMN_FILEID must equal 0x02000000");
static_assert(ATTR_CMN_ERROR == 0x20000000u,
              "ATTR_CMN_ERROR must equal 0x20000000");
static_assert(ATTR_CMN_RETURNED_ATTRS == 0x80000000u,
              "ATTR_CMN_RETURNED_ATTRS must equal 0x80000000");
static_assert(ATTR_BULK_REQUIRED == 0x80000001u,
              "ATTR_BULK_REQUIRED must equal ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS (0x80000001)");

// Volume attribute selectors and capability bits
static_assert(ATTR_VOL_CAPABILITIES == 0x00020000u,
              "ATTR_VOL_CAPABILITIES must equal 0x00020000");
static_assert(ATTR_VOL_ATTRIBUTES == 0x40000000u,
              "ATTR_VOL_ATTRIBUTES must equal 0x40000000");
static_assert(ATTR_VOL_INFO == 0x80000000u,
              "ATTR_VOL_INFO must equal 0x80000000");
static_assert(VOL_CAPABILITIES_FORMAT == 0,
              "VOL_CAPABILITIES_FORMAT index must be 0");
static_assert(VOL_CAP_FMT_CLONE_MAPPING == 0x04000000u,
              "VOL_CAP_FMT_CLONE_MAPPING must equal 0x04000000");

// Directory attribute selectors and mountstatus flags
static_assert(ATTR_DIR_MOUNTSTATUS == 0x00000004u,
              "ATTR_DIR_MOUNTSTATUS must equal 0x00000004");
static_assert(DIR_MNTSTATUS_MNTPOINT == 0x00000001u,
              "DIR_MNTSTATUS_MNTPOINT must equal 0x00000001");
static_assert(DIR_MNTSTATUS_TRIGGER == 0x00000002u,
              "DIR_MNTSTATUS_TRIGGER must equal 0x00000002");

// File attribute selectors
static_assert(ATTR_FILE_LINKCOUNT == 0x00000001u,
              "ATTR_FILE_LINKCOUNT must equal 0x00000001");
static_assert(ATTR_FILE_TOTALSIZE == 0x00000002u,
              "ATTR_FILE_TOTALSIZE must equal 0x00000002");
static_assert(ATTR_FILE_ALLOCSIZE == 0x00000004u,
              "ATTR_FILE_ALLOCSIZE must equal 0x00000004");
static_assert(ATTR_FILE_DATALENGTH == 0x00000200u,
              "ATTR_FILE_DATALENGTH must equal 0x00000200");
static_assert(ATTR_FILE_DATAALLOCSIZE == 0x00000400u,
              "ATTR_FILE_DATAALLOCSIZE must equal 0x00000400");
static_assert(ATTR_FILE_RSRCLENGTH == 0x00001000u,
              "ATTR_FILE_RSRCLENGTH must equal 0x00001000");
static_assert(ATTR_FILE_RSRCALLOCSIZE == 0x00002000u,
              "ATTR_FILE_RSRCALLOCSIZE must equal 0x00002000");

// Extended common attribute selectors (passed in forkattr with FSOPT_ATTR_CMN_EXTENDED)
static_assert(ATTR_CMNEXT_PRIVATESIZE == 0x00000008u,
              "ATTR_CMNEXT_PRIVATESIZE must equal 0x00000008");
static_assert(ATTR_CMNEXT_LINKID == 0x00000010u,
              "ATTR_CMNEXT_LINKID must equal 0x00000010");
static_assert(ATTR_CMNEXT_NOFIRMLINKPATH == 0x00000020u,
              "ATTR_CMNEXT_NOFIRMLINKPATH must equal 0x00000020");
static_assert(ATTR_CMNEXT_REALDEVID == 0x00000040u,
              "ATTR_CMNEXT_REALDEVID must equal 0x00000040");
static_assert(ATTR_CMNEXT_REALFSID == 0x00000080u,
              "ATTR_CMNEXT_REALFSID must equal 0x00000080");
static_assert(ATTR_CMNEXT_CLONEID == 0x00000100u,
              "ATTR_CMNEXT_CLONEID must equal 0x00000100");
static_assert(ATTR_CMNEXT_EXT_FLAGS == 0x00000200u,
              "ATTR_CMNEXT_EXT_FLAGS must equal 0x00000200");
static_assert(ATTR_CMNEXT_RECURSIVE_GENCOUNT == 0x00000400u,
              "ATTR_CMNEXT_RECURSIVE_GENCOUNT must equal 0x00000400");
static_assert(ATTR_CMNEXT_CLONE_REFCNT == 0x00001000u,
              "ATTR_CMNEXT_CLONE_REFCNT must equal 0x00001000");

// BSD and extended file flags (<sys/stat.h>)
static_assert(UF_COMPRESSED == 0x00000020u,
              "UF_COMPRESSED must equal 0x00000020");
static_assert(SF_RESTRICTED == 0x00080000u,
              "SF_RESTRICTED must equal 0x00080000");
static_assert(SF_FIRMLINK == 0x00800000u,
              "SF_FIRMLINK must equal 0x00800000");
static_assert(SF_DATALESS == 0x40000000u,
              "SF_DATALESS must equal 0x40000000");
static_assert(EF_MAY_SHARE_BLOCKS == 0x00000001u,
              "EF_MAY_SHARE_BLOCKS must equal 0x00000001");
static_assert(EF_NO_XATTRS == 0x00000002u,
              "EF_NO_XATTRS must equal 0x00000002");
static_assert(EF_IS_SYNTHETIC == 0x00000020u,
              "EF_IS_SYNTHETIC must equal 0x00000020");
static_assert(EF_SHARES_ALL_BLOCKS == 0x00000040u,
              "EF_SHARES_ALL_BLOCKS must equal 0x00000040");

// fcntl extent-mapping selectors (<sys/fcntl.h>)
static_assert(F_LOG2PHYS == 49,
              "F_LOG2PHYS must equal 49");
static_assert(F_LOG2PHYS_EXT == 65,
              "F_LOG2PHYS_EXT must equal 65");

// Nonmaterialization and atime guard selectors (<sys/resource.h>)
static_assert(IOPOL_TYPE_VFS_ATIME_UPDATES == 2,
              "IOPOL_TYPE_VFS_ATIME_UPDATES must equal 2");
static_assert(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES == 3,
              "IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES must equal 3");
static_assert(IOPOL_ATIME_UPDATES_OFF == 1,
              "IOPOL_ATIME_UPDATES_OFF must equal 1");
static_assert(IOPOL_MATERIALIZE_DATALESS_FILES_OFF == 1,
              "IOPOL_MATERIALIZE_DATALESS_FILES_OFF must equal 1");

// ============================================================================
// C++23 libc++ smoke test (std::expected + std::span at macOS 15.0 floor)
// ============================================================================

namespace {

enum class SliceError {
  out_of_bounds,
  empty_slice,
};

std::expected<std::span<const std::byte>, SliceError>
checked_subspan(std::span<const std::byte> buffer, std::size_t offset, std::size_t count) {
  if (offset > buffer.size() || count > buffer.size() - offset) {
    return std::unexpected(SliceError::out_of_bounds);
  }
  if (count == 0) {
    return std::unexpected(SliceError::empty_slice);
  }
  return buffer.subspan(offset, count);
}

std::expected<uint32_t, SliceError>
sum_bytes(std::span<const std::byte> slice) {
  uint32_t total = 0;
  for (std::byte b : slice) {
    total += std::to_integer<uint32_t>(b);
  }
  return total;
}

}  // namespace

int main() {
  constexpr std::array<uint8_t, 8> raw{1, 2, 3, 4, 5, 6, 7, 8};
  const std::span<const std::byte> bytes = std::as_bytes(std::span{raw});

  const auto valid = checked_subspan(bytes, 2, 4).and_then(sum_bytes);
  if (!valid.has_value() || *valid != (3u + 4u + 5u + 6u)) {
    return 1;
  }

  const auto oob = checked_subspan(bytes, 6, 4);
  if (oob.has_value() || oob.error() != SliceError::out_of_bounds) {
    return 2;
  }

  const auto empty = checked_subspan(bytes, 0, 0);
  if (empty.has_value() || empty.error() != SliceError::empty_slice) {
    return 3;
  }

  return 0;
}
