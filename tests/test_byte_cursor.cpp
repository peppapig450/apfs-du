#include "core/byte_cursor.hpp"

#include <sys/attr.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>

namespace {

using apfsdu::ByteCursor;
using apfsdu::CursorError;

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

void test_unaligned_scalar_reads_and_bounds() {
    std::array<std::byte, 15> buf{};
    buf[0]                      = std::byte{0xAA};
    const uint64_t expected_u64 = 0x0102030405060708ULL;
    const uint32_t expected_u32 = 0xDEADBEEFU;
    const uint16_t expected_u16 = 0x1234U;
    std::memcpy(
        std::span{buf}.subspan(1, sizeof(expected_u64)).data(),
        &expected_u64,
        sizeof(expected_u64)
    );
    std::memcpy(
        std::span{buf}.subspan(9, sizeof(expected_u32)).data(),
        &expected_u32,
        sizeof(expected_u32)
    );
    std::memcpy(
        std::span{buf}.subspan(13, sizeof(expected_u16)).data(),
        &expected_u16,
        sizeof(expected_u16)
    );

    ByteCursor cursor(buf);
    CHECK(cursor.size() == 15);
    CHECK(cursor.position() == 0);
    CHECK(cursor.remaining() == 15);
    CHECK(!cursor.empty());

    const auto b0 = cursor.read<uint8_t>();
    CHECK(b0.has_value() && *b0 == 0xAA);
    CHECK(cursor.position() == 1);

    // Odd offset unaligned reads (must be UBSan-clean via memcpy)
    const auto v64 = cursor.read<uint64_t>();
    CHECK(v64.has_value() && *v64 == expected_u64);
    CHECK(cursor.position() == 9);

    const auto v32 = cursor.read<uint32_t>();
    CHECK(v32.has_value() && *v32 == expected_u32);
    CHECK(cursor.position() == 13);

    // Attempting to read 4 bytes when 2 remain must fail without advancing
    const auto oob = cursor.read<uint32_t>();
    CHECK(!oob.has_value() && oob.error() == CursorError::out_of_bounds);
    CHECK(cursor.position() == 13);
    CHECK(cursor.remaining() == 2);

    const auto v16 = cursor.read<uint16_t>();
    CHECK(v16.has_value() && *v16 == expected_u16);
    CHECK(cursor.empty());
    CHECK(cursor.remaining() == 0);

    // Zero-length read_bytes / skip at EOF succeed
    const auto empty_bytes = cursor.read_bytes(0);
    CHECK(empty_bytes.has_value() && empty_bytes->empty());
    CHECK(cursor.skip(0).has_value());

    // Non-zero read_bytes / skip at EOF fail
    const auto bad_bytes = cursor.read_bytes(1);
    CHECK(!bad_bytes.has_value() && bad_bytes.error() == CursorError::out_of_bounds);
    const auto bad_skip = cursor.skip(1);
    CHECK(!bad_skip.has_value() && bad_skip.error() == CursorError::out_of_bounds);
}

void test_align_up_and_subcursor() {
    std::array<std::byte, 10> buf{};
    for (std::size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<std::byte>(i);
    }

    ByteCursor cursor(buf);
    CHECK(cursor.align_up(4).has_value());
    CHECK(cursor.position() == 0);

    CHECK(cursor.skip(1).has_value());
    CHECK(cursor.align_up(4).has_value());
    CHECK(cursor.position() == 4);

    // Invalid alignments (0 and non-power-of-two) leave position untouched
    const auto zero_align = cursor.align_up(0);
    CHECK(!zero_align.has_value() && zero_align.error() == CursorError::invalid_alignment);
    CHECK(cursor.position() == 4);

    const auto non_pow2 = cursor.align_up(3);
    CHECK(!non_pow2.has_value() && non_pow2.error() == CursorError::invalid_alignment);
    CHECK(cursor.position() == 4);

    // Subcursor isolates bounds to its slice
    auto sub = cursor.subcursor(3);
    CHECK(sub.has_value());
    CHECK(cursor.position() == 7);
    CHECK(sub->size() == 3);
    const auto first = sub->read<uint8_t>();
    CHECK(first.has_value() && *first == 4);
    const auto sub_oob = sub->read<uint32_t>();
    CHECK(!sub_oob.has_value() && sub_oob.error() == CursorError::out_of_bounds);
    CHECK(sub->position() == 1);

    // Alignment padding past end fails without moving position
    CHECK(cursor.position() == 7);
    const auto align_oob = cursor.align_up(8);
    CHECK(align_oob.has_value());
    CHECK(cursor.position() == 8);
    CHECK(cursor.skip(1).has_value());
    const auto align_past_end = cursor.align_up(8);
    CHECK(!align_past_end.has_value() && align_past_end.error() == CursorError::out_of_bounds);
    CHECK(cursor.position() == 9);
}

void test_slice_at_bounds() {
    std::array<std::byte, 8> buf{};
    ByteCursor cursor(buf);

    CHECK(cursor.slice_at(0, 8).has_value());
    CHECK(cursor.slice_at(8, 0).has_value());

    const auto bad1 = cursor.slice_at(9, 0);
    CHECK(!bad1.has_value() && bad1.error() == CursorError::out_of_bounds);

    const auto bad2 = cursor.slice_at(4, std::numeric_limits<std::size_t>::max());
    CHECK(!bad2.has_value() && bad2.error() == CursorError::out_of_bounds);
}

void test_attrreference_signed_offset_slicing() {
    // Layout: [4-byte prefix][attrreference_t at offset 4][4-byte pad]["hello" at offset 16]
    std::array<std::byte, 21> buf{};
    buf[0] = std::byte{'P'};
    buf[1] = std::byte{'R'};
    buf[2] = std::byte{'E'};
    buf[3] = std::byte{'!'};

    const attrreference_t good_ref{
        .attr_dataoffset = 12,  // 4 + 12 = 16
        .attr_length     = 5,
    };
    std::memcpy(std::span{buf}.subspan(4, sizeof(good_ref)).data(), &good_ref, sizeof(good_ref));

    const std::string_view payload = "hello";
    std::memcpy(std::span{buf}.subspan(16, payload.size()).data(), payload.data(), payload.size());

    ByteCursor cursor(buf);
    CHECK(cursor.skip(4).has_value());

    const auto sliced = cursor.read_attrref_slice();
    CHECK(sliced.has_value());
    CHECK(cursor.position() == 12);
    CHECK(sliced->size() == 5);
    CHECK(std::memcmp(sliced->data(), payload.data(), payload.size()) == 0);

    // Valid negative relative offset staying within buffer (base=4, rel=-4, len=4 -> "PRE!")
    const auto neg_valid = cursor.slice_relative(4, -4, 4);
    CHECK(neg_valid.has_value());
    CHECK(neg_valid->size() == 4);
    CHECK(std::memcmp(neg_valid->data(), "PRE!", 4) == 0);

    // Zero-length slice at exact end of buffer
    const auto end_zero = cursor.slice_relative(4, 17, 0);
    CHECK(end_zero.has_value() && end_zero->empty());

    // Negative offset going before buffer start
    const auto neg_oob = cursor.slice_relative(4, -5, 1);
    CHECK(!neg_oob.has_value() && neg_oob.error() == CursorError::out_of_bounds);

    // INT32_MIN offset must not trigger signed overflow UB
    const auto min_off = cursor.slice_relative(4, std::numeric_limits<int32_t>::min(), 0);
    CHECK(!min_off.has_value() && min_off.error() == CursorError::out_of_bounds);

    // INT32_MAX offset must not overflow
    const auto max_off = cursor.slice_relative(4, std::numeric_limits<int32_t>::max(), 1);
    CHECK(!max_off.has_value() && max_off.error() == CursorError::out_of_bounds);

    // UINT32_MAX length must not overflow
    const auto max_len = cursor.slice_relative(4, 0, std::numeric_limits<uint32_t>::max());
    CHECK(!max_len.has_value() && max_len.error() == CursorError::out_of_bounds);

    // Base offset past buffer end
    const auto bad_base = cursor.slice_relative(buf.size() + 1, 0, 0);
    CHECK(!bad_base.has_value() && bad_base.error() == CursorError::out_of_bounds);

    // Malformed attrreference_t inside read_attrref_slice must not advance cursor
    std::array<std::byte, 12> bad_buf{};
    const attrreference_t bad_ref{
        .attr_dataoffset = 8,
        .attr_length     = 5,  // 8 + 5 = 13 > 12
    };
    std::memcpy(bad_buf.data(), &bad_ref, sizeof(bad_ref));

    ByteCursor bad_cursor(bad_buf);
    const auto bad_read = bad_cursor.read_attrref_slice();
    CHECK(!bad_read.has_value() && bad_read.error() == CursorError::out_of_bounds);
    CHECK(bad_cursor.position() == 0);

    // Truncated attrreference_t (< 8 bytes remaining) must not advance cursor
    ByteCursor short_cursor(std::span<const std::byte>(bad_buf).first(7));
    const auto short_read = short_cursor.read_attrref_slice();
    CHECK(!short_read.has_value() && short_read.error() == CursorError::out_of_bounds);
    CHECK(short_cursor.position() == 0);

    // Unaligned attr_dataoffset (must be a multiple of 4 per getattrlist(2))
    const attrreference_t unaligned_pos_ref{
        .attr_dataoffset = 9,
        .attr_length     = 2,
    };
    const auto unaligned_slice = cursor.slice_attrref(4, unaligned_pos_ref);
    CHECK(
        !unaligned_slice.has_value() && unaligned_slice.error() == CursorError::invalid_alignment
    );

    const attrreference_t unaligned_neg_ref{
        .attr_dataoffset = -2,
        .attr_length     = 2,
    };
    const auto unaligned_neg_slice = cursor.slice_attrref(4, unaligned_neg_ref);
    CHECK(
        !unaligned_neg_slice.has_value()
        && unaligned_neg_slice.error() == CursorError::invalid_alignment
    );

    std::array<std::byte, 16> unaligned_buf{};
    std::memcpy(unaligned_buf.data(), &unaligned_pos_ref, sizeof(unaligned_pos_ref));
    ByteCursor unaligned_cursor(unaligned_buf);
    const auto unaligned_read = unaligned_cursor.read_attrref_slice();
    CHECK(!unaligned_read.has_value() && unaligned_read.error() == CursorError::invalid_alignment);
    CHECK(unaligned_cursor.position() == 0);
}

}  // namespace

int main() {
    test_unaligned_scalar_reads_and_bounds();
    test_align_up_and_subcursor();
    test_slice_at_bounds();
    test_attrreference_signed_offset_slicing();
    return g_failures == 0 ? 0 : 1;
}
