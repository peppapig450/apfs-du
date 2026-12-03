#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <string>

namespace apfsdu {

__extension__ using i128 = __int128;
__extension__ using u128 = unsigned __int128;

static_assert(sizeof(i128) == 16);
static_assert(sizeof(u128) == 16);

inline constexpr u128 kU128Max = ~u128{0};
inline constexpr i128 kI128Max = static_cast<i128>(kU128Max >> 1);
inline constexpr i128 kI128Min = -kI128Max - 1;

enum class ArithError {
    overflow,
    underflow,
};

// ============================================================================
// Checked uint64_t arithmetic
// ============================================================================

[[nodiscard]] constexpr std::expected<uint64_t, ArithError>
checked_add(uint64_t a, uint64_t b) noexcept {
    uint64_t out = 0;
    if (__builtin_add_overflow(a, b, &out)) {
        return std::unexpected(ArithError::overflow);
    }
    return out;
}

[[nodiscard]] constexpr std::expected<uint64_t, ArithError>
checked_sub(uint64_t a, uint64_t b) noexcept {
    uint64_t out = 0;
    if (__builtin_sub_overflow(a, b, &out)) {
        return std::unexpected(ArithError::underflow);
    }
    return out;
}

[[nodiscard]] constexpr std::expected<uint64_t, ArithError>
checked_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t out = 0;
    if (__builtin_mul_overflow(a, b, &out)) {
        return std::unexpected(ArithError::overflow);
    }
    return out;
}

// ============================================================================
// Checked __int128 arithmetic & uint64_t conversions
// ============================================================================

[[nodiscard]] constexpr std::expected<i128, ArithError> checked_add(i128 a, i128 b) noexcept {
    i128 out = 0;
    if (__builtin_add_overflow(a, b, &out)) {
        return std::unexpected(a > 0 ? ArithError::overflow : ArithError::underflow);
    }
    return out;
}

[[nodiscard]] constexpr std::expected<i128, ArithError> checked_sub(i128 a, i128 b) noexcept {
    i128 out = 0;
    if (__builtin_sub_overflow(a, b, &out)) {
        return std::unexpected(a >= 0 ? ArithError::overflow : ArithError::underflow);
    }
    return out;
}

[[nodiscard]] constexpr std::expected<i128, ArithError> checked_mul(i128 a, i128 b) noexcept {
    i128 out = 0;
    if (__builtin_mul_overflow(a, b, &out)) {
        const bool same_sign = (a > 0) == (b > 0);
        return std::unexpected(same_sign ? ArithError::overflow : ArithError::underflow);
    }
    return out;
}

[[nodiscard]] constexpr std::expected<i128, ArithError> checked_neg(i128 a) noexcept {
    if (a == kI128Min) {
        return std::unexpected(ArithError::overflow);
    }
    return -a;
}

[[nodiscard]] constexpr i128 widen_i128(uint64_t v) noexcept { return static_cast<i128>(v); }

[[nodiscard]] constexpr std::expected<uint64_t, ArithError> checked_to_u64(i128 v) noexcept {
    if (v < 0) {
        return std::unexpected(ArithError::underflow);
    }
    if (v > static_cast<i128>(std::numeric_limits<uint64_t>::max())) {
        return std::unexpected(ArithError::overflow);
    }
    return static_cast<uint64_t>(v);
}

// ============================================================================
// Exact locale-independent decimal formatting
// ============================================================================

namespace detail {

template <typename Unsigned>
[[nodiscard]] inline std::string format_unsigned_decimal(Unsigned value, bool negative) {
    // Max u128 is 39 decimal digits; +1 for optional leading '-'.
    std::array<char, 40> buf{};
    std::size_t idx = buf.size();
    if (value == 0) {
        buf[--idx] = '0';
    } else {
        while (value > 0) {
            const auto digit  = static_cast<unsigned>(value % 10);
            buf[--idx]        = static_cast<char>('0' + digit);
            value            /= 10;
        }
    }
    if (negative) {
        buf[--idx] = '-';
    }
    const std::span<const char> slice = std::span<const char>{buf}.subspan(idx);
    return std::string(slice.data(), slice.size());
}

}  // namespace detail

[[nodiscard]] inline std::string format_decimal(uint64_t value) {
    return detail::format_unsigned_decimal(value, false);
}

[[nodiscard]] inline std::string format_decimal(u128 value) {
    return detail::format_unsigned_decimal(value, false);
}

[[nodiscard]] inline std::string format_decimal(i128 value) {
    if (value >= 0) {
        return detail::format_unsigned_decimal(static_cast<u128>(value), false);
    }
    // Two's-complement unsigned negation avoids signed overflow on kI128Min.
    const u128 magnitude = u128{0} - static_cast<u128>(value);
    return detail::format_unsigned_decimal(magnitude, true);
}

}  // namespace apfsdu
