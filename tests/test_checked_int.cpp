#include "core/checked_int.hpp"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <string>

namespace {

using apfsdu::ArithError;
using apfsdu::checked_add;
using apfsdu::checked_mul;
using apfsdu::checked_neg;
using apfsdu::checked_sub;
using apfsdu::checked_to_u64;
using apfsdu::format_decimal;
using apfsdu::i128;
using apfsdu::kI128Max;
using apfsdu::kI128Min;
using apfsdu::kU128Max;
using apfsdu::u128;
using apfsdu::widen_i128;

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

void test_u64_arithmetic() {
    constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();

    CHECK(checked_add(uint64_t{0}, uint64_t{0}) == 0ULL);
    CHECK(checked_add(uint64_t{40}, uint64_t{2}) == 42ULL);
    CHECK(checked_add(kMax, uint64_t{0}) == kMax);
    const auto add_ov = checked_add(kMax, uint64_t{1});
    CHECK(!add_ov.has_value() && add_ov.error() == ArithError::overflow);

    CHECK(checked_sub(uint64_t{42}, uint64_t{42}) == 0ULL);
    CHECK(checked_sub(kMax, uint64_t{1}) == kMax - 1);
    const auto sub_uf1 = checked_sub(uint64_t{0}, uint64_t{1});
    CHECK(!sub_uf1.has_value() && sub_uf1.error() == ArithError::underflow);
    const auto sub_uf2 = checked_sub(uint64_t{5}, uint64_t{6});
    CHECK(!sub_uf2.has_value() && sub_uf2.error() == ArithError::underflow);

    CHECK(checked_mul(uint64_t{0}, kMax) == 0ULL);
    CHECK(checked_mul(kMax, uint64_t{1}) == kMax);
    const auto mul_ov1 = checked_mul(uint64_t{1ULL << 32}, uint64_t{1ULL << 32});
    CHECK(!mul_ov1.has_value() && mul_ov1.error() == ArithError::overflow);
    const auto mul_ov2 = checked_mul(kMax, uint64_t{2});
    CHECK(!mul_ov2.has_value() && mul_ov2.error() == ArithError::overflow);
}

void test_i128_arithmetic_and_conversions() {
    constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();

    CHECK(kI128Max > 0);
    CHECK(kI128Min < 0);
    CHECK(checked_add(kI128Min, kI128Max) == i128{-1});

    // Addition boundaries
    CHECK(checked_add(kI128Max, i128{0}) == kI128Max);
    CHECK(checked_add(kI128Min, i128{0}) == kI128Min);
    const auto add_ov = checked_add(kI128Max, i128{1});
    CHECK(!add_ov.has_value() && add_ov.error() == ArithError::overflow);
    const auto add_uf = checked_add(kI128Min, i128{-1});
    CHECK(!add_uf.has_value() && add_uf.error() == ArithError::underflow);

    // Subtraction boundaries
    CHECK(checked_sub(kI128Min, kI128Min) == i128{0});
    const auto sub_ov1 = checked_sub(kI128Max, i128{-1});
    CHECK(!sub_ov1.has_value() && sub_ov1.error() == ArithError::overflow);
    const auto sub_ov2 = checked_sub(i128{0}, kI128Min);
    CHECK(!sub_ov2.has_value() && sub_ov2.error() == ArithError::overflow);
    const auto sub_uf = checked_sub(kI128Min, i128{1});
    CHECK(!sub_uf.has_value() && sub_uf.error() == ArithError::underflow);

    // Multiplication boundaries
    CHECK(checked_mul(i128{0}, kI128Min) == i128{0});
    CHECK(checked_mul(kI128Min, i128{1}) == kI128Min);
    const auto mul_min_neg1 = checked_mul(kI128Min, i128{-1});
    CHECK(!mul_min_neg1.has_value() && mul_min_neg1.error() == ArithError::overflow);
    const auto mul_ov = checked_mul(kI128Max, i128{2});
    CHECK(!mul_ov.has_value() && mul_ov.error() == ArithError::overflow);
    const auto mul_uf = checked_mul(kI128Max, i128{-2});
    CHECK(!mul_uf.has_value() && mul_uf.error() == ArithError::underflow);
    const auto mul_neg_neg = checked_mul(-kI128Max, i128{-2});
    CHECK(!mul_neg_neg.has_value() && mul_neg_neg.error() == ArithError::overflow);

    // (2^64 - 1)^2 exceeds INT128_MAX (2^127 - 1), while 2^63 * 2^63 = 2^126 fits
    const auto sq_u64max = checked_mul(widen_i128(kU64Max), widen_i128(kU64Max));
    CHECK(!sq_u64max.has_value() && sq_u64max.error() == ArithError::overflow);
    const auto sq_pow63 = checked_mul(widen_i128(1ULL << 63), widen_i128(1ULL << 63));
    CHECK(sq_pow63.has_value() && *sq_pow63 == (i128{1} << 126));

    // Negation boundaries
    CHECK(checked_neg(i128{0}) == i128{0});
    CHECK(checked_neg(i128{42}) == i128{-42});
    CHECK(checked_neg(i128{-42}) == i128{42});
    CHECK(checked_neg(kI128Max) == -kI128Max);
    const auto neg_min = checked_neg(kI128Min);
    CHECK(!neg_min.has_value() && neg_min.error() == ArithError::overflow);

    // Narrowing back to uint64_t
    CHECK(checked_to_u64(i128{0}) == 0ULL);
    CHECK(checked_to_u64(widen_i128(kU64Max)) == kU64Max);
    const auto narrow_neg = checked_to_u64(i128{-1});
    CHECK(!narrow_neg.has_value() && narrow_neg.error() == ArithError::underflow);
    const auto narrow_min = checked_to_u64(kI128Min);
    CHECK(!narrow_min.has_value() && narrow_min.error() == ArithError::underflow);
    const auto narrow_ov = checked_to_u64(widen_i128(kU64Max) + 1);
    CHECK(!narrow_ov.has_value() && narrow_ov.error() == ArithError::overflow);
    const auto narrow_max = checked_to_u64(kI128Max);
    CHECK(!narrow_max.has_value() && narrow_max.error() == ArithError::overflow);

    // LCA difference-fold pattern with values > 2^53
    constexpr uint64_t kWeight = (1ULL << 53) + 12345ULL;
    i128 leaf_a                = widen_i128(kWeight);
    i128 leaf_b                = widen_i128(kWeight);
    const auto lca_diff        = checked_sub(i128{0}, widen_i128(kWeight));
    CHECK(lca_diff.has_value());
    const auto sum_leaves = checked_add(leaf_a, leaf_b);
    CHECK(sum_leaves.has_value());
    const auto folded = checked_add(*sum_leaves, *lca_diff);
    CHECK(folded.has_value());
    CHECK(checked_to_u64(*folded) == kWeight);
}

void test_exact_decimal_formatting() {
    constexpr uint64_t kTwoTo53 = 1ULL << 53;  // 9007199254740992
    constexpr uint64_t kU64Max  = std::numeric_limits<uint64_t>::max();

    // uint64_t (including > 2^53 precision boundary where IEEE-754 double loses 1 ULP)
    CHECK(format_decimal(uint64_t{0}) == "0");
    CHECK(format_decimal(uint64_t{1}) == "1");
    CHECK(format_decimal(uint64_t{42}) == "42");
    CHECK(format_decimal(kTwoTo53) == "9007199254740992");
    CHECK(format_decimal(kTwoTo53 + 1) == "9007199254740993");
    CHECK(format_decimal(kTwoTo53 + 3) == "9007199254740995");
    CHECK(format_decimal(kU64Max) == "18446744073709551615");

    // u128
    CHECK(format_decimal(u128{0}) == "0");
    CHECK(format_decimal(kU128Max) == "340282366920938463463374607431768211455");

    // i128 (including > 2^53, kI128Max, kI128Min + 1, and kI128Min)
    CHECK(format_decimal(i128{0}) == "0");
    CHECK(format_decimal(i128{1}) == "1");
    CHECK(format_decimal(i128{-1}) == "-1");
    CHECK(format_decimal(widen_i128(kTwoTo53 + 1)) == "9007199254740993");
    CHECK(format_decimal(-widen_i128(kTwoTo53 + 1)) == "-9007199254740993");
    CHECK(format_decimal(kI128Max) == "170141183460469231731687303715884105727");
    CHECK(format_decimal(kI128Min + 1) == "-170141183460469231731687303715884105727");
    CHECK(format_decimal(kI128Min) == "-170141183460469231731687303715884105728");
}

}  // namespace

int main() {
    try {
        test_u64_arithmetic();
        test_i128_arithmetic_and_conversions();
        test_exact_decimal_formatting();
        return g_failures == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION: %s\n", e.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION\n");
        return 1;
    }
}
