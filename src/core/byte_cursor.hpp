#pragma once

#include <sys/attr.h>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <type_traits>

namespace apfsdu {

enum class CursorError {
    out_of_bounds,
    invalid_alignment,
};

class ByteCursor {
public:
    explicit constexpr ByteCursor(std::span<const std::byte> buffer) noexcept
        : buf_(buffer) {}

    [[nodiscard]] constexpr std::size_t size() const noexcept { return buf_.size(); }

    [[nodiscard]] constexpr std::size_t position() const noexcept { return pos_; }

    [[nodiscard]] constexpr std::size_t remaining() const noexcept { return buf_.size() - pos_; }

    [[nodiscard]] constexpr bool empty() const noexcept { return remaining() == 0; }

    [[nodiscard]] constexpr std::span<const std::byte> remaining_span() const noexcept {
        return buf_.subspan(pos_);
    }

    // T must match the native ABI layout of the field being read.
    // Every bit pattern must represent a valid value of T.
    // Trivial copyability alone does not guarantee this.
    template <typename T>
        requires(
            std::is_trivially_copyable_v<T> && !std::is_pointer_v<T> && !std::is_reference_v<T>
        )
    [[nodiscard]] std::expected<T, CursorError> read() noexcept {
        if (sizeof(T) > remaining()) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        const std::span<const std::byte> src = buf_.subspan(pos_, sizeof(T));
        T value{};
        std::memcpy(&value, src.data(), sizeof(T));
        pos_ += sizeof(T);
        return value;
    }

    [[nodiscard]] std::expected<std::span<const std::byte>, CursorError> read_bytes(
        std::size_t count
    ) noexcept {
        if (count > remaining()) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        const std::span<const std::byte> out  = buf_.subspan(pos_, count);
        pos_                                 += count;
        return out;
    }

    [[nodiscard]] std::expected<void, CursorError> skip(std::size_t count) noexcept {
        if (count > remaining()) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        pos_ += count;
        return {};
    }

    [[nodiscard]] std::expected<void, CursorError> align_up(std::size_t alignment) noexcept {
        if (!std::has_single_bit(alignment)) {
            return std::unexpected(CursorError::invalid_alignment);
        }
        const std::size_t rem = pos_ & (alignment - 1);
        const std::size_t pad = rem == 0 ? 0 : alignment - rem;
        return skip(pad);
    }

    [[nodiscard]] std::expected<ByteCursor, CursorError> subcursor(std::size_t count) noexcept {
        const auto slice = read_bytes(count);
        if (!slice) {
            return std::unexpected(slice.error());
        }
        return ByteCursor(*slice);
    }

    [[nodiscard]] std::expected<std::span<const std::byte>, CursorError>
    slice_at(std::size_t offset, std::size_t length) const noexcept {
        if (offset > buf_.size() || length > buf_.size() - offset) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        return buf_.subspan(offset, length);
    }

    // Checked signed-offset slice relative to base_offset within this cursor's
    // backing buffer, matching Darwin attrreference_t semantics where
    // attr_dataoffset is signed int32_t relative to the attrreference_t field.
    [[nodiscard]] std::expected<std::span<const std::byte>, CursorError>
    slice_relative(std::size_t base_offset, int32_t rel_offset, uint32_t length) const noexcept {
        if (base_offset > buf_.size()) {
            return std::unexpected(CursorError::out_of_bounds);
        }

        std::size_t start = 0;
        if (rel_offset < 0) {
            // Widen to int64_t before negating so INT32_MIN cannot overflow.
            const uint64_t back = static_cast<uint64_t>(-static_cast<int64_t>(rel_offset));
            if (back > base_offset) {
                return std::unexpected(CursorError::out_of_bounds);
            }
            start = base_offset - static_cast<std::size_t>(back);
        } else {
            const std::size_t fwd = static_cast<std::size_t>(rel_offset);
            if (fwd > buf_.size() - base_offset) {
                return std::unexpected(CursorError::out_of_bounds);
            }
            start = base_offset + fwd;
        }

        const std::size_t len = static_cast<std::size_t>(length);
        if (len > buf_.size() - start) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        return buf_.subspan(start, len);
    }

    [[nodiscard]] std::expected<std::span<const std::byte>, CursorError>
    slice_attrref(std::size_t field_offset, const attrreference_t& ref) const noexcept {
        if ((ref.attr_dataoffset % 4) != 0) {
            return std::unexpected(CursorError::invalid_alignment);
        }
        return slice_relative(field_offset, ref.attr_dataoffset, ref.attr_length);
    }

    // Reads an attrreference_t at the current position and resolves its slice.
    // Leaves position unchanged if the read fails or the target slice is invalid.
    [[nodiscard]] std::expected<std::span<const std::byte>, CursorError>
    read_attrref_slice() noexcept {
        if (sizeof(attrreference_t) > remaining()) {
            return std::unexpected(CursorError::out_of_bounds);
        }
        const std::size_t field_offset       = pos_;
        const std::span<const std::byte> src = buf_.subspan(field_offset, sizeof(attrreference_t));
        attrreference_t ref;
        std::memcpy(&ref, src.data(), sizeof(attrreference_t));

        const auto slice = slice_attrref(field_offset, ref);
        if (!slice) {
            return std::unexpected(slice.error());
        }
        pos_ += sizeof(attrreference_t);
        return *slice;
    }

private:
    std::span<const std::byte> buf_;
    std::size_t pos_ = 0;
};

}  // namespace apfsdu
