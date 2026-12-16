#pragma once

#include <sys/attr.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <optional>
#include <string>
#include <string_view>

#include "phase0/attr_decoder.hpp"

namespace apfsdu::phase0::probe {

inline constexpr std::size_t kAttrBufSize = 65536;

struct BulkSearchResult {
    DecodedAttrRecord target;
    std::size_t total_entries = 0;
    std::size_t batches       = 0;
};

[[nodiscard]] std::string errno_message(int err);

[[nodiscard]] std::expected<DecodedAttrRecord, std::string>
query_single(const char* path, struct attrlist req, bool pack_inval);

[[nodiscard]] std::expected<BulkSearchResult, std::string> query_bulk_find(
    const char* dir_path,
    std::string_view target_name,
    struct attrlist req,
    bool pack_inval
);

template <typename T>
[[nodiscard]] inline std::string
fmt_opt(const std::optional<T>& val, std::string_view fallback = "unavail") {
    if (!val.has_value()) {
        return std::string(fallback);
    }
    return std::format("{}", *val);
}

[[nodiscard]] std::string fmt_opt_hex32(const std::optional<uint32_t>& val);

}  // namespace apfsdu::phase0::probe
