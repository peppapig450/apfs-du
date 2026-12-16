#include "phase0/probe/common.hpp"

#include <fcntl.h>
#include <sys/attr.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/byte_cursor.hpp"
#include "core/unique_fd.hpp"
#include "phase0/attr_decoder.hpp"

namespace apfsdu::phase0::probe {

std::string errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

std::expected<DecodedAttrRecord, std::string>
query_single(const char* path, struct attrlist req, bool pack_inval) {
    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    uint64_t opts = FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW | FSOPT_REPORT_FULLSIZE;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    errno = 0;
    if (::getattrlist(path, &req, buf.data(), buf.size(), opts) != 0) {
        const int err = errno;
        return std::unexpected(
            std::format("getattrlist({}) failed: errno={} ({})", path, err, errno_message(err))
        );
    }

    ByteCursor cur(std::span<const std::byte>{buf});
    return decode_attr_record(
               cur,
               req,
               DecodeOptions{.pack_inval = pack_inval, .is_bulk = false, .report_fullsize = true}
    )
        .transform_error([](DecodeFailure&& err) { return std::move(err.message); });
}

std::expected<BulkSearchResult, std::string> query_bulk_find(
    const char* dir_path,
    std::string_view target_name,
    struct attrlist req,
    bool pack_inval
) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        return std::unexpected(
            std::format("open({}) failed: errno={} ({})", dir_path, err, errno_message(err))
        );
    }

    alignas(8) std::vector<std::byte> buf(kAttrBufSize);
    uint64_t opts = FSOPT_ATTR_CMN_EXTENDED;
    if (pack_inval) {
        opts |= FSOPT_PACK_INVAL_ATTRS;
    }

    BulkSearchResult result{};
    bool found = false;

    for (;;) {
        errno       = 0;
        const int n = ::getattrlistbulk(dir_fd.get(), &req, buf.data(), buf.size(), opts);
        if (n < 0) {
            const int err = errno;
            return std::unexpected(
                std::format(
                    "getattrlistbulk({}) failed: errno={} ({})",
                    dir_path,
                    err,
                    errno_message(err)
                )
            );
        }
        if (n == 0) {
            break;
        }
        ++result.batches;
        ByteCursor cur(std::span<const std::byte>{buf});
        for (int i = 0; i < n; ++i) {
            auto rec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = pack_inval, .is_bulk = true, .report_fullsize = false}
            );
            if (!rec.has_value()) {
                return std::unexpected(std::move(rec.error().message));
            }
            ++result.total_entries;
            if (rec->name.has_value() && *rec->name == target_name) {
                result.target = std::move(*rec);
                found         = true;
            }
        }
    }

    if (!found) {
        return std::unexpected(
            std::format("target entry '{}' not found in {}", target_name, dir_path)
        );
    }
    return result;
}

std::string fmt_opt_hex32(const std::optional<uint32_t>& val) {
    if (!val.has_value()) {
        return "unavail";
    }
    return std::format("0x{:08x}", *val);
}

}  // namespace apfsdu::phase0::probe
