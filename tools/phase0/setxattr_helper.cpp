#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <format>
#include <limits>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/unique_fd.hpp"

namespace {

using apfsdu::UniqueFd;

constexpr std::size_t kMaxXattrBytes = 256ULL * 1024ULL * 1024ULL;
static_assert(kMaxXattrBytes <= static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));

std::string errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

bool parse_size_bytes(std::string_view text, std::size_t& out) {
    if (text.empty()) {
        return false;
    }
    uint64_t value          = 0;
    const char* const begin = text.data();
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic) -- std::from_chars range end
    const char* const end = begin + text.size();
    const auto res        = std::from_chars(begin, end, value, 10);
    if (res.ec != std::errc{} || res.ptr != end) {
        return false;
    }
    if (value > kMaxXattrBytes) {
        return false;
    }
    out = static_cast<std::size_t>(value);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 4) {
            std::println(stderr, "usage: setxattr_helper <path> <name> <size_bytes>");
            return 64;
        }

        const std::span<char*> args(argv, static_cast<std::size_t>(argc));
        const char* const path     = args[1];
        const char* const name     = args[2];
        const char* const size_arg = args[3];
        if (path == nullptr || name == nullptr || size_arg == nullptr
            || std::string_view(path).empty() || std::string_view(name).empty()) {
            std::println(stderr, "setxattr_helper: <path> and <name> must be non-empty");
            return 64;
        }

        std::size_t size_bytes = 0;
        if (!parse_size_bytes(size_arg, size_bytes)) {
            std::println(stderr, "setxattr_helper: invalid <size_bytes> '{}'", size_arg);
            return 64;
        }

        // Open with O_NOFOLLOW to reject symlinks without a path-based TOCTOU window,
        // and verify the target is a regular file or directory via fstat.
        errno = 0;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
        const UniqueFd fd(::open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (!fd.valid()) {
            const int err = errno;
            std::println(
                stderr,
                "setxattr_helper: open({}) failed: errno={} ({})",
                path,
                err,
                errno_message(err)
            );
            return 1;
        }

        struct stat st{};
        errno = 0;
        if (::fstat(fd.get(), &st) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "setxattr_helper: fstat({}) failed: errno={} ({})",
                path,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
            std::println(
                stderr,
                "setxattr_helper: target '{}' must be a regular file or directory",
                path
            );
            return 1;
        }

        std::vector<std::byte> payload(size_bytes);
        for (std::size_t i = 0; i < size_bytes; ++i) {
            payload[i] = static_cast<std::byte>(((i * 131U) + 17U) & 0xFFU);
        }

        errno = 0;
        if (::fsetxattr(fd.get(), name, payload.data(), payload.size(), 0, 0) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "setxattr_helper: fsetxattr({}, {}, {}) failed: errno={} ({})",
                path,
                name,
                size_bytes,
                err,
                errno_message(err)
            );
            return 1;
        }

        errno                       = 0;
        const ssize_t verified_size = ::fgetxattr(fd.get(), name, nullptr, 0, 0, 0);
        if (verified_size < 0) {
            const int err = errno;
            std::println(
                stderr,
                "setxattr_helper: fgetxattr({}, {}) failed: errno={} ({})",
                path,
                name,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (static_cast<std::size_t>(verified_size) != size_bytes) {
            std::println(
                stderr,
                "setxattr_helper: verified length {} != requested {}",
                verified_size,
                size_bytes
            );
            return 1;
        }

        std::println(
            "setxattr_helper path={} name={} bytes={} verified={} status=OK",
            path,
            name,
            size_bytes,
            verified_size
        );
        return 0;
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "setxattr_helper: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "setxattr_helper: unknown unhandled exception\n");
        return 1;
    }
}
