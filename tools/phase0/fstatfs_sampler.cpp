#include <fcntl.h>
#include <sys/mount.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <exception>
#include <format>
#include <print>
#include <span>
#include <string>
#include <string_view>

#include "core/checked_int.hpp"
#include "core/unique_fd.hpp"

namespace {

using apfsdu::UniqueFd;

std::string errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) {
            std::println(stderr, "usage: fstatfs_sampler <path>");
            return 64;
        }

        const std::span<char*> args(argv, static_cast<std::size_t>(argc));
        const char* const path = args[1];
        if (path == nullptr || std::string_view(path).empty()) {
            std::println(stderr, "fstatfs_sampler: <path> must be non-empty");
            return 64;
        }

        errno = 0;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
        const UniqueFd fd(::open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (!fd.valid()) {
            const int err = errno;
            std::println(
                stderr,
                "fstatfs_sampler: open({}) failed: errno={} ({})",
                path,
                err,
                errno_message(err)
            );
            return 1;
        }

        struct statfs sfs{};
        errno = 0;
        if (::fstatfs(fd.get(), &sfs) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "fstatfs_sampler: fstatfs({}) failed: errno={} ({})",
                path,
                err,
                errno_message(err)
            );
            return 1;
        }

        struct timespec ts{};
        errno = 0;
        if (::clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "fstatfs_sampler: clock_gettime(CLOCK_MONOTONIC_RAW) failed: errno={} ({})",
                err,
                errno_message(err)
            );
            return 1;
        }

        constexpr uint64_t kNsPerSec = 1'000'000'000ULL;
        const auto mono_sec_ns = apfsdu::checked_mul(static_cast<uint64_t>(ts.tv_sec), kNsPerSec);
        if (!mono_sec_ns.has_value()) {
            std::println(stderr, "fstatfs_sampler: monotonic timestamp overflow");
            return 1;
        }
        const auto mono_ns = apfsdu::checked_add(*mono_sec_ns, static_cast<uint64_t>(ts.tv_nsec));
        if (!mono_ns.has_value()) {
            std::println(stderr, "fstatfs_sampler: monotonic timestamp overflow");
            return 1;
        }

        const uint64_t bsize  = static_cast<uint64_t>(sfs.f_bsize);
        const uint64_t blocks = static_cast<uint64_t>(sfs.f_blocks);
        const uint64_t bfree  = static_cast<uint64_t>(sfs.f_bfree);
        const uint64_t bavail = static_cast<uint64_t>(sfs.f_bavail);

        const auto free_bytes  = apfsdu::checked_mul(bfree, bsize);
        const auto avail_bytes = apfsdu::checked_mul(bavail, bsize);
        if (!free_bytes.has_value() || !avail_bytes.has_value()) {
            std::println(stderr, "fstatfs_sampler: byte count overflow");
            return 1;
        }

        std::println("path={}", path);
        std::println("monotonic_ns={}", apfsdu::format_decimal(*mono_ns));
        std::println("f_bsize={}", bsize);
        std::println("f_blocks={}", blocks);
        std::println("f_bfree={}", bfree);
        std::println("f_bavail={}", bavail);
        std::println(
            "f_fsid=0x{:08x}:0x{:08x}({},{})",
            static_cast<uint32_t>(sfs.f_fsid.val[0]),
            static_cast<uint32_t>(sfs.f_fsid.val[1]),
            sfs.f_fsid.val[0],
            sfs.f_fsid.val[1]
        );
        std::println("f_fstypename={}", static_cast<const char*>(sfs.f_fstypename));
        std::println("f_mntonname={}", static_cast<const char*>(sfs.f_mntonname));
        std::println("free_bytes={}", apfsdu::format_decimal(*free_bytes));
        std::println("avail_bytes={}", apfsdu::format_decimal(*avail_bytes));

        return 0;
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "fstatfs_sampler: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "fstatfs_sampler: unknown unhandled exception\n");
        return 1;
    }
}
