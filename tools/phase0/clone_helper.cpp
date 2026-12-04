#include <sys/clonefile.h>
#include <sys/stat.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <exception>
#include <format>
#include <print>
#include <span>
#include <string>
#include <string_view>

namespace {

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
        if (argc != 3) {
            std::println(stderr, "usage: clone_helper <src> <dst>");
            return 64;
        }

        const std::span<char*> args(argv, static_cast<std::size_t>(argc));
        const char* const src = args[1];
        const char* const dst = args[2];
        if (src == nullptr || dst == nullptr || std::string_view(src).empty()
            || std::string_view(dst).empty()) {
            std::println(stderr, "clone_helper: <src> and <dst> must be non-empty");
            return 64;
        }

        struct stat src_st{};
        errno = 0;
        if (::lstat(src, &src_st) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "clone_helper: lstat({}) failed: errno={} ({})",
                src,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (!S_ISREG(src_st.st_mode)) {
            std::println(
                stderr,
                "clone_helper: source '{}' must be a regular non-symlink file",
                src
            );
            return 1;
        }

        struct stat dst_st{};
        errno = 0;
        if (::lstat(dst, &dst_st) == 0) {
            std::println(stderr, "clone_helper: destination '{}' already exists", dst);
            return 1;
        }
        const int dst_err = errno;
        if (dst_err != ENOENT) {
            std::println(
                stderr,
                "clone_helper: lstat({}) failed: errno={} ({})",
                dst,
                dst_err,
                errno_message(dst_err)
            );
            return 1;
        }

        errno = 0;
        if (::clonefile(src, dst, CLONE_NOFOLLOW) != 0) {
            const int err = errno;
            std::println(
                stderr,
                "clone_helper: clonefile({}, {}, CLONE_NOFOLLOW) failed: errno={} ({})",
                src,
                dst,
                err,
                errno_message(err)
            );
            return 1;
        }

        return 0;
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "clone_helper: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "clone_helper: unknown unhandled exception\n");
        return 1;
    }
}
