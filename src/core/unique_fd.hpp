#pragma once

#include <unistd.h>

#include <cerrno>
#include <utility>

namespace apfsdu {

namespace detail {

inline int darwin_close(int fd) noexcept {
    // On Darwin/XNU, close(2) always deallocates the descriptor even when it
    // returns -1 with errno == EINTR. Retrying close() on EINTR risks closing a
    // descriptor that another thread has already reused.
    return ::close(fd);
}

}  // namespace detail

template <int (*CloseFn)(int) noexcept>
class BasicUniqueFd {
public:
    constexpr BasicUniqueFd() noexcept = default;

    explicit constexpr BasicUniqueFd(int fd) noexcept
        : fd_(fd >= 0 ? fd : -1) {}

    BasicUniqueFd(const BasicUniqueFd&)            = delete;
    BasicUniqueFd& operator=(const BasicUniqueFd&) = delete;

    constexpr BasicUniqueFd(BasicUniqueFd&& other) noexcept
        : fd_(std::exchange(other.fd_, -1)) {}

    BasicUniqueFd& operator=(BasicUniqueFd&& other) noexcept {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }

    ~BasicUniqueFd() noexcept { reset(); }

    [[nodiscard]] constexpr int get() const noexcept { return fd_; }

    [[nodiscard]] constexpr bool valid() const noexcept { return fd_ >= 0; }

    explicit constexpr operator bool() const noexcept { return valid(); }

    [[nodiscard]] constexpr int release() noexcept { return std::exchange(fd_, -1); }

    void reset(int new_fd = -1) noexcept {
        const int normalized = new_fd >= 0 ? new_fd : -1;
        if (normalized >= 0 && normalized == fd_) {
            return;
        }
        const int old = std::exchange(fd_, normalized);
        if (old >= 0) {
            const int saved_errno = errno;
            (void)CloseFn(old);
            errno = saved_errno;
        }
    }

    constexpr void swap(BasicUniqueFd& other) noexcept { std::swap(fd_, other.fd_); }

    friend constexpr void swap(BasicUniqueFd& a, BasicUniqueFd& b) noexcept { a.swap(b); }

private:
    int fd_ = -1;
};

using UniqueFd = BasicUniqueFd<detail::darwin_close>;

static_assert(sizeof(UniqueFd) == sizeof(int));

}  // namespace apfsdu
