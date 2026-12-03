#include "core/unique_fd.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdio>
#include <type_traits>
#include <utility>

namespace {

using apfsdu::BasicUniqueFd;
using apfsdu::UniqueFd;

static_assert(!std::is_copy_constructible_v<UniqueFd>);
static_assert(!std::is_copy_assignable_v<UniqueFd>);
static_assert(std::is_move_constructible_v<UniqueFd>);
static_assert(std::is_move_assignable_v<UniqueFd>);
static_assert(std::is_nothrow_move_constructible_v<UniqueFd>);
static_assert(std::is_nothrow_move_assignable_v<UniqueFd>);

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

bool fd_is_open(int fd) { return ::fcntl(fd, F_GETFD) != -1; }

bool fd_is_closed(int fd) {
    errno = 0;
    return ::fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

int g_fake_close_calls    = 0;
int g_fake_last_closed_fd = -1;

int fake_eintr_close(int fd) noexcept {
    ++g_fake_close_calls;
    g_fake_last_closed_fd = fd;
    errno                 = EINTR;
    return -1;
}

void test_invalid_defaults() {
    const UniqueFd empty;
    CHECK(!empty.valid());
    CHECK(!static_cast<bool>(empty));
    CHECK(empty.get() == -1);

    const UniqueFd neg1(-1);
    CHECK(!neg1.valid());
    CHECK(neg1.get() == -1);

    const UniqueFd neg_other(-42);
    CHECK(!neg_other.valid());
    CHECK(neg_other.get() == -1);

    const UniqueFd neg_min(INT_MIN);
    CHECK(!neg_min.valid());
    CHECK(neg_min.get() == -1);
}

void test_pipe_lifecycle_and_move() {
    int fds[2] = {-1, -1};
    CHECK(::pipe(fds) == 0);
    const int r_raw = fds[0];
    const int w_raw = fds[1];

    {
        UniqueFd r(r_raw);
        UniqueFd w(w_raw);
        CHECK(r.valid());
        CHECK(w.valid());
        CHECK(r.get() == r_raw);
        CHECK(w.get() == w_raw);
        CHECK(fd_is_open(r_raw));
        CHECK(fd_is_open(w_raw));

        // Move construction
        UniqueFd r2(std::move(r));
        CHECK(!r.valid());  // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
        CHECK(r.get() == -1);
        CHECK(r2.valid());
        CHECK(r2.get() == r_raw);
        CHECK(fd_is_open(r_raw));

        // Self-move assignment must keep the descriptor open
        auto& r2_alias = r2;
        r2             = std::move(r2_alias);
        CHECK(r2.valid());
        CHECK(r2.get() == r_raw);
        CHECK(fd_is_open(r_raw));

        // Self-reset with the same descriptor must be a no-op
        r2.reset(r_raw);
        CHECK(r2.valid());
        CHECK(r2.get() == r_raw);
        CHECK(fd_is_open(r_raw));

        // Move assignment closes previous target descriptor
        r2 = std::move(w);
        CHECK(fd_is_closed(r_raw));
        CHECK(!w.valid());  // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
        CHECK(r2.valid());
        CHECK(r2.get() == w_raw);
        CHECK(fd_is_open(w_raw));
    }

    CHECK(fd_is_closed(w_raw));
}

void test_release_swap_and_reset() {
    int fds[2] = {-1, -1};
    CHECK(::pipe(fds) == 0);
    const int r_raw = fds[0];
    const int w_raw = fds[1];

    UniqueFd a(r_raw);
    UniqueFd b(w_raw);

    using std::swap;
    swap(a, b);
    CHECK(a.get() == w_raw);
    CHECK(b.get() == r_raw);

    const int released = a.release();
    CHECK(released == w_raw);
    CHECK(!a.valid());
    CHECK(fd_is_open(w_raw));

    // Re-adopt and reset explicitly
    a.reset(released);
    CHECK(a.get() == w_raw);
    a.reset();
    CHECK(!a.valid());
    CHECK(fd_is_closed(w_raw));

    // Resetting to negative value closes existing descriptor and normalizes to -1
    b.reset(-99);
    CHECK(!b.valid());
    CHECK(b.get() == -1);
    CHECK(fd_is_closed(r_raw));
}

void test_no_eintr_retry_and_errno_preserved() {
    g_fake_close_calls    = 0;
    g_fake_last_closed_fd = -1;

    errno = EACCES;
    {
        const BasicUniqueFd<fake_eintr_close> fd(17);
        CHECK(fd.valid());
        CHECK(fd.get() == 17);
    }
    CHECK(g_fake_close_calls == 1);
    CHECK(g_fake_last_closed_fd == 17);
    CHECK(errno == EACCES);

    // Invalid descriptors must never invoke CloseFn
    g_fake_close_calls = 0;
    {
        BasicUniqueFd<fake_eintr_close> invalid(-5);
        invalid.reset();
    }
    CHECK(g_fake_close_calls == 0);
}

}  // namespace

int main() {
    test_invalid_defaults();
    test_pipe_lifecycle_and_move();
    test_release_swap_and_reset();
    test_no_eintr_retry_and_errno_preserved();
    return g_failures == 0 ? 0 : 1;
}
