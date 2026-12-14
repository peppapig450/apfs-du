#pragma once

#include <sys/resource.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <format>
#include <print>
#include <string>
#include <thread>
#include <utility>

namespace apfsdu::phase0 {

// Phase 0 G1 guard orchestration: installs and reads back nonmaterialization and
// atime-suppression I/O policies at process and thread scope (including a worker
// thread) before invoking any namespace-accessing callback.

struct PolicyCheck {
    int type;
    int expected_value;
    const char* name;
};

inline constexpr PolicyCheck kGuardPolicies[] = {
    {
        .type           = IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        .expected_value = IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        .name           = "VFS_MATERIALIZE_DATALESS_FILES",
    },
    {
        .type           = IOPOL_TYPE_VFS_ATIME_UPDATES,
        .expected_value = IOPOL_ATIME_UPDATES_OFF,
        .name           = "VFS_ATIME_UPDATES",
    },
};

struct PolicyOps {
    int (*set_policy)(void* ctx, int iotype, int scope, int policy) noexcept = nullptr;
    int (*get_policy)(void* ctx, int iotype, int scope) noexcept             = nullptr;
    void* ctx                                                                = nullptr;
    bool quiet                                                               = false;
};

[[nodiscard]] inline PolicyOps darwin_policy_ops() noexcept {
    return PolicyOps{
        .set_policy = [](void*, int iotype, int scope, int policy) noexcept -> int {
            return ::setiopolicy_np(iotype, scope, policy);
        },
        .get_policy = [](void*, int iotype, int scope) noexcept -> int {
            return ::getiopolicy_np(iotype, scope);
        },
        .ctx   = nullptr,
        .quiet = false,
    };
}

namespace detail {

[[nodiscard]] inline std::string guard_errno_message(int err) {
    std::array<char, 256> buf{};
    if (::strerror_r(err, buf.data(), buf.size()) == 0) {
        return std::string(buf.data());
    }
    return std::format("errno {}", err);
}

}  // namespace detail

[[nodiscard]] inline bool
set_and_verify_policy(const PolicyOps& ops, const char* actor, int scope, const char* scope_name) {
    if (ops.set_policy == nullptr || ops.get_policy == nullptr) {
        return false;
    }
    for (const PolicyCheck& pol : kGuardPolicies) {
        errno = 0;
        if (ops.set_policy(ops.ctx, pol.type, scope, pol.expected_value) != 0) {
            const int err = errno;
            if (!ops.quiet) {
                std::println(
                    stderr,
                    "G1 FAIL: {} setiopolicy_np({}, {}, {}) failed: errno={} ({})",
                    actor,
                    pol.name,
                    scope_name,
                    pol.expected_value,
                    err,
                    detail::guard_errno_message(err)
                );
            }
            return false;
        }
        errno              = 0;
        const int readback = ops.get_policy(ops.ctx, pol.type, scope);
        if (readback != pol.expected_value) {
            const int err = errno;
            if (!ops.quiet) {
                std::println(
                    stderr,
                    "G1 FAIL: {} getiopolicy_np({}, {}) returned {} (expected {}, errno={})",
                    actor,
                    pol.name,
                    scope_name,
                    readback,
                    pol.expected_value,
                    err
                );
            }
            return false;
        }
        if (!ops.quiet) {
            std::println(
                "G1 actor={} scope={} policy={} set={} readback={} status=OK",
                actor,
                scope_name,
                pol.name,
                pol.expected_value,
                readback
            );
        }
    }
    return true;
}

[[nodiscard]] inline bool verify_policy_readback_only(
    const PolicyOps& ops,
    const char* actor,
    int scope,
    const char* scope_name
) {
    if (ops.get_policy == nullptr) {
        return false;
    }
    for (const PolicyCheck& pol : kGuardPolicies) {
        errno              = 0;
        const int readback = ops.get_policy(ops.ctx, pol.type, scope);
        if (readback != pol.expected_value) {
            const int err = errno;
            if (!ops.quiet) {
                std::println(
                    stderr,
                    "G1 FAIL: {} getiopolicy_np({}, {}) readback={} (expected {}, errno={})",
                    actor,
                    pol.name,
                    scope_name,
                    readback,
                    pol.expected_value,
                    err
                );
            }
            return false;
        }
        if (!ops.quiet) {
            std::println(
                "G1 actor={} scope={} policy={} readback={} status=OK",
                actor,
                scope_name,
                pol.name,
                readback
            );
        }
    }
    return true;
}

[[nodiscard]] inline bool establish_g1_guards(const PolicyOps& ops) {
    if (!set_and_verify_policy(ops, "main", IOPOL_SCOPE_PROCESS, "PROCESS")) {
        return false;
    }
    if (!set_and_verify_policy(ops, "main", IOPOL_SCOPE_THREAD, "THREAD")) {
        return false;
    }

    bool worker_ok = false;
    std::thread worker([ops, &worker_ok]() {
        if (verify_policy_readback_only(ops, "worker", IOPOL_SCOPE_PROCESS, "PROCESS")) {
            worker_ok = set_and_verify_policy(ops, "worker", IOPOL_SCOPE_THREAD, "THREAD");
        }
    });
    worker.join();

    if (!worker_ok) {
        return false;
    }
    if (!ops.quiet) {
        std::println("G1 uid={} status=PASS", static_cast<unsigned>(::getuid()));
    }
    return true;
}

template <typename AfterGuardsFn>
[[nodiscard]] inline int run_with_g1_guards(const PolicyOps& ops, AfterGuardsFn&& after_guards) {
    if (!establish_g1_guards(ops)) {
        return 1;
    }
    return std::forward<AfterGuardsFn>(after_guards)();
}

}  // namespace apfsdu::phase0
