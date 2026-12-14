#include "phase0/guard_policy.hpp"

#include <sys/resource.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <exception>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace {

using apfsdu::phase0::PolicyOps;
using apfsdu::phase0::run_with_g1_guards;

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

enum class CallKind {
    set,
    get,
};

struct RecordedCall {
    CallKind kind;
    int iotype;
    int scope;
    int policy;
    std::thread::id tid;
};

struct FaultSpec {
    std::size_t target_index = 0;
    int return_value         = -1;
    int inject_errno         = EPERM;
};

struct FakePolicyEnv {
    std::mutex mu;
    std::vector<RecordedCall> calls;
    std::optional<FaultSpec> fault;
    int process_materialize = IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT;
    int process_atime       = IOPOL_ATIME_UPDATES_DEFAULT;
    // Per-thread state keyed by simple 2-slot main/worker tracking (no real syscalls).
    std::thread::id main_tid;
    int main_thread_materialize   = IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT;
    int main_thread_atime         = IOPOL_ATIME_UPDATES_DEFAULT;
    int worker_thread_materialize = IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT;
    int worker_thread_atime       = IOPOL_ATIME_UPDATES_DEFAULT;

    int* slot_for(int iotype, int scope, std::thread::id tid) noexcept {
        if (scope == IOPOL_SCOPE_PROCESS) {
            if (iotype == IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES) {
                return &process_materialize;
            }
            if (iotype == IOPOL_TYPE_VFS_ATIME_UPDATES) {
                return &process_atime;
            }
            return nullptr;
        }
        if (scope == IOPOL_SCOPE_THREAD) {
            const bool is_main = (tid == main_tid);
            if (iotype == IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES) {
                return is_main ? &main_thread_materialize : &worker_thread_materialize;
            }
            if (iotype == IOPOL_TYPE_VFS_ATIME_UPDATES) {
                return is_main ? &main_thread_atime : &worker_thread_atime;
            }
            return nullptr;
        }
        return nullptr;
    }
};

int fake_set_policy(void* raw_ctx, int iotype, int scope, int policy) noexcept {
    auto* const env = static_cast<FakePolicyEnv*>(raw_ctx);
    const std::lock_guard<std::mutex> lock(env->mu);
    const std::size_t idx     = env->calls.size();
    const std::thread::id tid = std::this_thread::get_id();
    env->calls.push_back(
        RecordedCall{
            .kind   = CallKind::set,
            .iotype = iotype,
            .scope  = scope,
            .policy = policy,
            .tid    = tid,
        }
    );
    if (env->fault.has_value() && env->fault->target_index == idx) {
        errno = env->fault->inject_errno;
        return env->fault->return_value;
    }
    int* const slot = env->slot_for(iotype, scope, tid);
    if (slot == nullptr) {
        errno = EINVAL;
        return -1;
    }
    *slot = policy;
    return 0;
}

int fake_get_policy(void* raw_ctx, int iotype, int scope) noexcept {
    auto* const env = static_cast<FakePolicyEnv*>(raw_ctx);
    const std::lock_guard<std::mutex> lock(env->mu);
    const std::size_t idx     = env->calls.size();
    const std::thread::id tid = std::this_thread::get_id();
    env->calls.push_back(
        RecordedCall{
            .kind   = CallKind::get,
            .iotype = iotype,
            .scope  = scope,
            .policy = -1,
            .tid    = tid,
        }
    );
    if (env->fault.has_value() && env->fault->target_index == idx) {
        errno = env->fault->inject_errno;
        return env->fault->return_value;
    }
    int* const slot = env->slot_for(iotype, scope, tid);
    if (slot == nullptr) {
        errno = EINVAL;
        return -1;
    }
    return *slot;
}

PolicyOps make_fake_ops(FakePolicyEnv& env) noexcept {
    return PolicyOps{
        .set_policy = fake_set_policy,
        .get_policy = fake_get_policy,
        .ctx        = &env,
        .quiet      = true,
    };
}

struct ExpectedCallSpec {
    CallKind kind;
    int iotype;
    int scope;
    int expected_policy;
    bool on_worker;
};

// Exact 14-call guard sequence derived from establish_g1_guards():
//  0..3: main PROCESS (materialize set/get, atime set/get)
//  4..7: main THREAD  (materialize set/get, atime set/get)
//  8..9: worker PROCESS readback (materialize get, atime get)
// 10..13: worker THREAD (materialize set/get, atime set/get)
constexpr std::array<ExpectedCallSpec, 14> kExpectedSequence = {{
    {CallKind::set,
     IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
     IOPOL_SCOPE_PROCESS,
     IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
     false},
    {CallKind::get, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS, -1, false},
    {CallKind::set,
     IOPOL_TYPE_VFS_ATIME_UPDATES,
     IOPOL_SCOPE_PROCESS,
     IOPOL_ATIME_UPDATES_OFF,
     false},
    {CallKind::get, IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_PROCESS, -1, false},
    {CallKind::set,
     IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
     IOPOL_SCOPE_THREAD,
     IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
     false},
    {CallKind::get, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD, -1, false},
    {CallKind::set,
     IOPOL_TYPE_VFS_ATIME_UPDATES,
     IOPOL_SCOPE_THREAD,
     IOPOL_ATIME_UPDATES_OFF,
     false},
    {CallKind::get, IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD, -1, false},
    {CallKind::get, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS, -1, true},
    {CallKind::get, IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_PROCESS, -1, true},
    {CallKind::set,
     IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
     IOPOL_SCOPE_THREAD,
     IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
     true},
    {CallKind::get, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD, -1, true},
    {CallKind::set,
     IOPOL_TYPE_VFS_ATIME_UPDATES,
     IOPOL_SCOPE_THREAD,
     IOPOL_ATIME_UPDATES_OFF,
     true},
    {CallKind::get, IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD, -1, true},
}};

void test_positive_control() {
    FakePolicyEnv env;
    env.main_tid = std::this_thread::get_id();

    int lookup_count                = 0;
    std::size_t calls_before_lookup = 0;
    std::thread::id lookup_tid{};

    const int rc = run_with_g1_guards(make_fake_ops(env), [&]() -> int {
        const std::lock_guard<std::mutex> lock(env.mu);
        calls_before_lookup = env.calls.size();
        lookup_tid          = std::this_thread::get_id();
        ++lookup_count;
        return 42;
    });

    CHECK(rc == 42);
    CHECK(lookup_count == 1);
    CHECK(lookup_tid == env.main_tid);
    CHECK(calls_before_lookup == kExpectedSequence.size());
    CHECK(env.calls.size() == kExpectedSequence.size());

    std::optional<std::thread::id> worker_tid;
    for (std::size_t i = 0; i < kExpectedSequence.size() && i < env.calls.size(); ++i) {
        const ExpectedCallSpec& exp = kExpectedSequence[i];
        const RecordedCall& got     = env.calls[i];
        CHECK(got.kind == exp.kind);
        CHECK(got.iotype == exp.iotype);
        CHECK(got.scope == exp.scope);
        CHECK(got.policy == exp.expected_policy);
        if (exp.on_worker) {
            CHECK(got.tid != env.main_tid);
            if (!worker_tid.has_value()) {
                worker_tid = got.tid;
            } else {
                CHECK(got.tid == *worker_tid);
            }
        } else {
            CHECK(got.tid == env.main_tid);
        }
    }

    CHECK(env.process_materialize == IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    CHECK(env.process_atime == IOPOL_ATIME_UPDATES_OFF);
    CHECK(env.main_thread_materialize == IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    CHECK(env.main_thread_atime == IOPOL_ATIME_UPDATES_OFF);
    CHECK(env.worker_thread_materialize == IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    CHECK(env.worker_thread_atime == IOPOL_ATIME_UPDATES_OFF);
}

void test_setter_failures() {
    for (std::size_t idx = 0; idx < kExpectedSequence.size(); ++idx) {
        if (kExpectedSequence[idx].kind != CallKind::set) {
            continue;
        }
        for (const int err : {EPERM, EINVAL}) {
            FakePolicyEnv env;
            env.main_tid = std::this_thread::get_id();
            env.fault    = FaultSpec{.target_index = idx, .return_value = -1, .inject_errno = err};

            int lookup_count = 0;
            const int rc     = run_with_g1_guards(make_fake_ops(env), [&]() -> int {
                ++lookup_count;
                return 0;
            });

            CHECK(rc == 1);
            CHECK(lookup_count == 0);
            // Fail closed immediately at the failing setter invocation.
            CHECK(env.calls.size() == idx + 1);
            if (idx < env.calls.size()) {
                CHECK(env.calls[idx].kind == CallKind::set);
                CHECK((env.calls[idx].tid != env.main_tid) == kExpectedSequence[idx].on_worker);
            }
        }
    }
}

void test_readback_failures() {
    for (std::size_t idx = 0; idx < kExpectedSequence.size(); ++idx) {
        if (kExpectedSequence[idx].kind != CallKind::get) {
            continue;
        }
        FakePolicyEnv env;
        env.main_tid = std::this_thread::get_id();
        env.fault    = FaultSpec{.target_index = idx, .return_value = -1, .inject_errno = EINVAL};

        int lookup_count = 0;
        const int rc     = run_with_g1_guards(make_fake_ops(env), [&]() -> int {
            ++lookup_count;
            return 0;
        });

        CHECK(rc == 1);
        CHECK(lookup_count == 0);
        CHECK(env.calls.size() == idx + 1);
        if (idx < env.calls.size()) {
            CHECK(env.calls[idx].kind == CallKind::get);
            CHECK((env.calls[idx].tid != env.main_tid) == kExpectedSequence[idx].on_worker);
        }
    }
}

void test_readback_mismatches() {
    for (std::size_t idx = 0; idx < kExpectedSequence.size(); ++idx) {
        if (kExpectedSequence[idx].kind != CallKind::get) {
            continue;
        }
        const bool is_materialize =
            (kExpectedSequence[idx].iotype == IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES);
        const std::vector<int> bad_values =
            is_materialize
                ? std::vector<
                      int>{IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT, IOPOL_MATERIALIZE_DATALESS_FILES_ON}
                : std::vector<int>{IOPOL_ATIME_UPDATES_DEFAULT};

        for (const int bad_val : bad_values) {
            FakePolicyEnv env;
            env.main_tid = std::this_thread::get_id();
            env.fault = FaultSpec{.target_index = idx, .return_value = bad_val, .inject_errno = 0};

            int lookup_count = 0;
            const int rc     = run_with_g1_guards(make_fake_ops(env), [&]() -> int {
                ++lookup_count;
                return 0;
            });

            CHECK(rc == 1);
            CHECK(lookup_count == 0);
            CHECK(env.calls.size() == idx + 1);
        }
    }
}

void test_null_ops() {
    int lookup_count = 0;

    // Missing set_policy fails closed with exit code 1
    {
        FakePolicyEnv env;
        env.main_tid       = std::this_thread::get_id();
        PolicyOps bad_ops  = make_fake_ops(env);
        bad_ops.set_policy = nullptr;

        const int rc = run_with_g1_guards(bad_ops, [&]() -> int {
            ++lookup_count;
            return 0;
        });
        CHECK(rc == 1);
        CHECK(lookup_count == 0);
        CHECK(env.calls.empty());
    }

    // Missing get_policy fails closed with exit code 1
    {
        FakePolicyEnv env;
        env.main_tid       = std::this_thread::get_id();
        PolicyOps bad_ops  = make_fake_ops(env);
        bad_ops.get_policy = nullptr;

        const int rc = run_with_g1_guards(bad_ops, [&]() -> int {
            ++lookup_count;
            return 0;
        });
        CHECK(rc == 1);
        CHECK(lookup_count == 0);
        CHECK(env.calls.empty());
    }
}

}  // namespace

int main() {
    try {
        test_positive_control();
        test_setter_failures();
        test_readback_failures();
        test_readback_mismatches();
        test_null_ops();
        return g_failures == 0 ? 0 : 1;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION: %s\n", ex.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "UNHANDLED EXCEPTION\n");
        return 1;
    }
}
