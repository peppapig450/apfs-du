#include "phase0/probe/g5_firmlink.hpp"

#include <sys/attr.h>
#include <sys/stat.h>

#include <cstdint>
#include <cstdio>
#include <optional>

namespace {

using apfsdu::phase0::probe::classify_g5_dir_boundary;
using apfsdu::phase0::probe::DirBoundaryAction;

int g_failures = 0;

void check(bool cond, const char* expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check(static_cast<bool>(expr), #expr, __LINE__)

void test_missing_boundary_attrs_fail_closed() {
    const dev_t dev = 100;
    // Missing mountstatus must not be conflated with 0 (even when flags=0 and dev matches).
    CHECK(
        classify_g5_dir_boundary(dev, dev, std::nullopt, 0U, false)
        == DirBoundaryAction::skip_ambiguous
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev, std::nullopt, 0U, true)
        == DirBoundaryAction::skip_ambiguous
    );
    // Missing flags must not be conflated with 0 (even when mountstatus=0 and dev matches).
    CHECK(
        classify_g5_dir_boundary(dev, dev, 0U, std::nullopt, false)
        == DirBoundaryAction::skip_ambiguous
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev, 0U, std::nullopt, true)
        == DirBoundaryAction::skip_ambiguous
    );
    // Both missing fails closed even if child_dev differs.
    CHECK(
        classify_g5_dir_boundary(dev, dev + 1, std::nullopt, std::nullopt, true)
        == DirBoundaryAction::skip_ambiguous
    );
}

void test_automount_trigger_skipped_unconditionally() {
    const dev_t dev = 100;
    // DIR_MNTSTATUS_TRIGGER must be skipped before openat even when cross_mounts=true.
    CHECK(
        classify_g5_dir_boundary(dev, dev, DIR_MNTSTATUS_TRIGGER, 0U, false)
        == DirBoundaryAction::skip_trigger
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev, DIR_MNTSTATUS_TRIGGER, 0U, true)
        == DirBoundaryAction::skip_trigger
    );
    // Trigger precedence over mountpoint / firmlink / dev change when cross_mounts=true.
    CHECK(
        classify_g5_dir_boundary(
            dev,
            dev + 1,
            DIR_MNTSTATUS_MNTPOINT | DIR_MNTSTATUS_TRIGGER,
            SF_FIRMLINK,
            true
        )
        == DirBoundaryAction::skip_trigger
    );
}

void test_mountpoint_firmlink_and_dev_boundaries() {
    const dev_t dev = 100;
    // Mountpoint
    CHECK(
        classify_g5_dir_boundary(dev, dev, DIR_MNTSTATUS_MNTPOINT, 0U, false)
        == DirBoundaryAction::exclude_boundary
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev, DIR_MNTSTATUS_MNTPOINT, 0U, true)
        == DirBoundaryAction::cross_boundary
    );
    // Firmlink
    CHECK(
        classify_g5_dir_boundary(dev, dev, 0U, SF_FIRMLINK, false)
        == DirBoundaryAction::exclude_boundary
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev, 0U, SF_FIRMLINK, true)
        == DirBoundaryAction::cross_boundary
    );
    // Distinct REALDEVID
    CHECK(
        classify_g5_dir_boundary(dev, dev + 1, 0U, 0U, false) == DirBoundaryAction::exclude_boundary
    );
    CHECK(
        classify_g5_dir_boundary(dev, dev + 1, 0U, 0U, true) == DirBoundaryAction::cross_boundary
    );
}

void test_confirmed_zero_attrs_descend() {
    const dev_t dev = 100;
    CHECK(classify_g5_dir_boundary(dev, dev, 0U, 0U, false) == DirBoundaryAction::descend);
    CHECK(classify_g5_dir_boundary(dev, dev, 0U, 0U, true) == DirBoundaryAction::descend);
}

}  // namespace

int main() {
    test_missing_boundary_attrs_fail_closed();
    test_automount_trigger_skipped_unconditionally();
    test_mountpoint_firmlink_and_dev_boundaries();
    test_confirmed_zero_attrs_descend();
    if (g_failures != 0) {
        std::fprintf(stderr, "test_phase0_g5_boundary: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}
