#pragma once

#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string_view>

namespace apfsdu::phase0::probe {

enum class DirBoundaryAction : uint8_t {
    descend,
    exclude_boundary,
    cross_boundary,
    skip_trigger,
    skip_ambiguous,
};

// Pure Phase 0 directory-boundary classifier for g5-walk:
// - Missing mountstatus or flags on VDIR fails closed (never conflated with 0).
// - DIR_MNTSTATUS_TRIGGER is skipped unconditionally before openat, even when
//   cross_mounts is true (§5.2).
// - DIR_MNTSTATUS_MNTPOINT, SF_FIRMLINK, or child_dev != parent_dev is excluded
//   unless cross_mounts is true.
[[nodiscard]] constexpr DirBoundaryAction classify_g5_dir_boundary(
    dev_t parent_dev,
    dev_t child_dev,
    std::optional<uint32_t> mountstatus,
    std::optional<uint32_t> flags,
    bool cross_mounts
) noexcept {
    if (!mountstatus.has_value() || !flags.has_value()) {
        return DirBoundaryAction::skip_ambiguous;
    }
    if ((*mountstatus & DIR_MNTSTATUS_TRIGGER) != 0) {
        return DirBoundaryAction::skip_trigger;
    }
    const bool is_boundary = ((*mountstatus & DIR_MNTSTATUS_MNTPOINT) != 0)
                             || ((*flags & SF_FIRMLINK) != 0) || (child_dev != parent_dev);
    if (is_boundary) {
        return cross_mounts ? DirBoundaryAction::cross_boundary
                            : DirBoundaryAction::exclude_boundary;
    }
    return DirBoundaryAction::descend;
}

[[nodiscard]] bool run_g5_probe();
[[nodiscard]] int run_g5_host_ext();
[[nodiscard]] int run_g5_walk(const char* root_path, bool cross_mounts, bool reverse_order);
[[nodiscard]] int
run_g5_race(const char* parent_dir, const char* target_name, std::string_view mode);
[[nodiscard]] int run_g5_restart(const char* dir_path, std::string_view mode);

}  // namespace apfsdu::phase0::probe
