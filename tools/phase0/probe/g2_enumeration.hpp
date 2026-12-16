#pragma once

#include <string_view>

namespace apfsdu::phase0::probe {

[[nodiscard]] bool run_g2_probe();

[[nodiscard]] int
run_g2_sweep(const char* dir_path, const char* denied_dir, const char* denied_child);

[[nodiscard]] int run_g2_vanish(const char* dir_path, std::string_view mode);

}  // namespace apfsdu::phase0::probe
