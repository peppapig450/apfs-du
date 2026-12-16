#pragma once

#include <string_view>

namespace apfsdu::phase0::probe {

[[nodiscard]] int
run_g1_atime_worker(std::string_view mode, const char* file_path, const char* dir_path);

}  // namespace apfsdu::phase0::probe
