#include <cstddef>
#include <cstdio>
#include <exception>
#include <print>
#include <span>
#include <string_view>

#include "phase0/guard_policy.hpp"
#include "phase0/probe/g1_atime.hpp"
#include "phase0/probe/g2_enumeration.hpp"
#include "phase0/probe/g5_firmlink.hpp"

int main(int argc, char** argv) {
    try {
        const std::span<char*> args(argv, static_cast<std::size_t>(argc));
        if (argc > 1) {
            const std::string_view cmd = args[1] != nullptr ? std::string_view(args[1]) : "";
            if (cmd == "g1-atime-worker") {
                if (argc != 5 || args[2] == nullptr || args[3] == nullptr || args[4] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g1-atime-worker <atime-off|atime-default> <file_path> "
                        "<dir_path>"
                    );
                    return 64;
                }
                return apfsdu::phase0::probe::run_g1_atime_worker(args[2], args[3], args[4]);
            }
            if (cmd == "g2-sweep") {
                if ((argc != 3 && argc != 5) || args[2] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g2-sweep <dir_path> [<denied_dir> <denied_child>]"
                    );
                    return 64;
                }
                const char* denied_dir              = (argc == 5) ? args[3] : nullptr;
                const char* denied_child            = (argc == 5) ? args[4] : nullptr;
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return apfsdu::phase0::probe::run_g2_sweep(args[2], denied_dir, denied_child);
                });
            }
            if (cmd == "g2-vanish") {
                if (argc != 4 || args[2] == nullptr || args[3] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g2-vanish <dir_path> <after-bulk|after-batch1>"
                    );
                    return 64;
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return apfsdu::phase0::probe::run_g2_vanish(args[2], args[3]);
                });
            }
            if (cmd == "g5-host-ext") {
                if (argc != 2) {
                    std::println(stderr, "usage: phase0_probe g5-host-ext");
                    return 64;
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, []() -> int {
                    return apfsdu::phase0::probe::run_g5_host_ext();
                });
            }
            if (cmd == "g5-walk") {
                if (argc < 3 || args[2] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g5-walk <root_path> [--cross-mounts] [--reverse-order]"
                    );
                    return 64;
                }
                bool cross_mounts  = false;
                bool reverse_order = false;
                for (int i = 3; i < argc; ++i) {
                    const std::string_view opt =
                        args[static_cast<std::size_t>(i)] != nullptr
                            ? std::string_view(args[static_cast<std::size_t>(i)])
                            : "";
                    if (opt == "--cross-mounts") {
                        cross_mounts = true;
                    } else if (opt == "--reverse-order") {
                        reverse_order = true;
                    } else {
                        std::println(stderr, "phase0_probe g5-walk: unknown option '{}'", opt);
                        return 64;
                    }
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return apfsdu::phase0::probe::run_g5_walk(args[2], cross_mounts, reverse_order);
                });
            }
            if (cmd == "g5-race") {
                if (argc != 5 || args[2] == nullptr || args[3] == nullptr || args[4] == nullptr) {
                    std::println(
                        stderr,
                        "usage: phase0_probe g5-race <parent_dir> <target_name> "
                        "<after-bulk|after-lookup>"
                    );
                    return 64;
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return apfsdu::phase0::probe::run_g5_race(args[2], args[3], args[4]);
                });
            }
            if (cmd == "g5-restart") {
                if (argc != 4 || args[2] == nullptr || args[3] == nullptr) {
                    std::
                        println(stderr, "usage: phase0_probe g5-restart <dir_path> <reopen|lseek>");
                    return 64;
                }
                apfsdu::phase0::PolicyOps quiet_ops = apfsdu::phase0::darwin_policy_ops();
                quiet_ops.quiet                     = true;
                return apfsdu::phase0::run_with_g1_guards(quiet_ops, [&]() -> int {
                    return apfsdu::phase0::probe::run_g5_restart(args[2], args[3]);
                });
            }
            std::println(stderr, "phase0_probe: unknown subcommand '{}'", cmd);
            return 64;
        }

        // G1 MUST run before any path lookup or filesystem call.
        return apfsdu::phase0::run_with_g1_guards(apfsdu::phase0::darwin_policy_ops(), []() -> int {
            if (!apfsdu::phase0::probe::run_g2_probe()) {
                return 2;
            }
            if (!apfsdu::phase0::probe::run_g5_probe()) {
                return 3;
            }
            return 0;
        });
    } catch (const std::exception& ex) {
        (void)std::fprintf(stderr, "phase0_probe: unhandled exception: %s\n", ex.what());
        return 1;
    } catch (...) {
        (void)std::fprintf(stderr, "phase0_probe: unknown unhandled exception\n");
        return 1;
    }
}
