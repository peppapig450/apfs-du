#!/usr/bin/env python3
"""Deterministic, read-only Phase 0 verification gate for apfs-du.

Runs out-of-tree Meson default and ASan/UBSan builds in /tmp, verifies compiler/linker
hardening flags, inspects Mach-O metadata on the default phase0_probe binary, checks
formatting/clang-tidy/hygiene rules, and compares live read-only probe output against
docs/phase0-evidence-ledger.md.

Exit codes:
  0  All checks passed (PASS or WARN only)
  1  One or more checks failed (FAIL) or could not be verified (UNVERIFIED)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_TOP_LEVEL = {
    ".clang-format",
    ".clang-tidy",
    ".git",
    ".gitignore",
    "AGENTS.md",
    "GEMINI.md",
    "LICENSE",
    "README.md",
    "docs",
    "meson.build",
    "scripts",
    "src",
    "tests",
    "tools",
}

ALLOWED_SUBDIRS = {
    "src": {"core"},
    "tools": {"phase0"},
}

EXPECTED_DYLIBS = {
    "/usr/lib/libc++.1.dylib",
    "/usr/lib/libSystem.B.dylib",
}

VOLATILE_FSTATFS_KEYS = {
    "monotonic_ns",
    "f_bfree",
    "f_bavail",
    "free_bytes",
    "avail_bytes",
}

REQUIRED_COMPILE_FLAGS = (
    "-std=c++23",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-mmacosx-version-min=15.0",
)

REQUIRED_LINK_FLAGS = (
    "-mmacosx-version-min=15.0",
)


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | FAIL | WARN | UNVERIFIED
    summary: str
    details: list[str] = field(default_factory=list)
    commands: list[dict[str, object]] = field(default_factory=list)


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> tuple[int, str, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or "", f"Timed out after {timeout}s"


def cmd_record(argv: list[str], rc: int, stderr: str = "") -> dict[str, object]:
    rec: dict[str, object] = {"cmd": shlex.join(argv), "exit_code": rc}
    if rc != 0 and stderr.strip():
        rec["stderr"] = stderr.strip().splitlines()[:6]
    return rec


def list_cpp_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for sub in ("src", "tools", "tests"):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix in {".cpp", ".hpp", ".h"}:
                files.append(p)
    return files


def get_git_status(root: Path) -> tuple[bool, str, str]:
    rc, out, err = run_cmd(["git", "status", "--porcelain"], cwd=root)
    return rc == 0, out, err


def get_tracked_files(root: Path) -> tuple[bool, list[Path], str]:
    rc, out, err = run_cmd(["git", "ls-files"], cwd=root)
    if rc != 0:
        return False, [], err
    return True, [root / line for line in out.splitlines() if line.strip()], ""


def check_scope_and_hygiene(root: Path) -> CheckResult:
    details: list[str] = []
    cmds: list[dict[str, object]] = []
    failures: list[str] = []

    git_ok, tracked, git_err = get_tracked_files(root)
    cmds.append(cmd_record(["git", "ls-files"], 0 if git_ok else 128, git_err))

    if git_ok:
        rel_paths = [p.relative_to(root) for p in tracked]
    else:
        details.append(
            f"git ls-files unavailable ({git_err.strip()}); falling back to filesystem walk"
        )
        rel_paths = []
        for p in sorted(root.rglob("*")):
            rel = p.relative_to(root)
            if rel.parts[0] in {".git", ".cache", "build"}:
                continue
            if p.is_file():
                rel_paths.append(rel)

    # 1. Scope allowlist
    for rel in rel_paths:
        top = rel.parts[0]
        if top not in ALLOWED_TOP_LEVEL:
            failures.append(f"Unexpected top-level path in Phase 0 scope: {rel}")
        elif top in ALLOWED_SUBDIRS and len(rel.parts) >= 2:
            sub = rel.parts[1]
            if sub not in ALLOWED_SUBDIRS[top]:
                failures.append(f"Unexpected subdirectory under {top}/: {rel}")

    # 2. meson.build third-party dependency check
    meson_file = root / "meson.build"
    if meson_file.exists():
        meson_text = meson_file.read_text(encoding="utf-8")
        for lineno, line in enumerate(meson_text.splitlines(), start=1):
            stripped = line.split("#", 1)[0]
            if re.search(r"\bdependency\s*\(", stripped):
                failures.append(
                    f"meson.build:{lineno}: unexpected dependency() call (zero-dep contract)"
                )

    # 3. C++ hygiene & ban-list scan
    nolint_hits: list[str] = []
    for path in list_cpp_files(root):
        rel = path.relative_to(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        for lineno, line in enumerate(lines, start=1):
            code_part = line.split("//", 1)[0]
            if re.search(r"\breinterpret_cast\s*<", code_part):
                failures.append(f"{rel}:{lineno}: forbidden reinterpret_cast")
            if re.search(r"^\s*#\s*pragma\s+(clang|GCC)\s+diagnostic\b", line):
                failures.append(f"{rel}:{lineno}: compiler warning suppression pragma")
            if re.search(r"\b(malloc|calloc|realloc|free)\s*\(", code_part):
                failures.append(f"{rel}:{lineno}: raw C heap allocation")
            if rel == Path("src/core/byte_cursor.hpp") and ".value_or(" in code_part:
                failures.append(f"{rel}:{lineno}: .value_or() forbidden in ByteCursor")

            if "NOLINT" in line:
                nolint_hits.append(f"{rel}:{lineno}: {line.strip()}")
                if re.search(r"NOLINT(?:NEXTLINE|BEGIN|END)?\b(?!\([^)]+\))", line):
                    failures.append(
                        f"{rel}:{lineno}: bare NOLINT without explicit (check-name)"
                    )

    if nolint_hits:
        details.append(f"Recorded {len(nolint_hits)} NOLINT annotation(s):")
        details.extend(f"  {hit}" for hit in nolint_hits)

    # 4. Personal path leak scan in ledger
    ledger = root / "docs/phase0-evidence-ledger.md"
    if ledger.exists():
        for lineno, line in enumerate(ledger.read_text(encoding="utf-8").splitlines(), start=1):
            for match in re.finditer(r"/Users/([A-Za-z0-9._-]+)", line):
                failures.append(
                    f"docs/phase0-evidence-ledger.md:{lineno}: potential personal path leak ({match.group(0)})"
                )

    if failures:
        return CheckResult(
            name="scope_and_hygiene",
            status="FAIL",
            summary=f"{len(failures)} hygiene/scope violation(s)",
            details=failures + details,
            commands=cmds,
        )
    return CheckResult(
        name="scope_and_hygiene",
        status="PASS",
        summary=f"Phase 0 scope clean ({len(rel_paths)} files, {len(nolint_hits)} scoped NOLINTs)",
        details=details,
        commands=cmds,
    )


def run_meson_build(
    root: Path,
    build_dir: Path,
    native_file: str,
    *,
    extra_setup_args: list[str] | None = None,
    test_suite: str | None = None,
    name: str,
) -> CheckResult:
    cmds: list[dict[str, object]] = []
    setup_cmd = ["meson", "setup", str(build_dir), "--native-file", native_file]
    if extra_setup_args:
        setup_cmd.extend(extra_setup_args)

    rc, out, err = run_cmd(setup_cmd, cwd=root)
    cmds.append(cmd_record(setup_cmd, rc, err))
    if rc != 0:
        return CheckResult(
            name=name,
            status="FAIL",
            summary="meson setup failed",
            details=(err or out).strip().splitlines()[-20:],
            commands=cmds,
        )

    compile_cmd = ["meson", "compile", "-C", str(build_dir)]
    rc, out, err = run_cmd(compile_cmd, cwd=root)
    cmds.append(cmd_record(compile_cmd, rc, err))
    if rc != 0:
        return CheckResult(
            name=name,
            status="FAIL",
            summary="meson compile failed",
            details=(err or out).strip().splitlines()[-20:],
            commands=cmds,
        )

    test_cmd = ["meson", "test", "-C", str(build_dir), "--print-errorlogs"]
    if test_suite:
        test_cmd.extend(["--suite", test_suite])
    rc, out, err = run_cmd(test_cmd, cwd=root)
    cmds.append(cmd_record(test_cmd, rc, err))
    if rc != 0:
        return CheckResult(
            name=name,
            status="FAIL",
            summary="meson test failed",
            details=(out + "\n" + err).strip().splitlines()[-25:],
            commands=cmds,
        )

    summary_lines = [line.strip() for line in out.splitlines() if line.strip().startswith("Ok:")]
    ok_note = summary_lines[-1] if summary_lines else "tests passed"
    return CheckResult(
        name=name,
        status="PASS",
        summary=f"build & tests passed ({ok_note})",
        commands=cmds,
    )


def check_hardening_and_flags(build_dir: Path) -> CheckResult:
    failures: list[str] = []
    details: list[str] = []

    cc_path = build_dir / "compile_commands.json"
    if not cc_path.exists():
        return CheckResult(
            name="hardening_and_flags",
            status="UNVERIFIED",
            summary="compile_commands.json not found (default build did not complete)",
        )

    entries = json.loads(cc_path.read_text(encoding="utf-8"))
    if not entries:
        failures.append("compile_commands.json is empty")

    for entry in entries:
        tokens = shlex.split(entry["command"])
        src = entry.get("file", "<unknown>")
        compiler = tokens[0] if tokens else ""
        if "/Library/Developer/CommandLineTools/" not in compiler:
            failures.append(f"{src}: compiler is not CLT clang++ ({compiler})")

        for flag in REQUIRED_COMPILE_FLAGS:
            if flag not in tokens:
                failures.append(f"{src}: missing compile flag {flag}")

        # Verify EXTENSIVE hardening is the effective final -D_LIBCPP_HARDENING_MODE=...
        hardening_defs = [
            tok for tok in tokens if tok.startswith("-D_LIBCPP_HARDENING_MODE=")
        ]
        if not hardening_defs or hardening_defs[-1] != "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE":
            failures.append(
                f"{src}: effective _LIBCPP_HARDENING_MODE is not EXTENSIVE ({hardening_defs})"
            )

    details.append(f"Checked {len(entries)} compile_commands.json translation unit(s)")

    ninja_path = build_dir / "build.ninja"
    if not ninja_path.exists():
        failures.append("build.ninja not found; cannot verify link flags")
    else:
        ninja_lines = ninja_path.read_text(encoding="utf-8").splitlines()
        link_targets = 0
        for idx, line in enumerate(ninja_lines):
            m = re.match(r"^build\s+(\S+):\s+cpp_LINKER\b", line)
            if not m:
                continue
            target = m.group(1)
            link_targets += 1
            link_args = ""
            j = idx + 1
            while j < len(ninja_lines) and ninja_lines[j].startswith(" "):
                if ninja_lines[j].strip().startswith("LINK_ARGS ="):
                    link_args = ninja_lines[j].split("=", 1)[1].strip()
                    break
                j += 1
            link_tokens = shlex.split(link_args)
            for flag in REQUIRED_LINK_FLAGS:
                if flag not in link_tokens:
                    failures.append(f"link target {target}: missing link flag {flag}")
        if link_targets == 0:
            failures.append("No cpp_LINKER targets found in build.ninja")
        details.append(f"Checked {link_targets} cpp_LINKER target(s) in build.ninja")

    if failures:
        return CheckResult(
            name="hardening_and_flags",
            status="FAIL",
            summary=f"{len(failures)} compile/link flag violation(s)",
            details=failures + details,
        )
    return CheckResult(
        name="hardening_and_flags",
        status="PASS",
        summary="All targets pass C++23, -Wall/-Wextra/-Werror, EXTENSIVE hardening, and minos 15.0",
        details=details,
    )


def check_macho_binary(build_dir: Path) -> CheckResult:
    binary = build_dir / "phase0_probe"
    if not binary.exists():
        return CheckResult(
            name="macho_binary_gate",
            status="UNVERIFIED",
            summary="default phase0_probe binary not found",
        )

    cmds: list[dict[str, object]] = []
    failures: list[str] = []
    unverified: list[str] = []
    details: list[str] = []

    # otool -L
    otool_cmd = ["otool", "-L", str(binary)]
    rc, out, err = run_cmd(otool_cmd)
    cmds.append(cmd_record(otool_cmd, rc, err))
    if rc != 0:
        failures.append(f"otool -L failed: {err.strip()}")
    else:
        dylibs: set[str] = set()
        for line in out.splitlines()[1:]:
            stripped = line.strip()
            if stripped:
                dylibs.add(stripped.split(" ", 1)[0])
        details.append(f"Linked dylibs: {sorted(dylibs)}")
        unexpected = dylibs - EXPECTED_DYLIBS
        missing = EXPECTED_DYLIBS - dylibs
        if unexpected:
            failures.append(f"Unexpected linked dylib(s): {sorted(unexpected)}")
        if missing:
            failures.append(f"Missing expected Apple system dylib(s): {sorted(missing)}")

    # vtool -show-build
    vtool_cmd = ["vtool", "-show-build", str(binary)]
    rc, out, err = run_cmd(vtool_cmd)
    cmds.append(cmd_record(vtool_cmd, rc, err))
    macho_sdk: str | None = None
    if rc != 0:
        failures.append(f"vtool -show-build failed: {err.strip()}")
    else:
        kv: dict[str, str] = {}
        for line in out.splitlines():
            m = re.match(r"^\s*(platform|minos|sdk|tool|version)\s+(\S+)\s*$", line)
            if m:
                kv[m.group(1)] = m.group(2)
        details.append(f"LC_BUILD_VERSION: {kv}")
        if kv.get("platform") != "MACOS":
            failures.append(f"Expected platform MACOS, got {kv.get('platform')!r}")
        if kv.get("minos") != "15.0":
            failures.append(f"Expected minos 15.0, got {kv.get('minos')!r}")
        macho_sdk = kv.get("sdk")
        if not macho_sdk:
            failures.append("vtool -show-build did not report an sdk field")

    # Cross-check against CLT SDK version
    clt_sdk_cmd = ["xcrun", "--show-sdk-version"]
    rc, out, err = run_cmd(
        clt_sdk_cmd, env={"DEVELOPER_DIR": "/Library/Developer/CommandLineTools"}
    )
    cmds.append(cmd_record(clt_sdk_cmd, rc, err))
    if rc != 0:
        err_note = err.strip() or f"exit code {rc}"
        unverified.append(f"xcrun --show-sdk-version failed ({err_note})")
    else:
        clt_sdk = out.strip()
        if not clt_sdk:
            unverified.append("xcrun --show-sdk-version returned empty output")
        else:
            details.append(f"CLT SDK version: {clt_sdk}")
            if macho_sdk and macho_sdk != clt_sdk:
                failures.append(f"Mach-O sdk ({macho_sdk}) != CLT SDK ({clt_sdk})")

    # lipo -archs
    lipo_cmd = ["lipo", "-archs", str(binary)]
    rc, out, err = run_cmd(lipo_cmd)
    cmds.append(cmd_record(lipo_cmd, rc, err))
    if rc != 0:
        failures.append(f"lipo -archs failed: {err.strip()}")
    else:
        details.append(f"Architectures: {out.strip()}")

    if failures:
        return CheckResult(
            name="macho_binary_gate",
            status="FAIL",
            summary=f"{len(failures)} Mach-O verification failure(s)",
            details=failures + unverified + details,
            commands=cmds,
        )
    if unverified:
        return CheckResult(
            name="macho_binary_gate",
            status="UNVERIFIED",
            summary="; ".join(unverified),
            details=unverified + details,
            commands=cmds,
        )
    return CheckResult(
        name="macho_binary_gate",
        status="PASS",
        summary=f"minos 15.0, sdk {macho_sdk}, Apple system dylibs only",
        details=details,
        commands=cmds,
    )


def check_format_and_lint(root: Path, build_dir: Path) -> CheckResult:
    cmds: list[dict[str, object]] = []
    failures: list[str] = []
    unverified: list[str] = []
    details: list[str] = []

    cpp_files = [str(p.relative_to(root)) for p in list_cpp_files(root)]

    # clang-format
    if shutil.which("clang-format") is None:
        unverified.append("clang-format not found in PATH")
    else:
        fmt_cmd = ["clang-format", "--dry-run", "--Werror", *cpp_files]
        rc, out, err = run_cmd(fmt_cmd, cwd=root)
        cmds.append(cmd_record(fmt_cmd, rc, err))
        if rc != 0:
            failures.append("clang-format check failed")
            details.extend((err or out).strip().splitlines()[:15])
        else:
            details.append(f"clang-format clean across {len(cpp_files)} file(s)")

    # run-clang-tidy
    tidy_bin = shutil.which("run-clang-tidy")
    if tidy_bin is None:
        unverified.append("run-clang-tidy not found in PATH")
    elif not (build_dir / "compile_commands.json").exists():
        unverified.append("compile_commands.json missing; cannot run clang-tidy")
    else:
        tidy_cmd = [tidy_bin, "-p", str(build_dir)]
        rc, out, err = run_cmd(tidy_cmd, cwd=root, timeout=600)
        cmds.append(cmd_record(tidy_cmd, rc, err))
        if rc != 0:
            failures.append("run-clang-tidy reported diagnostics or failed")
            combined = (out + "\n" + err).strip().splitlines()
            diag_lines = [l for l in combined if ": warning:" in l or ": error:" in l]
            details.extend((diag_lines or combined)[:20])
        else:
            details.append("run-clang-tidy clean across all compile_commands.json targets")

    if failures:
        return CheckResult(
            name="format_and_lint",
            status="FAIL",
            summary="; ".join(failures),
            details=details + unverified,
            commands=cmds,
        )
    if unverified:
        return CheckResult(
            name="format_and_lint",
            status="UNVERIFIED",
            summary="; ".join(unverified),
            details=details,
            commands=cmds,
        )
    return CheckResult(
        name="format_and_lint",
        status="PASS",
        summary="clang-format and run-clang-tidy clean",
        details=details,
        commands=cmds,
    )


def extract_ledger_code_block(ledger_text: str, heading_substring: str) -> list[str] | None:
    lines = ledger_text.splitlines()
    in_section = False
    in_fence = False
    captured: list[str] = []
    for line in lines:
        if not in_section:
            if line.startswith("###") and heading_substring in line:
                in_section = True
            continue
        if not in_fence:
            if line.strip().startswith("```"):
                in_fence = True
            elif line.startswith("##"):
                break
            continue
        if line.strip().startswith("```"):
            return captured
        captured.append(line)
    return None


def parse_kv_tokens(line: str) -> dict[str, str]:
    """Parse key=value tokens from a phase0_probe output line."""
    kv: dict[str, str] = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    return kv


def check_live_probes_vs_ledger(root: Path, build_dir: Path) -> CheckResult:
    probe_bin = build_dir / "phase0_probe"
    sampler_bin = build_dir / "fstatfs_sampler"
    ledger_path = root / "docs/phase0-evidence-ledger.md"

    if not probe_bin.exists() or not sampler_bin.exists():
        return CheckResult(
            name="live_probes_vs_ledger",
            status="UNVERIFIED",
            summary="phase0_probe or fstatfs_sampler binary missing",
        )
    if not ledger_path.exists():
        return CheckResult(
            name="live_probes_vs_ledger",
            status="FAIL",
            summary="docs/phase0-evidence-ledger.md not found",
        )

    ledger_text = ledger_path.read_text(encoding="utf-8")
    cmds: list[dict[str, object]] = []
    failures: list[str] = []
    warnings: list[str] = []
    details: list[str] = []

    # 1. fstatfs_sampler /
    sampler_cmd = [str(sampler_bin), "/"]
    rc, out, err = run_cmd(sampler_cmd)
    cmds.append(cmd_record(sampler_cmd, rc, err))
    live_fstatfs: dict[str, str] = {}
    if rc != 0:
        failures.append(f"fstatfs_sampler / exited {rc}: {err.strip()}")
    else:
        live_fstatfs = dict(
            line.split("=", 1) for line in out.splitlines() if "=" in line
        )
        if live_fstatfs.get("f_fstypename") != "apfs":
            failures.append(
                f"fstatfs_sampler /: expected f_fstypename=apfs, got {live_fstatfs.get('f_fstypename')!r}"
            )
        if live_fstatfs.get("f_mntonname") != "/":
            failures.append(
                f"fstatfs_sampler /: expected f_mntonname=/, got {live_fstatfs.get('f_mntonname')!r}"
            )

        ledger_block = extract_ledger_code_block(ledger_text, "fstatfs_sampler /")
        if ledger_block is None:
            failures.append("Could not find verbatim fstatfs_sampler / block in ledger")
        else:
            ledger_kv = dict(
                line.split("=", 1) for line in ledger_block if "=" in line
            )
            fstatfs_drift: list[str] = []
            for key, ledger_val in ledger_kv.items():
                if key in VOLATILE_FSTATFS_KEYS:
                    continue
                live_val = live_fstatfs.get(key)
                if live_val != ledger_val:
                    if key in {"f_fsid", "f_blocks"}:
                        fstatfs_drift.append(
                            f"{key}: live={live_val!r} vs ledger={ledger_val!r}"
                        )
                    else:
                        failures.append(
                            f"fstatfs_sampler / mismatch on {key}: live={live_val!r} vs ledger={ledger_val!r}"
                        )
            if fstatfs_drift:
                warnings.append(
                    "fstatfs_sampler / boot/host drift vs ledger: " + "; ".join(fstatfs_drift)
                )
            elif not failures:
                details.append("fstatfs_sampler / matches ledger")

    # 2. phase0_probe — verify G1/G2/G5 contractual invariants, warn on OS/boot snapshot drift
    probe_cmd = [str(probe_bin)]
    rc, out, err = run_cmd(probe_cmd)
    cmds.append(cmd_record(probe_cmd, rc, err))
    if rc != 0:
        failures.append(f"phase0_probe exited {rc}: {err.strip()}")
    else:
        live_lines = [l for l in out.splitlines() if l.strip()]
        ledger_lines = extract_ledger_code_block(ledger_text, "phase0_probe")
        if ledger_lines is None:
            failures.append("Could not find verbatim phase0_probe block in ledger")
        else:
            # 2a. Required gate PASS lines
            for gate in ("G1", "G2", "G5"):
                if not any(l.startswith(f"{gate} ") and "status=PASS" in l for l in live_lines):
                    failures.append(f"phase0_probe missing {gate} status=PASS line")

            # 2b. G2 wire-layout & returned-mask contract vs ledger
            g2_live = {
                (kv["mode"], kv["layout"]): kv
                for l in live_lines
                if l.startswith("G2 mode=")
                for kv in [parse_kv_tokens(l)]
            }
            g2_ledger = {
                (kv["mode"], kv["layout"]): kv
                for l in ledger_lines
                if l.startswith("G2 mode=")
                for kv in [parse_kv_tokens(l)]
            }
            for key, led_kv in g2_ledger.items():
                live_kv = g2_live.get(key)
                if live_kv is None:
                    failures.append(f"phase0_probe missing G2 row {key}")
                    continue
                for field_name in ("rec_len", "ret", "name", "objtype", "err"):
                    if live_kv.get(field_name) != led_kv.get(field_name):
                        failures.append(
                            f"G2 {key} {field_name} mismatch: live={live_kv.get(field_name)!r} vs ledger={led_kv.get(field_name)!r}"
                        )

            # 2c. G5 relational invariants (volume separation, alias equivalence, firmlink detection)
            g5_id = {
                kv["path"]: kv
                for l in live_lines
                if l.startswith("G5 identity ")
                for kv in [parse_kv_tokens(l)]
            }
            g5_fl = {
                (kv["path"], kv["via"]): kv
                for l in live_lines
                if l.startswith("G5 firmlink_cmp ")
                for kv in [parse_kv_tokens(l)]
            }
            root_id = g5_id.get("/")
            data_id = g5_id.get("/System/Volumes/Data")
            users_id = g5_id.get("/Users")
            data_users_id = g5_id.get("/System/Volumes/Data/Users")

            if not (root_id and data_id and users_id and data_users_id):
                failures.append("phase0_probe missing expected G5 identity paths")
            else:
                if root_id.get("realdevid") == data_id.get("realdevid"):
                    failures.append("G5: / and /System/Volumes/Data share identical realdevid")
                if root_id.get("realfsid") == data_id.get("realfsid"):
                    failures.append("G5: / and /System/Volumes/Data share identical realfsid")
                if live_fstatfs and root_id.get("realfsid") != live_fstatfs.get("f_fsid"):
                    failures.append(
                        f"G5: / realfsid ({root_id.get('realfsid')}) != fstatfs(/) f_fsid ({live_fstatfs.get('f_fsid')})"
                    )
                if root_id.get("mntstatus") != "0x00000001" or data_id.get("mntstatus") != "0x00000001":
                    failures.append("G5: / or /System/Volumes/Data mntstatus != 0x00000001")
                if (
                    users_id.get("realdevid") != data_users_id.get("realdevid")
                    or users_id.get("fileid") != data_users_id.get("fileid")
                ):
                    failures.append("G5: /Users and /System/Volumes/Data/Users alias mismatch")

                for fl_path in ("/Applications", "/Users"):
                    pb = g5_fl.get((fl_path, "parent_bulk"))
                    sn = g5_fl.get((fl_path, "single_nofollow"))
                    if not (pb and sn):
                        failures.append(f"G5: missing firmlink_cmp rows for {fl_path}")
                        continue
                    if pb.get("sf_firmlink") != "1" or pb.get("realdevid") != root_id.get("realdevid"):
                        failures.append(
                            f"G5: {fl_path} parent_bulk did not report System-volume SF_FIRMLINK=1"
                        )
                    if sn.get("sf_firmlink") != "0" or sn.get("realdevid") != data_id.get("realdevid"):
                        failures.append(
                            f"G5: {fl_path} single_nofollow did not traverse to Data volume"
                        )

            # 2d. Report exact verbatim drift as WARN (expected across OS updates / reboots)
            drifted_lines = sum(1 for a, b in zip(live_lines, ledger_lines) if a != b) + abs(
                len(live_lines) - len(ledger_lines)
            )
            if drifted_lines:
                rc_os, os_build, _ = run_cmd(["sw_vers", "-buildVersion"])
                build_note = f" (current OS build {os_build.strip()})" if rc_os == 0 else ""
                warnings.append(
                    f"phase0_probe: {drifted_lines} line(s) have host/OS-build snapshot drift vs ledger{build_note}; all G1/G2/G5 invariants PASS"
                )
            else:
                details.append(f"phase0_probe verbatim output matched all {len(live_lines)} ledger line(s)")

    # 3. Gate status tracker check (G1-G9 must remain OPEN)
    for gate_num in range(1, 10):
        gate_re = re.compile(rf"^\|\s*\*\*G{gate_num}\*\*[^|]*\|\s*([^|]+)\|", re.MULTILINE)
        m = gate_re.search(ledger_text)
        if not m:
            failures.append(f"Ledger Gate Status Tracker missing row for G{gate_num}")
        elif "OPEN" not in m.group(1):
            failures.append(
                f"Ledger gate G{gate_num} status is not OPEN ({m.group(1).strip()!r})"
            )
    details.append("Verified Gate Status Tracker rows G1-G9 are present and OPEN")

    if failures:
        return CheckResult(
            name="live_probes_vs_ledger",
            status="FAIL",
            summary=f"{len(failures)} probe/ledger invariant failure(s)",
            details=failures + warnings + details,
            commands=cmds,
        )
    if warnings:
        return CheckResult(
            name="live_probes_vs_ledger",
            status="WARN",
            summary=f"All G1/G2/G5 invariants PASS ({len(warnings)} host/OS snapshot drift warning(s))",
            details=warnings + details,
            commands=cmds,
        )
    return CheckResult(
        name="live_probes_vs_ledger",
        status="PASS",
        summary="Live fstatfs_sampler and phase0_probe match ledger; G1-G9 remain OPEN",
        details=details,
        commands=cmds,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run deterministic, read-only Phase 0 verification gates out-of-tree."
    )
    parser.add_argument(
        "--native-file",
        default="apple-clt.ini",
        help="Meson --native-file value per AGENTS.md (default: apple-clt.ini)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout",
    )
    parser.add_argument(
        "--keep-tmp",
        action="store_true",
        help="Keep temporary /tmp build directory for manual inspection",
    )
    args = parser.parse_args()

    results: list[CheckResult] = []

    git_ok_before, status_before, git_err_before = get_git_status(REPO_ROOT)

    tmp_root = Path(tempfile.mkdtemp(prefix="apfs-du-verify."))
    default_build = tmp_root / "default"
    san_build = tmp_root / "san"

    try:
        results.append(check_scope_and_hygiene(REPO_ROOT))

        default_res = run_meson_build(
            REPO_ROOT,
            default_build,
            args.native_file,
            name="default_build_and_tests",
        )
        results.append(default_res)

        if default_res.status == "PASS":
            results.append(check_hardening_and_flags(default_build))
            results.append(check_macho_binary(default_build))
            results.append(check_live_probes_vs_ledger(REPO_ROOT, default_build))
        else:
            for skipped in ("hardening_and_flags", "macho_binary_gate", "live_probes_vs_ledger"):
                results.append(
                    CheckResult(
                        name=skipped,
                        status="UNVERIFIED",
                        summary="Skipped because default_build_and_tests failed",
                    )
                )

        results.append(
            run_meson_build(
                REPO_ROOT,
                san_build,
                args.native_file,
                extra_setup_args=["-Db_sanitize=address,undefined"],
                test_suite="unit",
                name="sanitizer_build_and_tests",
            )
        )

        results.append(check_format_and_lint(REPO_ROOT, default_build))

        # Verify working tree stayed untouched
        git_ok_after, status_after, git_err_after = get_git_status(REPO_ROOT)
        if not git_ok_before or not git_ok_after:
            results.append(
                CheckResult(
                    name="git_working_tree_unchanged",
                    status="UNVERIFIED",
                    summary="git status unavailable in current environment",
                    details=[git_err_before.strip() or git_err_after.strip()],
                )
            )
        elif status_before != status_after:
            results.append(
                CheckResult(
                    name="git_working_tree_unchanged",
                    status="FAIL",
                    summary="git status --porcelain changed during verification",
                    details=[
                        f"before: {status_before.splitlines()}",
                        f"after:  {status_after.splitlines()}",
                    ],
                )
            )
        else:
            results.append(
                CheckResult(
                    name="git_working_tree_unchanged",
                    status="PASS",
                    summary="git status --porcelain unchanged before/after",
                )
            )
    finally:
        if not args.keep_tmp:
            shutil.rmtree(tmp_root, ignore_errors=True)

    overall_fail = any(r.status in {"FAIL", "UNVERIFIED"} for r in results)
    verdict = "FAIL" if overall_fail else "PASS"

    if args.json:
        payload = {
            "verdict": verdict,
            "repo_root": str(REPO_ROOT),
            "tmp_dir": str(tmp_root) if args.keep_tmp else None,
            "checks": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"=== apfs-du Phase 0 Deterministic Gate: {verdict} ===")
        for r in results:
            print(f"[{r.status:10s}] {r.name}: {r.summary}")
            for line in r.details:
                print(f"             {line}")
        if args.keep_tmp:
            print(f"Kept temporary build dir: {tmp_root}")

    return 1 if overall_fail else 0


if __name__ == "__main__":
    sys.exit(main())
