#!/usr/bin/env python3
"""Opt-in disposable hdiutil fixture harness for apfs-du Phase 0 experiments.

Creates, verifies, mutates, detaches, and removes freshly created hdiutil sparse
images inside a unique temporary directory. Never accepts a user-supplied target
path or existing volume for mutation.

Currently implements:
  - g1: G1.A writable APFS atime-suppression experiment (ATIME_UPDATES_OFF vs.
        ATIME_UPDATES_DEFAULT positive control, holding MATERIALIZE_DATALESS_FILES_OFF
        constant).

Exit codes:
  0  All requested experiments passed and cleanup succeeded
  1  One or more experiments failed, were inconclusive, or cleanup failed
  2  Invalid invocation or missing build artifacts
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SUPPORTED_GATES = ("g1",)

# Fixed backdated timestamps for G1.A: T0 (2020-01-01Z) << T1 (2025-01-01Z)
# so APFS relatime throttling does not suppress the positive unguarded control.
G1_T0_NS = 1577836800 * 1_000_000_000  # 2020-01-01T00:00:00Z
G1_T1_NS = 1735689600 * 1_000_000_000  # 2025-01-01T00:00:00Z


@dataclass
class ExperimentResult:
    gate: str
    experiment: str
    verdict: str  # PASS | FAIL | INCONCLUSIVE | ERROR
    summary: str
    observations: dict[str, Any] = field(default_factory=dict)
    details: list[str] = field(default_factory=list)


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> tuple[int, str, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            argv,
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
        out_str = (
            exc.stdout.decode("utf-8", "replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        return 124, out_str, f"Timed out after {timeout}s"


def run_cmd_bytes(
    argv: list[str],
    *,
    timeout: int = 120,
) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as exc:
        return 127, b"", str(exc).encode("utf-8")
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or b"", f"Timed out after {timeout}s".encode("utf-8")


def parse_kv_lines(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_kv_tokens(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def sample_fstatfs(sampler_bin: Path, target: Path) -> dict[str, str]:
    rc, out, err = run_cmd([str(sampler_bin), str(target)])
    if rc != 0:
        raise RuntimeError(f"fstatfs_sampler({target}) exited {rc}: {err.strip()}")
    return parse_kv_lines(out)


def query_hdiutil_info() -> list[dict[str, Any]]:
    rc, out, err = run_cmd_bytes(["hdiutil", "info", "-plist"])
    if rc != 0:
        raise RuntimeError(
            f"hdiutil info -plist failed ({rc}): {err.decode('utf-8', 'replace').strip()}"
        )
    try:
        parsed = plistlib.loads(out)
    except (plistlib.InvalidFileException, ValueError) as exc:
        raise RuntimeError(f"hdiutil info -plist returned invalid plist: {exc}") from exc
    images = parsed.get("images", [])
    if not isinstance(images, list):
        return []
    return images


def list_active_mounts_under(prefix: Path) -> list[str]:
    resolved = str(prefix.resolve())
    rc, out, err = run_cmd(["mount"])
    if rc != 0:
        raise RuntimeError(f"mount failed ({rc}): {err.strip()}")
    matches: list[str] = []
    for line in out.splitlines():
        if f" on {resolved}/" in line or f" on {resolved} (" in line:
            matches.append(line)
    return matches


def find_attached_whole_disk_for_image(image_path: Path) -> str | None:
    resolved_img = str(image_path.resolve())
    for img in query_hdiutil_info():
        img_path = img.get("image-path")
        if img_path and str(Path(img_path).resolve()) == resolved_img:
            return pick_whole_disk_dev(img.get("system-entities", []))
    return None


def find_mount_line(mountpoint: Path) -> str | None:
    resolved = str(mountpoint.resolve())
    rc, out, _ = run_cmd(["mount"])
    if rc != 0:
        return None
    needle = f" on {resolved} ("
    for line in out.splitlines():
        if needle in line:
            return line
    return None


def pick_whole_disk_dev(entities: list[dict[str, Any]]) -> str | None:
    for ent in entities:
        if ent.get("content-hint") == "GUID_partition_scheme" and ent.get("dev-entry"):
            return str(ent["dev-entry"])
    devs = [str(ent["dev-entry"]) for ent in entities if ent.get("dev-entry")]
    if not devs:
        return None
    return min(devs, key=len)


def is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def is_strict_subpath(child: Path, parent: Path) -> bool:
    c = child.resolve()
    p = parent.resolve()
    return c != p and is_subpath(c, p)


class DisposableVolume:
    """Manages a single freshly created hdiutil sparse image inside a FixtureContext."""

    def __init__(
        self,
        *,
        case_dir: Path,
        name: str,
        fs_type: str,
        expected_fstype: str,
        size: str,
        volname: str,
        owners: bool,
        mountpoint: Path,
        sampler_bin: Path,
        root_fsid: str,
        case_dir_fsid: str,
    ) -> None:
        self.case_dir = case_dir
        self.name = name
        self.fs_type = fs_type
        self.expected_fstype = expected_fstype
        self.size = size
        self.volname = volname
        self.owners = owners
        self.mountpoint = mountpoint
        self.sampler_bin = sampler_bin
        self.root_fsid = root_fsid
        self.case_dir_fsid = case_dir_fsid

        self.image_base = case_dir / f"{name}"
        self.image_path = case_dir / f"{name}.sparseimage"
        self.whole_disk_dev: str | None = None
        self.volume_dev: str | None = None
        self.expected_fsid: str | None = None
        self.mount_line: str | None = None
        self.fstatfs_info: dict[str, str] = {}
        self.attached = False

    def create(self) -> None:
        if not is_strict_subpath(self.image_path, self.case_dir):
            raise RuntimeError(f"Refusing to create image outside case_dir: {self.image_path}")
        cmd = [
            "hdiutil",
            "create",
            "-size",
            self.size,
            "-type",
            "SPARSE",
            "-layout",
            "GPTSPUD",
            "-fs",
            self.fs_type,
            "-volname",
            self.volname,
            "-plist",
            str(self.image_base),
        ]
        rc, _, err = run_cmd_bytes(cmd)
        if rc != 0:
            raise RuntimeError(
                f"hdiutil create ({self.name}) failed ({rc}): {err.decode('utf-8', 'replace').strip()}"
            )
        if not self.image_path.is_file() or not is_strict_subpath(self.image_path, self.case_dir):
            raise RuntimeError(f"Expected sparse image not created inside case_dir: {self.image_path}")

    def attach(self) -> None:
        self.mountpoint.mkdir(mode=0o700, exist_ok=True)
        cmd = [
            "hdiutil",
            "attach",
            "-nobrowse",
            "-mountpoint",
            str(self.mountpoint),
            "-plist",
        ]
        if self.owners:
            cmd.extend(["-owners", "on"])
        cmd.append(str(self.image_path))

        rc, out, err = run_cmd_bytes(cmd)
        if rc != 0:
            raise RuntimeError(
                f"hdiutil attach ({self.name}) failed ({rc}): {err.decode('utf-8', 'replace').strip()}"
            )

        try:
            parsed = plistlib.loads(out)
        except (plistlib.InvalidFileException, ValueError) as exc:
            raise RuntimeError(f"hdiutil attach ({self.name}) returned invalid plist: {exc}") from exc
        entities = parsed.get("system-entities", [])
        if not isinstance(entities, list) or not entities:
            raise RuntimeError(f"hdiutil attach ({self.name}) returned empty system-entities")

        resolved_mnt = str(self.mountpoint.resolve())
        mounted_ent = None
        for ent in entities:
            mp = ent.get("mount-point")
            if mp and str(Path(mp).resolve()) == resolved_mnt:
                mounted_ent = ent
                break
        if mounted_ent is None:
            raise RuntimeError(f"hdiutil attach ({self.name}) did not mount at {resolved_mnt}")

        self.volume_dev = str(mounted_ent.get("dev-entry", "")) or None
        self.whole_disk_dev = pick_whole_disk_dev(entities)
        self.attached = True
        self.verify_attachment()

    def verify_attachment(self) -> None:
        resolved_img = str(self.image_path.resolve())
        resolved_mnt = str(self.mountpoint.resolve())

        # 1. Cross-check hdiutil info -plist for exact image-path -> mountpoint ownership
        matched_image = None
        for img in query_hdiutil_info():
            img_path = img.get("image-path")
            if img_path and str(Path(img_path).resolve()) == resolved_img:
                matched_image = img
                break
        if matched_image is None:
            raise RuntimeError(f"hdiutil info -plist does not list image {resolved_img}")

        info_entities = matched_image.get("system-entities", [])
        matched_info_ent = None
        for ent in info_entities:
            mp = ent.get("mount-point")
            if mp and str(Path(mp).resolve()) == resolved_mnt:
                matched_info_ent = ent
                break
        if matched_info_ent is None:
            raise RuntimeError(
                f"hdiutil info -plist for {resolved_img} does not own mountpoint {resolved_mnt}"
            )
        info_vol_dev = str(matched_info_ent.get("dev-entry", "")) or None
        if not self.volume_dev or info_vol_dev != self.volume_dev:
            raise RuntimeError(
                f"hdiutil info volume device {info_vol_dev!r} != attach device {self.volume_dev!r}"
            )
        info_whole = pick_whole_disk_dev(info_entities)
        if info_whole is None:
            raise RuntimeError(f"Could not determine whole-disk device for {resolved_img}")
        self.whole_disk_dev = info_whole

        # 2. Cross-check diskutil info -plist (MountPoint, DeviceNode, GlobalPermissionsEnabled)
        rc, out, err = run_cmd_bytes(["diskutil", "info", "-plist", str(self.mountpoint)])
        if rc != 0:
            raise RuntimeError(
                f"diskutil info ({self.mountpoint}) failed ({rc}): {err.decode('utf-8', 'replace').strip()}"
            )
        try:
            dinfo = plistlib.loads(out)
        except (plistlib.InvalidFileException, ValueError) as exc:
            raise RuntimeError(f"diskutil info returned invalid plist: {exc}") from exc
        if str(Path(str(dinfo.get("MountPoint", ""))).resolve()) != resolved_mnt:
            raise RuntimeError(f"diskutil MountPoint mismatch for {resolved_mnt}")
        if dinfo.get("DeviceNode") != self.volume_dev:
            raise RuntimeError(
                f"diskutil DeviceNode {dinfo.get('DeviceNode')!r} != expected {self.volume_dev!r}"
            )
        if self.owners and dinfo.get("GlobalPermissionsEnabled") is not True:
            raise RuntimeError(
                f"diskutil GlobalPermissionsEnabled={dinfo.get('GlobalPermissionsEnabled')!r} "
                f"(expected True for -owners on)"
            )

        # 3. Cross-check fstatfs_sampler, mount table device node, and st_dev separation
        parent_dev = os.lstat(self.mountpoint.parent).st_dev
        mnt_dev = os.lstat(self.mountpoint).st_dev
        if mnt_dev == parent_dev:
            raise RuntimeError(f"Mountpoint {resolved_mnt} shares st_dev with parent directory")

        sfs = sample_fstatfs(self.sampler_bin, self.mountpoint)
        if sfs.get("f_mntonname") != resolved_mnt:
            raise RuntimeError(
                f"fstatfs f_mntonname={sfs.get('f_mntonname')!r} != expected {resolved_mnt!r}"
            )
        if sfs.get("f_fstypename") != self.expected_fstype:
            raise RuntimeError(
                f"fstatfs f_fstypename={sfs.get('f_fstypename')!r} != expected {self.expected_fstype!r}"
            )
        fsid = sfs.get("f_fsid", "")
        if not fsid or fsid == self.root_fsid or fsid == self.case_dir_fsid:
            raise RuntimeError(f"Disposable mount f_fsid {fsid!r} did not separate from host volumes")

        mount_line = find_mount_line(self.mountpoint)
        if mount_line is None or not mount_line.startswith(f"{self.volume_dev} on {resolved_mnt} ("):
            raise RuntimeError(
                f"mount table entry {mount_line!r} does not match {self.volume_dev} on {resolved_mnt}"
            )

        self.expected_fsid = fsid
        self.fstatfs_info = sfs
        self.mount_line = mount_line

    def verify_still_mounted(self) -> None:
        if not self.attached or not self.expected_fsid:
            raise RuntimeError(f"Volume {self.name} is not attached/verified")
        resolved_mnt = str(self.mountpoint.resolve())
        if os.lstat(self.mountpoint).st_dev == os.lstat(self.mountpoint.parent).st_dev:
            raise RuntimeError(f"Volume {self.name} mountpoint no longer distinct from parent")
        sfs = sample_fstatfs(self.sampler_bin, self.mountpoint)
        if sfs.get("f_mntonname") != resolved_mnt or sfs.get("f_fsid") != self.expected_fsid:
            raise RuntimeError(
                f"Volume {self.name} identity drifted: got {sfs.get('f_mntonname')}/{sfs.get('f_fsid')}"
            )

    def detach(self) -> bool:
        # Always revalidate live device-to-image ownership before detaching.
        target = find_attached_whole_disk_for_image(self.image_path)
        if target is None:
            if self.mountpoint.exists():
                if os.lstat(self.mountpoint).st_dev != os.lstat(self.mountpoint.parent).st_dev:
                    return False
            self.attached = False
            self.whole_disk_dev = None
            self.volume_dev = None
            return True

        rc, _, _ = run_cmd(["hdiutil", "detach", target])
        if rc != 0:
            time.sleep(0.5)
            # Revalidate live ownership again immediately before -force detach.
            force_target = find_attached_whole_disk_for_image(self.image_path)
            if force_target is None:
                rc = 0
            else:
                rc, _, _ = run_cmd(["hdiutil", "detach", "-force", force_target])
        if rc != 0:
            return False

        # Confirm image is gone from hdiutil info and mountpoint is no longer mounted
        if find_attached_whole_disk_for_image(self.image_path) is not None:
            return False
        if self.mountpoint.exists():
            if os.lstat(self.mountpoint).st_dev != os.lstat(self.mountpoint.parent).st_dev:
                return False

        self.attached = False
        self.whole_disk_dev = None
        self.volume_dev = None
        return True

    def remount(self) -> None:
        if not self.detach():
            raise RuntimeError(f"Failed to detach {self.name} for remount")
        self.attach()


class FixtureContext:
    """Owns the temporary workspace and guarantees reverse-order volume detachment."""

    def __init__(self, sampler_bin: Path) -> None:
        self.sampler_bin = sampler_bin
        tmp_base = Path(tempfile.gettempdir()).resolve()
        if tmp_base == Path("/") or is_subpath(tmp_base, REPO_ROOT):
            raise RuntimeError(f"Unsafe TMPDIR for disposable fixtures: {tmp_base}")

        self.case_dir = Path(tempfile.mkdtemp(prefix="apfsdu-p0-fixtures.")).resolve()
        self.volumes: list[DisposableVolume] = []
        self.cleanup_notes: list[str] = []
        self.cleanup_ok = False
        self.root_fsid = sample_fstatfs(sampler_bin, Path("/")).get("f_fsid", "")
        self.case_dir_fsid = sample_fstatfs(sampler_bin, self.case_dir).get("f_fsid", "")

    def create_volume(
        self,
        *,
        name: str,
        fs_type: str,
        expected_fstype: str,
        size: str = "128m",
        volname: str = "APFSDuP0",
        owners: bool = True,
        mountpoint: Path | None = None,
    ) -> DisposableVolume:
        mnt = mountpoint if mountpoint is not None else (self.case_dir / f"mnt_{name}")
        if not is_strict_subpath(mnt, self.case_dir):
            raise RuntimeError(f"Mountpoint {mnt} must be strictly inside {self.case_dir}")
        vol = DisposableVolume(
            case_dir=self.case_dir,
            name=name,
            fs_type=fs_type,
            expected_fstype=expected_fstype,
            size=size,
            volname=volname,
            owners=owners,
            mountpoint=mnt,
            sampler_bin=self.sampler_bin,
            root_fsid=self.root_fsid,
            case_dir_fsid=self.case_dir_fsid,
        )
        self.volumes.append(vol)
        vol.create()
        vol.attach()
        return vol

    def cleanup(self, *, interrupted: bool = False) -> bool:
        ok = True
        if interrupted:
            # Allow any in-flight diskimagesiod/diskarbitrationd attach to settle before sweeping
            time.sleep(0.5)

        # 1. Detach registered volumes in reverse order (nested mounts first)
        for vol in reversed(self.volumes):
            try:
                if not vol.detach():
                    ok = False
                    self.cleanup_notes.append(
                        f"Failed to detach volume '{vol.name}' ({vol.whole_disk_dev})"
                    )
            except Exception as exc:  # noqa: BLE001
                ok = False
                self.cleanup_notes.append(f"Exception detaching volume '{vol.name}': {exc}")

        # 2. Sweep hdiutil info for any still-attached registered image
        # (exact registered image-path match only; deepest mountpoint first).
        registered_images = {str(v.image_path.resolve()) for v in self.volumes}
        try:
            orphans: list[tuple[int, Path]] = []
            for img in query_hdiutil_info():
                img_path_str = img.get("image-path")
                if not img_path_str:
                    continue
                img_path = Path(img_path_str).resolve()
                if str(img_path) in registered_images:
                    entities = img.get("system-entities", [])
                    max_depth = max(
                        (
                            len(Path(str(e["mount-point"])).resolve().parts)
                            for e in entities
                            if e.get("mount-point")
                        ),
                        default=0,
                    )
                    orphans.append((max_depth, img_path))
            for _, img_path in sorted(orphans, key=lambda x: x[0], reverse=True):
                dev = find_attached_whole_disk_for_image(img_path)
                if dev:
                    rc, _, err = run_cmd(["hdiutil", "detach", "-force", dev])
                    if rc != 0:
                        ok = False
                        self.cleanup_notes.append(
                            f"Failed to detach registered image {img_path} ({dev}): {err.strip()}"
                        )
        except Exception as exc:  # noqa: BLE001
            ok = False
            self.cleanup_notes.append(f"hdiutil info sweep failed during cleanup: {exc}")

        # 3. Verify no active mounts remain inside case_dir before rmtree
        if ok:
            try:
                for img in query_hdiutil_info():
                    img_path_str = img.get("image-path")
                    if img_path_str and is_subpath(Path(img_path_str), self.case_dir):
                        ok = False
                        self.cleanup_notes.append(f"Image still attached after detach: {img_path_str}")
            except Exception as exc:  # noqa: BLE001
                ok = False
                self.cleanup_notes.append(f"Post-detach hdiutil verification failed: {exc}")

        if ok:
            try:
                active_mounts = list_active_mounts_under(self.case_dir)
                if active_mounts:
                    ok = False
                    self.cleanup_notes.append(
                        f"Active mount(s) remain under case_dir: {active_mounts}"
                    )
            except Exception as exc:  # noqa: BLE001
                ok = False
                self.cleanup_notes.append(f"Post-detach mount check failed: {exc}")

        if ok:
            for vol in self.volumes:
                if vol.mountpoint.exists():
                    if os.lstat(vol.mountpoint).st_dev != os.lstat(vol.mountpoint.parent).st_dev:
                        ok = False
                        self.cleanup_notes.append(f"Mountpoint still active: {vol.mountpoint}")

        if ok:
            try:
                shutil.rmtree(self.case_dir)
                self.cleanup_notes.append(f"Detached all volumes and removed {self.case_dir}")
            except OSError as exc:
                ok = False
                self.cleanup_notes.append(f"Failed to remove {self.case_dir}: {exc}")
        else:
            self.cleanup_notes.append(
                f"Refused to remove {self.case_dir} because one or more mounts remain active"
            )

        self.cleanup_ok = ok
        return ok


def stat_timestamps(path: Path) -> dict[str, int]:
    st = os.lstat(path)
    return {
        "st_atime_ns": st.st_atime_ns,
        "st_mtime_ns": st.st_mtime_ns,
        "st_ctime_ns": st.st_ctime_ns,
        "st_size": st.st_size,
    }


def run_g1_atime_experiment(ctx: FixtureContext, probe_bin: Path) -> ExperimentResult:
    vol = ctx.create_volume(
        name="g1_apfs",
        fs_type="APFS",
        expected_fstype="apfs",
        size="128m",
        volname="APFSDuG1Atime",
        owners=True,
    )
    mnt = vol.mountpoint
    vol.verify_still_mounted()

    # Create 3 independent 4 KiB files and 3 independent populated directories
    # (none of the 3 top-level files live inside any of the 3 directories).
    files = {
        "ctrl_noop": mnt / "ctrl_noop.bin",
        "ctrl_atime_default": mnt / "ctrl_atime_default.bin",
        "test_atime_off": mnt / "test_atime_off.bin",
    }
    dirs = {
        "dir_noop": mnt / "dir_noop",
        "dir_atime_default": mnt / "dir_atime_default",
        "dir_atime_off": mnt / "dir_atime_off",
    }

    payload = bytes(((i * 73) + 19) & 0xFF for i in range(4096))
    for path in files.values():
        with open(path, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())

    for dpath in dirs.values():
        dpath.mkdir(mode=0o755)
        for i in range(4):
            child = dpath / f"item_{i}.bin"
            with open(child, "wb") as fh:
                fh.write(b"x" * 64)
                fh.flush()
                os.fsync(fh.fileno())

    # Backdate all 6 targets: T0 (2020-01-01Z) << T1 (2025-01-01Z)
    all_targets = {**files, **dirs}
    for path in all_targets.values():
        os.utime(path, ns=(G1_T0_NS, G1_T1_NS), follow_symlinks=False)

    # Detach and reattach to persist T0/T1 across mount teardown and avoid reusing
    # setup-time vnode/cache state.
    vol.remount()
    vol.verify_still_mounted()

    before = {k: stat_timestamps(p) for k, p in all_targets.items()}

    # Confirm initial backdated timestamps survived remount
    setup_mismatches = [
        k
        for k, ts in before.items()
        if ts["st_atime_ns"] != G1_T0_NS or ts["st_mtime_ns"] != G1_T1_NS
    ]
    if setup_mismatches:
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="INCONCLUSIVE",
            summary=f"Backdated baseline timestamps did not persist across remount: {setup_mismatches}",
            observations={
                "mount_line": vol.mount_line,
                "fstatfs": vol.fstatfs_info,
                "t0_ns": G1_T0_NS,
                "t1_ns": G1_T1_NS,
                "before": before,
            },
        )

    # Run positive control (ATIME_UPDATES_DEFAULT, MATERIALIZE_DATALESS_FILES_OFF)
    default_cmd = [
        str(probe_bin),
        "g1-atime-worker",
        "atime-default",
        str(files["ctrl_atime_default"]),
        str(dirs["dir_atime_default"]),
    ]
    rc_def, out_def, err_def = run_cmd(default_cmd)

    # Run experimental treatment (ATIME_UPDATES_OFF, MATERIALIZE_DATALESS_FILES_OFF)
    off_cmd = [
        str(probe_bin),
        "g1-atime-worker",
        "atime-off",
        str(files["test_atime_off"]),
        str(dirs["dir_atime_off"]),
    ]
    rc_off, out_off, err_off = run_cmd(off_cmd)

    after = {k: stat_timestamps(p) for k, p in all_targets.items()}

    def_kv = parse_kv_tokens(out_def.strip().splitlines()[-1]) if out_def.strip() else {}
    off_kv = parse_kv_tokens(out_off.strip().splitlines()[-1]) if out_off.strip() else {}

    observations: dict[str, Any] = {
        "mount_line": vol.mount_line,
        "fstatfs": vol.fstatfs_info,
        "t0_ns": G1_T0_NS,
        "t1_ns": G1_T1_NS,
        "before": before,
        "after": after,
        "worker_atime_default": {
            "cmd": shlex.join(default_cmd),
            "exit_code": rc_def,
            "stdout": out_def.strip(),
            "stderr": err_def.strip(),
            "parsed": def_kv,
        },
        "worker_atime_off": {
            "cmd": shlex.join(off_cmd),
            "exit_code": rc_off,
            "stdout": out_off.strip(),
            "stderr": err_off.strip(),
            "parsed": off_kv,
        },
    }

    details: list[str] = []
    if (
        rc_def != 0
        or def_kv.get("status") != "OK"
        or def_kv.get("file_bytes") != "4096"
        or def_kv.get("dir_entries") != "4"
    ):
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="ERROR",
            summary="Harness execution error: atime-default worker failed",
            observations=observations,
            details=[err_def.strip() or out_def.strip()],
        )
    if (
        rc_off != 0
        or off_kv.get("status") != "OK"
        or off_kv.get("file_bytes") != "4096"
        or off_kv.get("dir_entries") != "4"
    ):
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="ERROR",
            summary="Harness execution error: atime-off worker failed",
            observations=observations,
            details=[err_off.strip() or out_off.strip()],
        )

    noop_file_ok = after["ctrl_noop"]["st_atime_ns"] == G1_T0_NS
    noop_dir_ok = after["dir_noop"]["st_atime_ns"] == G1_T0_NS
    ctrl_file_updated = after["ctrl_atime_default"]["st_atime_ns"] > G1_T0_NS
    test_file_suppressed = after["test_atime_off"]["st_atime_ns"] == G1_T0_NS
    ctrl_dir_updated = after["dir_atime_default"]["st_atime_ns"] > G1_T0_NS
    test_dir_suppressed = after["dir_atime_off"]["st_atime_ns"] == G1_T0_NS

    if not test_file_suppressed:
        file_verdict = "FAIL"
    elif not noop_file_ok or not ctrl_file_updated:
        file_verdict = "INCONCLUSIVE"
    else:
        file_verdict = "PASS"

    if not test_dir_suppressed:
        dir_verdict = "FAIL"
    elif not noop_dir_ok or not ctrl_dir_updated:
        dir_verdict = "INCONCLUSIVE"
    else:
        dir_verdict = "PASS"

    observations["sub_verdicts"] = {
        "regular_file": file_verdict,
        "directory_bulk": dir_verdict,
    }

    details.append(f"noop file unchanged: {noop_file_ok}; noop dir unchanged: {noop_dir_ok}")
    details.append(
        f"regular_file [{file_verdict}]: atime-default updated={ctrl_file_updated} "
        f"(delta={after['ctrl_atime_default']['st_atime_ns'] - G1_T0_NS} ns), "
        f"atime-off unchanged={test_file_suppressed}"
    )
    details.append(
        f"directory_bulk [{dir_verdict}]: atime-default updated={ctrl_dir_updated} "
        f"(delta={after['dir_atime_default']['st_atime_ns'] - G1_T0_NS} ns), "
        f"atime-off unchanged={test_dir_suppressed}"
    )

    if file_verdict == "FAIL" or dir_verdict == "FAIL":
        failed_parts = [
            name
            for name, v in (("regular_file", file_verdict), ("directory_bulk", dir_verdict))
            if v == "FAIL"
        ]
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="FAIL",
            summary=f"ATIME_UPDATES_OFF failed to suppress atime update on: {', '.join(failed_parts)}",
            observations=observations,
            details=details,
        )
    if not noop_file_ok or not noop_dir_ok:
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="INCONCLUSIVE",
            summary="No-op observation control atime changed (measurement polluted)",
            observations=observations,
            details=details,
        )
    if file_verdict == "INCONCLUSIVE":
        return ExperimentResult(
            gate="G1",
            experiment="G1.A_atime_suppression",
            verdict="INCONCLUSIVE",
            summary="Positive atime-default control did not advance regular-file atime",
            observations=observations,
            details=details,
        )

    return ExperimentResult(
        gate="G1",
        experiment="G1.A_atime_suppression",
        verdict="PASS",
        summary=(
            f"ATIME_UPDATES_OFF verified against ATIME_UPDATES_DEFAULT control "
            f"(regular_file={file_verdict}, directory_bulk={dir_verdict}; "
            f"MATERIALIZE_DATALESS_FILES_OFF held constant)"
        ),
        observations=observations,
        details=details,
    )


def collect_host_context() -> dict[str, str]:
    ctx: dict[str, str] = {"uid": str(os.getuid())}
    for key, argv, env in (
        ("os_version", ["sw_vers", "-productVersion"], None),
        ("os_build", ["sw_vers", "-buildVersion"], None),
        ("arch", ["uname", "-m"], None),
        (
            "clt_sdk_version",
            ["xcrun", "--show-sdk-version"],
            {"DEVELOPER_DIR": "/Library/Developer/CommandLineTools"},
        ),
    ):
        rc, out, _ = run_cmd(argv, env=env)
        ctx[key] = out.strip() if rc == 0 else "unknown"
    return ctx


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run opt-in disposable hdiutil Phase 0 fixture experiments."
    )
    parser.add_argument(
        "--gates",
        default="g1",
        help=f"Comma-separated gates to run (supported: {','.join(SUPPORTED_GATES)}; default: g1)",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=REPO_ROOT / "build",
        help="Meson build directory containing phase0_probe and fstatfs_sampler",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory (outside any mounted fixture) to write raw JSON report",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout",
    )
    args = parser.parse_args()

    gates = [g.strip().lower() for g in args.gates.split(",") if g.strip()]
    unknown = [g for g in gates if g not in SUPPORTED_GATES]
    if not gates or unknown:
        print(
            f"Unsupported gate(s): {unknown}. Supported: {list(SUPPORTED_GATES)}",
            file=sys.stderr,
        )
        return 2

    build_dir = args.build_dir.resolve()
    probe_bin = build_dir / "phase0_probe"
    sampler_bin = build_dir / "fstatfs_sampler"
    if not probe_bin.is_file() or not sampler_bin.is_file():
        print(
            f"Missing build binaries in {build_dir} (expected phase0_probe and fstatfs_sampler)",
            file=sys.stderr,
        )
        return 2

    if args.out_dir is not None:
        out_dir_check = args.out_dir.resolve()
        if out_dir_check.exists() and not out_dir_check.is_dir():
            print(f"--out-dir exists and is not a directory: {out_dir_check}", file=sys.stderr)
            return 2

    # Convert SIGTERM to KeyboardInterrupt so finally-block cleanup always runs.
    def _handle_sigterm(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"Received signal {signum}")

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)

    ctx: FixtureContext | None = None
    results: list[ExperimentResult] = []
    interrupted = False
    error_msg: str | None = None
    cleanup_ok = True
    cleanup_notes: list[str] = []

    try:
        ctx = FixtureContext(sampler_bin)
        if args.out_dir is not None and is_subpath(args.out_dir, ctx.case_dir):
            raise RuntimeError(f"--out-dir must be outside fixture workspace {ctx.case_dir}")
        if "g1" in gates:
            results.append(run_g1_atime_experiment(ctx, probe_bin))
    except KeyboardInterrupt as exc:
        interrupted = True
        error_msg = f"Interrupted: {exc}"
    except Exception as exc:  # noqa: BLE001
        error_msg = f"Unhandled fixture error: {exc}"
    finally:
        # Defer SIGINT/SIGTERM while detaching disposable volumes so cleanup cannot abort mid-detach.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            if ctx is not None:
                cleanup_ok = ctx.cleanup(interrupted=interrupted)
                cleanup_notes = ctx.cleanup_notes
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)

    overall_pass = (
        not interrupted
        and error_msg is None
        and cleanup_ok
        and bool(results)
        and all(r.verdict == "PASS" for r in results)
    )
    payload = {
        "verdict": "PASS" if overall_pass else "FAIL",
        "host": collect_host_context(),
        "gates": gates,
        "interrupted": interrupted,
        "error": error_msg,
        "cleanup_ok": cleanup_ok,
        "cleanup_notes": cleanup_notes,
        "results": [asdict(r) for r in results],
    }

    if args.out_dir is not None:
        try:
            out_dir = args.out_dir.resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
            out_file = out_dir / "phase0_fixtures_report.json"
            out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Warning: failed to write report to {args.out_dir}: {exc}", file=sys.stderr)

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"=== apfs-du Phase 0 Disposable Fixtures: {payload['verdict']} ===")
        for r in results:
            print(f"[{r.verdict:12s}] {r.gate} {r.experiment}: {r.summary}")
            for line in r.details:
                print(f"               {line}")
        if error_msg:
            print(f"[ERROR       ] {error_msg}")
        print(f"[CLEANUP {'OK' if cleanup_ok else 'FAIL':4s}] {'; '.join(cleanup_notes)}")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())
