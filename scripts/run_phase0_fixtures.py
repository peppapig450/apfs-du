#!/usr/bin/env python3
"""Opt-in disposable hdiutil fixture harness for apfs-du Phase 0 experiments.

Creates, verifies, mutates, detaches, and removes freshly created hdiutil sparse
images inside a unique temporary directory. Never accepts a user-supplied target
path or existing volume for mutation.

Currently implements:
  - g1: G1.A writable APFS atime-suppression experiment (ATIME_UPDATES_OFF vs.
        ATIME_UPDATES_DEFAULT positive control, holding MATERIALIZE_DATALESS_FILES_OFF
        constant).
  - g2: G2 buffer-size sweep (16 B–1 MiB), individual & combined attribute-mask matrix
        (default + FSOPT_PACK_INVAL_ATTRS), 3-API manifest comparison, denied/vanished
        entry probes on disposable APFS, Journaled HFS+, and ExFAT sparse images.
  - g5: G5 extended host firmlink/volume-identity probe, nested APFS mounts & in-scope
        cross-volume inode collisions, deterministic bulk->lookup & lookup->open races,
        cursor restart (reopen vs. lseek), and mode/ACL denial propagation.

Exit codes:
  0  All requested experiments passed and cleanup succeeded
  1  One or more experiments failed, were inconclusive, or cleanup failed
  2  Invalid invocation or missing build artifacts
"""

from __future__ import annotations

import argparse
import errno as errno_mod
import json
import os
import plistlib
import pwd
import re
import select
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
SUPPORTED_GATES = ("g1", "g2", "g5")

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


def run_pipe_probe(
    cmd: list[str],
    mutate_fn: Any,
    timeout: int = 60,
) -> tuple[int, dict[str, Any] | None, str, str]:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None and proc.stdin is not None
        ready_fds, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready_fds:
            proc.kill()
            out_rest, err_rest = proc.communicate()
            return 124, None, out_rest, f"Timed out waiting for READY_* after {timeout}s; {err_rest}"

        ready_line = proc.stdout.readline()
        if not ready_line.startswith("READY_"):
            try:
                out_rest, err_rest = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                out_rest, err_rest = proc.communicate()
                return 124, None, ready_line + out_rest, f"Timed out waiting for probe exit; {err_rest}"
            return proc.returncode or 1, None, ready_line + out_rest, err_rest

        mutate_fn(ready_line.strip())
        try:
            out_rest, err_rest = proc.communicate(input="GO\n", timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out_rest, err_rest = proc.communicate()
            return 124, None, ready_line.strip(), f"Timed out after GO after {timeout}s; {err_rest}"
        parsed: dict[str, Any] | None = None
        if proc.returncode == 0 and out_rest.strip():
            try:
                parsed = json.loads(out_rest.strip())
            except json.JSONDecodeError as exc:
                return proc.returncode, None, ready_line.strip(), f"Invalid JSON output: {exc}; {err_rest.strip()}"
        return proc.returncode, parsed, ready_line.strip(), err_rest.strip()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def run_pipe_vanish_probe(
    probe_bin: Path,
    vanish_dir: Path,
    mode: str,
    mutate_fn: Any,
    timeout: int = 60,
) -> tuple[int, dict[str, Any] | None, str, str]:
    return run_pipe_probe(
        [str(probe_bin), "g2-vanish", str(vanish_dir), mode],
        mutate_fn,
        timeout=timeout,
    )


# Darwin attribute bit constants (from <sys/attr.h>) used by G2 acceptance helpers.
ATTR_CMN_DEVID = 0x00000002
ATTR_CMN_FSID = 0x00000004
ATTR_CMN_OBJTYPE = 0x00000008
ATTR_CMN_CHGTIME = 0x00000800
ATTR_CMN_FLAGS = 0x00040000
ATTR_CMN_FILEID = 0x02000000
ATTR_CMN_ERROR = 0x20000000

ATTR_DIR_MOUNTSTATUS = 0x00000004

ATTR_FILE_LINKCOUNT = 0x00000001
ATTR_FILE_TOTALSIZE = 0x00000002
ATTR_FILE_ALLOCSIZE = 0x00000004
ATTR_FILE_DATALENGTH = 0x00000200
ATTR_FILE_DATAALLOCSIZE = 0x00000400
ATTR_FILE_RSRCLENGTH = 0x00001000
ATTR_FILE_RSRCALLOCSIZE = 0x00002000

ATTR_CMNEXT_PRIVATESIZE = 0x00000008
ATTR_CMNEXT_NOFIRMLINKPATH = 0x00000020
ATTR_CMNEXT_REALDEVID = 0x00000040
ATTR_CMNEXT_REALFSID = 0x00000080
ATTR_CMNEXT_CLONEID = 0x00000100
ATTR_CMNEXT_EXT_FLAGS = 0x00000200
ATTR_CMNEXT_CLONE_REFCNT = 0x00001000

EXFAT_KNOWN_NON_NATIVE_FILE_MASK = ATTR_FILE_RSRCLENGTH | ATTR_FILE_RSRCALLOCSIZE
KNOWN_XNU_PACK_INVAL_EXT_MASK = (
    ATTR_CMNEXT_PRIVATESIZE
    | ATTR_CMNEXT_REALDEVID
    | ATTR_CMNEXT_REALFSID
    | ATTR_CMNEXT_CLONEID
    | ATTR_CMNEXT_EXT_FLAGS
    | ATTR_CMNEXT_CLONE_REFCNT
)

_CMN_BIT_TO_FIELD = {
    ATTR_CMN_DEVID: "devid",
    ATTR_CMN_FSID: "fsid",
    ATTR_CMN_OBJTYPE: "objtype",
    ATTR_CMN_CHGTIME: "chgtime",
    ATTR_CMN_FLAGS: "flags",
    ATTR_CMN_FILEID: "fileid",
}
_DIR_BIT_TO_FIELD = {
    ATTR_DIR_MOUNTSTATUS: "mountstatus",
}
_FILE_BIT_TO_FIELD = {
    ATTR_FILE_LINKCOUNT: "linkcount",
    ATTR_FILE_TOTALSIZE: "totalsize",
    ATTR_FILE_ALLOCSIZE: "allocsize",
    ATTR_FILE_DATALENGTH: "datalength",
    ATTR_FILE_DATAALLOCSIZE: "dataallocsize",
    ATTR_FILE_RSRCLENGTH: "rsrclength",
    ATTR_FILE_RSRCALLOCSIZE: "rsrcallocsize",
}
_EXT_BIT_TO_FIELD = {
    ATTR_CMNEXT_PRIVATESIZE: "privatesize",
    ATTR_CMNEXT_NOFIRMLINKPATH: "nofirmlinkpath",
    ATTR_CMNEXT_REALDEVID: "realdevid",
    ATTR_CMNEXT_REALFSID: "realfsid",
    ATTR_CMNEXT_CLONEID: "cloneid",
    ATTR_CMNEXT_EXT_FLAGS: "ext_flags",
    ATTR_CMNEXT_CLONE_REFCNT: "clone_refcnt",
}


def parse_hex_mask(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        return int(raw, 16)
    return 0


def parse_fstatfs_fsid(fstatfs_info: dict[str, str]) -> tuple[int, int] | None:
    raw = fstatfs_info.get("f_fsid", "")
    m = re.search(r"\((-?\d+),(-?\d+)\)", raw)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def classify_populated_dir(
    actual_names: list[str],
    logical_manifest_names: set[str],
    *,
    allow_appledouble: bool,
) -> tuple[set[str], list[str], list[str]]:
    """Validate independently captured on-disk directory contents against logical manifest.

    Returns (expected_on_disk_names, appledouble_sidecars, failures).
    """
    failures: list[str] = []
    if len(actual_names) != len(set(actual_names)):
        failures.append("populated directory listing contained duplicate names")
    actual_set = set(actual_names)
    missing = sorted(logical_manifest_names - actual_set)
    if missing:
        failures.append(f"populated directory missing logical manifest entries: {missing}")

    extra = sorted(actual_set - logical_manifest_names)
    sidecars: list[str] = []
    unexpected_extra: list[str] = []
    for name in extra:
        if allow_appledouble and name.startswith("._") and name[2:] in logical_manifest_names:
            sidecars.append(name)
        else:
            unexpected_extra.append(name)
    if unexpected_extra:
        failures.append(f"populated directory contained unexpected extra entries: {unexpected_extra}")
    return actual_set, sidecars, failures


def evaluate_g2_bulk_sweep(
    bulk_sweep: list[dict[str, Any]],
    expected_on_disk_names: set[str],
    *,
    fs_key: str,
) -> tuple[list[str], list[str], dict[str, Any]]:
    """Validate G2 buffer-size sweep with monotone phase checks and multi-batch coverage."""
    failures: list[str] = []
    notes: list[str] = []
    einval_sizes: list[int] = []
    erange_sizes: list[int] = []
    ok_sizes: list[int] = []
    pre_erange_counts: dict[str, int] = {}
    multibatch_seen = False

    # Phase progression across ascending buffer sizes:
    #   0 = EINVAL (allowed only on hfsj strictly below ERANGE/OK)
    #   1 = ERANGE
    #   2 = OK
    phase = 0
    for row in sorted(bulk_sweep, key=lambda r: int(r["buf_size"])):
        sz = int(row["buf_size"])
        st = row.get("status")
        err = row.get("errno")
        if st == "errno" and err == errno_mod.EINVAL:
            if fs_key != "hfsj":
                failures.append(f"bulk_sweep buf={sz}: unexpected EINVAL on {fs_key}")
            elif phase > 0:
                failures.append(
                    f"bulk_sweep buf={sz}: non-monotone EINVAL after ERANGE/OK phase"
                )
            if int(row.get("entry_count", 0)) != 0:
                failures.append(
                    f"bulk_sweep buf={sz}: EINVAL row unexpectedly returned {row.get('entry_count')} entries"
                )
            einval_sizes.append(sz)
        elif st == "errno" and err == errno_mod.ERANGE:
            if phase > 1:
                failures.append(f"bulk_sweep buf={sz}: non-monotone ERANGE after OK phase")
            phase = max(phase, 1)
            erange_sizes.append(sz)
            ec = int(row.get("entry_count", 0))
            if ec > 0:
                pre_erange_counts[str(sz)] = ec
                pre_names = row.get("names", [])
                if (
                    len(pre_names) != len(set(pre_names))
                    or int(row.get("unique_names", 0)) != ec
                    or not set(pre_names).issubset(expected_on_disk_names)
                ):
                    failures.append(
                        f"bulk_sweep buf={sz}: pre-ERANGE names inconsistent with expected directory set"
                    )
        elif st == "ok":
            phase = 2
            ok_sizes.append(sz)
            if int(row.get("batches", 0)) > 1:
                multibatch_seen = True
            got_names = row.get("names", [])
            got_set = set(got_names)
            if (
                len(got_names) != len(got_set)
                or row.get("entry_count") != len(expected_on_disk_names)
                or row.get("unique_names") != len(expected_on_disk_names)
            ):
                failures.append(
                    f"bulk_sweep buf={sz}: count={row.get('entry_count')} "
                    f"unique={row.get('unique_names')} != expected {len(expected_on_disk_names)}"
                )
            elif got_set != expected_on_disk_names:
                failures.append(
                    f"bulk_sweep buf={sz}: name set mismatch "
                    f"missing={sorted(expected_on_disk_names - got_set)} "
                    f"extra={sorted(got_set - expected_on_disk_names)}"
                )
        else:
            failures.append(f"bulk_sweep buf={sz}: unexpected status={st} errno={err}")

    if fs_key == "hfsj":
        if not erange_sizes:
            failures.append(
                f"bulk_sweep: expected at least one ERANGE trial on hfsj, got einval={einval_sizes}"
            )
    else:
        if 16 not in erange_sizes or 24 not in erange_sizes:
            failures.append(
                f"bulk_sweep: expected ERANGE at 16/24 B, got erange_sizes={erange_sizes}"
            )
    if 65536 not in ok_sizes or 1048576 not in ok_sizes:
        failures.append(f"bulk_sweep: expected ok at 64 KiB and 1 MiB, got ok_sizes={ok_sizes}")
    if not multibatch_seen:
        failures.append("bulk_sweep: no buffer size exercised multi-batch (>1) enumeration")

    summary = {
        "einval_sizes": einval_sizes,
        "erange_sizes": erange_sizes,
        "ok_sizes": ok_sizes,
        "multibatch_seen": multibatch_seen,
        "pre_erange_counts": pre_erange_counts,
    }
    if einval_sizes:
        notes.append(f"hfsj empirical small-buffer EINVAL sizes: {einval_sizes}")
    return failures, notes, summary


def evaluate_g2_pack_inval_pair(
    mask_name: str,
    cls: str,
    default_rep: dict[str, Any] | None,
    pack_inval_rep: dict[str, Any],
    *,
    fs_key: str,
    vol_caps: dict[str, Any] | None,
    expected_fsid_pair: tuple[int, int] | None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Compare default vs. FSOPT_PACK_INVAL_ATTRS bulk representative records.

    Strictly enforces full equality on APFS. On HFS+J and ExFAT, restricts
    permitted mask flips strictly to substantiated XNU/FSKit anomalies while
    failing on any common/dir/supported-field discrepancy or garbage value.
    """
    failures: list[str] = []
    anomalies: list[dict[str, Any]] = []

    if fs_key == "apfs":
        if pack_inval_rep.get("default_vs_pack_inval_match") is not True:
            failures.append(f"mask {mask_name} ({cls}): default vs pack_inval decoded mismatch")
        return failures, anomalies

    if default_rep is None or default_rep.get("status") != "ok":
        failures.append(f"mask {mask_name} ({cls}): missing default representative for pack_inval comparison")
        return failures, anomalies

    def_ret = default_rep.get("bulk_ret") or {}
    inv_ret = pack_inval_rep.get("bulk_ret") or {}
    def_vals = default_rep.get("bulk_vals") or {}
    inv_vals = pack_inval_rep.get("bulk_vals") or {}

    def_cmn = parse_hex_mask(def_ret.get("cmn", 0))
    inv_cmn = parse_hex_mask(inv_ret.get("cmn", 0))
    def_vol = parse_hex_mask(def_ret.get("vol", 0))
    inv_vol = parse_hex_mask(inv_ret.get("vol", 0))
    def_dir = parse_hex_mask(def_ret.get("dir", 0))
    inv_dir = parse_hex_mask(inv_ret.get("dir", 0))
    def_file = parse_hex_mask(def_ret.get("file", 0))
    inv_file = parse_hex_mask(inv_ret.get("file", 0))
    def_ext = parse_hex_mask(def_ret.get("ext", 0))
    inv_ext = parse_hex_mask(inv_ret.get("ext", 0))

    if (def_cmn & ~ATTR_CMN_ERROR) != (inv_cmn & ~ATTR_CMN_ERROR):
        failures.append(
            f"mask {mask_name} ({cls}): commonattr mask mismatch default=0x{def_cmn:08x} "
            f"pack_inval=0x{inv_cmn:08x}"
        )
    if (def_vals.get("entry_error") or 0) != (inv_vals.get("entry_error") or 0):
        failures.append(
            f"mask {mask_name} ({cls}): entry_error mismatch "
            f"default={def_vals.get('entry_error')!r} pack_inval={inv_vals.get('entry_error')!r}"
        )
    if def_vol != inv_vol or def_dir != inv_dir:
        failures.append(
            f"mask {mask_name} ({cls}): vol/dir mask mismatch default=(0x{def_vol:08x},0x{def_dir:08x}) "
            f"pack_inval=(0x{inv_vol:08x},0x{inv_dir:08x})"
        )
    if (def_file & ~inv_file) != 0 or (def_ext & ~inv_ext) != 0:
        failures.append(
            f"mask {mask_name} ({cls}): attribute bit returned in default dropped in pack_inval "
            f"(file=0x{def_file & ~inv_file:08x}, ext=0x{def_ext & ~inv_ext:08x})"
        )

    # Every attribute returned in default must decode to the exact same value in pack_inval.
    is_hardlinked = (def_vals.get("linkcount") or 1) > 1 or (inv_vals.get("linkcount") or 1) > 1
    for mask_bits, field_map in (
        (def_cmn, _CMN_BIT_TO_FIELD),
        (def_dir, _DIR_BIT_TO_FIELD),
        (def_file, _FILE_BIT_TO_FIELD),
        (def_ext, _EXT_BIT_TO_FIELD),
    ):
        for bit, fname in field_map.items():
            if (mask_bits & bit) == 0:
                continue
            dv = def_vals.get(fname)
            iv = inv_vals.get(fname)
            if fname == "nofirmlinkpath" and is_hardlinked:
                if bool(dv) != bool(iv):
                    failures.append(
                        f"mask {mask_name} ({cls}): default-returned {fname} presence mismatch"
                    )
            elif dv != iv:
                failures.append(
                    f"mask {mask_name} ({cls}): default-returned {fname} value mismatch "
                    f"default={dv!r} pack_inval={iv!r}"
                )

    # Check added fileattr bits (substantiated only for ExFAT non-native resource-fork bits == 0).
    added_file = inv_file & ~def_file
    if added_file != 0:
        native_file = parse_hex_mask(((vol_caps or {}).get("nativeattr") or {}).get("file", 0))
        if (
            fs_key != "exfat"
            or (added_file & ~EXFAT_KNOWN_NON_NATIVE_FILE_MASK) != 0
            or (added_file & native_file) != 0
        ):
            failures.append(
                f"mask {mask_name} ({cls}): unexpected fileattr bits added in pack_inval "
                f"added=0x{added_file:08x} native=0x{native_file:08x}"
            )
        else:
            for bit, fname in _FILE_BIT_TO_FIELD.items():
                if (added_file & bit) == 0:
                    continue
                iv = inv_vals.get(fname)
                if iv != 0:
                    failures.append(
                        f"mask {mask_name} ({cls}): ExFAT pack_inval non-native {fname} "
                        f"expected 0, got {iv!r}"
                    )
                else:
                    anomalies.append(
                        {
                            "mask": mask_name,
                            "class": cls,
                            "group": "file",
                            "field": fname,
                            "bit": f"0x{bit:08x}",
                            "pack_inval_value": iv,
                        }
                    )

    # Check added forkattr (ATTR_CMNEXT_*) bits (substantiated XNU vfs_attr_pack_internal bug).
    added_ext = inv_ext & ~def_ext
    if added_ext != 0:
        if (added_ext & ~KNOWN_XNU_PACK_INVAL_EXT_MASK) != 0:
            failures.append(
                f"mask {mask_name} ({cls}): unexpected ext bits added in pack_inval "
                f"added=0x{added_ext:08x}"
            )
        else:
            for bit, fname in _EXT_BIT_TO_FIELD.items():
                if (added_ext & bit) == 0:
                    continue
                iv = inv_vals.get(fname)
                if bit == ATTR_CMNEXT_REALDEVID:
                    allowed = {0}
                    if expected_fsid_pair is not None:
                        allowed.add(expected_fsid_pair[0])
                    if iv not in allowed:
                        failures.append(
                            f"mask {mask_name} ({cls}): pack_inval {fname} value {iv!r} "
                            f"not in allowed {sorted(allowed)}"
                        )
                        continue
                elif bit == ATTR_CMNEXT_REALFSID:
                    allowed_fsids = [[0, 0]]
                    if expected_fsid_pair is not None:
                        allowed_fsids.append([expected_fsid_pair[0], expected_fsid_pair[1]])
                    if iv not in allowed_fsids:
                        failures.append(
                            f"mask {mask_name} ({cls}): pack_inval {fname} value {iv!r} "
                            f"not in allowed {allowed_fsids}"
                        )
                        continue
                elif iv != 0:
                    failures.append(
                        f"mask {mask_name} ({cls}): pack_inval unsupported {fname} "
                        f"expected 0, got {iv!r}"
                    )
                    continue
                anomalies.append(
                    {
                        "mask": mask_name,
                        "class": cls,
                        "group": "ext",
                        "field": fname,
                        "bit": f"0x{bit:08x}",
                        "pack_inval_value": iv,
                    }
                )

    return failures, anomalies


def evaluate_g2_entries_identity(
    entries: list[dict[str, Any]],
    manifest: dict[str, dict[str, Any]],
    expected_on_disk_names: set[str],
    appledouble_sidecars: list[str],
    *,
    fs_key: str,
    vol_caps: dict[str, Any] | None,
    has_hardlinks: bool,
) -> tuple[list[str], list[str], list[dict[str, Any]], int]:
    """Validate 3-API entry set, metadata, and fileid/st_ino identity invariants."""
    failures: list[str] = []
    notes: list[str] = []
    ephemeral_zero_byte_fileids: list[dict[str, Any]] = []
    seen_names: list[str] = []
    by_name: dict[str, dict[str, Any]] = {}
    objtype_map = {1: "reg", 2: "dir", 5: "lnk"}
    alloc_diffs = 0

    for ent in entries:
        nm = ent["name"]
        seen_names.append(nm)
        by_name[nm] = ent

    if len(seen_names) != len(set(seen_names)):
        failures.append("3-API bulk entries contained duplicate names")
    if set(seen_names) != expected_on_disk_names:
        failures.append(
            f"3-API entry set mismatch: missing={sorted(expected_on_disk_names - set(seen_names))} "
            f"extra={sorted(set(seen_names) - expected_on_disk_names)}"
        )

    pid_state = (vol_caps or {}).get("persistent_object_ids_state", "unknown")
    persistent_ids_supported = pid_state == "valid_supported"

    stable_fileids: set[int] = set()
    expected_stable_entries = 0
    non_apfs_single_diffs = 0

    for nm, exp in manifest.items():
        ent = by_name.get(nm)
        if ent is None:
            continue
        b = ent["bulk"]
        f = ent["fstatat"]
        if f.get("errno") != 0:
            failures.append(f"entry {nm}: fstatat errno={f.get('errno')}")
            continue
        if ent["single_status"] != "ok":
            failures.append(f"entry {nm}: single_status={ent['single_status']} errno={ent['single_errno']}")
        if not ent["bulk_single_match"]:
            if fs_key == "apfs":
                failures.append(f"entry {nm}: bulk vs single decoded mismatch on APFS")
            else:
                non_apfs_single_diffs += 1

        got_bulk_type = objtype_map.get(b.get("objtype"))
        if got_bulk_type != exp["type"] or f.get("type") != exp["type"]:
            failures.append(
                f"entry {nm}: type mismatch manifest={exp['type']} bulk={got_bulk_type} "
                f"fstatat={f.get('type')}"
            )

        bulk_fid = b.get("fileid")
        stat_ino = f.get("st_ino")
        is_exfat_zero_byte_reg = (
            fs_key == "exfat"
            and not persistent_ids_supported
            and exp["type"] == "reg"
            and exp["size"] == 0
        )

        if bulk_fid is None or bulk_fid == 0:
            failures.append(f"entry {nm}: fileid missing or zero ({bulk_fid})")
        elif stat_ino is None or stat_ino == 0:
            failures.append(f"entry {nm}: fstatat st_ino missing or zero ({stat_ino})")
        elif is_exfat_zero_byte_reg:
            if bulk_fid != stat_ino:
                ephemeral_zero_byte_fileids.append(
                    {"name": nm, "bulk_fileid": bulk_fid, "fstatat_st_ino": stat_ino}
                )
        else:
            expected_stable_entries += 1
            if bulk_fid != stat_ino:
                failures.append(f"entry {nm}: fileid {bulk_fid} != st_ino {stat_ino}")
            else:
                stable_fileids.add(int(bulk_fid))

        if exp["type"] == "reg":
            if b.get("totalsize") != exp["size"] or f.get("st_size") != exp["size"]:
                failures.append(
                    f"entry {nm}: size mismatch manifest={exp['size']} bulk={b.get('totalsize')} "
                    f"fstatat={f.get('st_size')}"
                )
            if b.get("linkcount") is not None and b.get("linkcount") != f.get("st_nlink"):
                failures.append(
                    f"entry {nm}: linkcount {b.get('linkcount')} != st_nlink {f.get('st_nlink')}"
                )
            if b.get("allocsize") is not None and b.get("allocsize") != f.get("st_blocks_bytes"):
                alloc_diffs += 1
        elif exp["type"] == "dir":
            if b.get("ret", {}).get("file") != "0x00000000":
                failures.append(f"dir {nm}: unexpected fileattr returned mask {b.get('ret', {}).get('file')}")

    # Validate any OS-generated AppleDouble sidecars (must be non-empty regular files with stable IDs).
    for sc in appledouble_sidecars:
        ent = by_name.get(sc)
        if ent is None:
            continue
        b = ent["bulk"]
        f = ent["fstatat"]
        if f.get("errno") != 0:
            failures.append(f"sidecar {sc}: fstatat errno={f.get('errno')}")
            continue
        if ent["single_status"] != "ok":
            failures.append(f"sidecar {sc}: single_status={ent['single_status']} errno={ent['single_errno']}")
        if b.get("objtype") != 1 or f.get("type") != "reg" or (b.get("totalsize") or 0) <= 0:
            failures.append(
                f"sidecar {sc}: expected non-empty regular file, got objtype={b.get('objtype')} "
                f"fstatat_type={f.get('type')} totalsize={b.get('totalsize')}"
            )
        bulk_fid = b.get("fileid")
        stat_ino = f.get("st_ino")
        expected_stable_entries += 1
        if bulk_fid is None or bulk_fid == 0 or stat_ino is None or stat_ino == 0:
            failures.append(f"sidecar {sc}: missing/zero fileid={bulk_fid} st_ino={stat_ino}")
        elif bulk_fid != stat_ino:
            failures.append(f"sidecar {sc}: fileid {bulk_fid} != st_ino {stat_ino}")
        else:
            stable_fileids.add(int(bulk_fid))

    expected_distinct_stable_ids = expected_stable_entries - (1 if has_hardlinks else 0)
    if len(stable_fileids) != expected_distinct_stable_ids:
        failures.append(
            f"distinct stable fileid count {len(stable_fileids)} != expected {expected_distinct_stable_ids}"
        )
    if non_apfs_single_diffs:
        notes.append(f"non-APFS 3-API bulk_single_match=False count: {non_apfs_single_diffs}")
    if ephemeral_zero_byte_fileids:
        notes.append(
            f"ExFAT ephemeral 0-byte fileid drift count: {len(ephemeral_zero_byte_fileids)} "
            f"(persistent_object_ids_state={pid_state})"
        )

    if has_hardlinks and "hl_a.bin" in by_name and "hl_b.bin" in by_name:
        id_a = by_name["hl_a.bin"]["bulk"].get("fileid")
        id_b = by_name["hl_b.bin"]["bulk"].get("fileid")
        lc_a = by_name["hl_a.bin"]["bulk"].get("linkcount")
        if id_a != id_b or lc_a != 2:
            failures.append(f"hardlink check failed: id_a={id_a} id_b={id_b} linkcount={lc_a}")

    return failures, notes, ephemeral_zero_byte_fileids, alloc_diffs


def run_g2_fs_experiment(
    ctx: FixtureContext,
    probe_bin: Path,
    *,
    fs_key: str,
    fs_type: str,
    expected_fstype: str,
    volname: str,
    owners: bool,
) -> ExperimentResult:
    exp_name = f"G2_{fs_key}"
    try:
        vol = ctx.create_volume(
            name=f"g2_{fs_key}",
            fs_type=fs_type,
            expected_fstype=expected_fstype,
            size="128m",
            volname=volname,
            owners=owners,
        )
    except RuntimeError as exc:
        if fs_key != "apfs" and "hdiutil create" in str(exc):
            return ExperimentResult(
                gate="G2",
                experiment=exp_name,
                verdict="INCONCLUSIVE",
                summary=f"Host could not create disposable {fs_type} image: {exc}",
            )
        raise

    mnt = vol.mountpoint
    vol.verify_still_mounted()

    manifest_dir = mnt / "manifest_dir"
    vanish_dir = mnt / "vanish_dir"
    manifest_dir.mkdir(mode=0o755)
    vanish_dir.mkdir(mode=0o755)

    # Independent manifest oracle: name -> {"type": "reg"|"dir"|"lnk", "size": int|None, ...}
    manifest: dict[str, dict[str, Any]] = {}
    chmod_restore: list[tuple[Path, int]] = []

    try:
        # 1. 24 regular files with varied sizes and name lengths (1 B up to 180 B)
        sizes = [0, 1, 17, 4096, 16384, 65536]
        reg_specs: list[tuple[str, int]] = [("a", 0), ("long_" + ("x" * 175), 4096)]
        for i in range(22):
            reg_specs.append((f"reg_{i:02d}.bin", sizes[i % len(sizes)]))

        for idx, (rname, rsize) in enumerate(reg_specs):
            rpath = manifest_dir / rname
            with open(rpath, "wb") as fh:
                if rsize > 0:
                    fh.write(bytes(((idx + j) & 0xFF) for j in range(rsize)))
                fh.flush()
                os.fsync(fh.fileno())
            manifest[rname] = {"type": "reg", "size": rsize}

        # 2. Subdirectories
        (manifest_dir / "sub_empty").mkdir(mode=0o755)
        manifest["sub_empty"] = {"type": "dir", "size": None}

        sub_pop = manifest_dir / "sub_pop"
        sub_pop.mkdir(mode=0o755)
        for i in range(2):
            with open(sub_pop / f"nested_{i}.bin", "wb") as fh:
                fh.write(b"nested")
                fh.flush()
                os.fsync(fh.fileno())
        manifest["sub_pop"] = {"type": "dir", "size": None}

        # 3. Symlinks (regular target, dir target, dangling target)
        symlink_supported = True
        symlink_error: str | None = None
        for sname, starget in (
            ("sym_reg", "a"),
            ("sym_dir", "sub_pop"),
            ("sym_dangling", "does_not_exist"),
        ):
            try:
                os.symlink(starget, manifest_dir / sname)
                manifest[sname] = {"type": "lnk", "size": len(starget.encode("utf-8"))}
            except OSError as exc:
                symlink_supported = False
                symlink_error = str(exc)
                break

        # 4. POSIX-only fixtures (hard links + chmod 000 denied dir & file)
        has_hardlinks = False
        has_denied = False
        if owners:
            hl_a = manifest_dir / "hl_a.bin"
            hl_b = manifest_dir / "hl_b.bin"
            with open(hl_a, "wb") as fh:
                fh.write(b"hardlink_payload" * 64)
                fh.flush()
                os.fsync(fh.fileno())
            os.link(hl_a, hl_b)
            hl_size = 16 * 64
            manifest["hl_a.bin"] = {"type": "reg", "size": hl_size, "hardlink_peer": "hl_b.bin"}
            manifest["hl_b.bin"] = {"type": "reg", "size": hl_size, "hardlink_peer": "hl_a.bin"}
            has_hardlinks = True

            sub_denied = manifest_dir / "sub_denied"
            sub_denied.mkdir(mode=0o755)
            with open(sub_denied / "hidden.bin", "wb") as fh:
                fh.write(b"secret")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(sub_denied, 0o000)
            chmod_restore.append((sub_denied, 0o700))
            manifest["sub_denied"] = {"type": "dir", "size": None}

            file_denied = manifest_dir / "file_denied.bin"
            with open(file_denied, "wb") as fh:
                fh.write(b"denied_file")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(file_denied, 0o000)
            chmod_restore.append((file_denied, 0o600))
            manifest["file_denied.bin"] = {"type": "reg", "size": 11}
            has_denied = True

        # 5. Separate vanish_dir (12 files) for deterministic vanished-entry probes
        vanish_names = [f"v_{i:02d}.bin" for i in range(12)]
        for vname in vanish_names:
            with open(vanish_dir / vname, "wb") as fh:
                fh.write(b"vanish")
                fh.flush()
                os.fsync(fh.fileno())

        vol.verify_still_mounted()

        # Independently capture the actual populated directory contents (including any
        # OS-generated AppleDouble ._* sidecars on ExFAT) before invoking the C++ probe.
        populated_dir_names = sorted(os.listdir(manifest_dir))

        # Run g2-sweep on immutable manifest_dir
        sweep_cmd = [str(probe_bin), "g2-sweep", str(manifest_dir)]
        if has_denied:
            sweep_cmd.extend(["sub_denied", "sub_denied/hidden.bin"])
        rc_sweep, out_sweep, err_sweep = run_cmd(sweep_cmd)
        if rc_sweep != 0 or not out_sweep.strip():
            return ExperimentResult(
                gate="G2",
                experiment=exp_name,
                verdict="ERROR",
                summary=f"g2-sweep failed on {fs_type} (exit {rc_sweep})",
                observations={"stderr": err_sweep.strip(), "stdout": out_sweep.strip()[:1000]},
            )
        try:
            sweep_data = json.loads(out_sweep)
        except json.JSONDecodeError as exc:
            return ExperimentResult(
                gate="G2",
                experiment=exp_name,
                verdict="ERROR",
                summary=f"g2-sweep emitted invalid JSON on {fs_type}: {exc}",
                observations={"stderr": err_sweep.strip(), "stdout": out_sweep.strip()[:1000]},
            )

        # Run g2-vanish after-bulk: unlink v_05.bin after bulk, before getattrlistat/fstatat
        vanish_target_1 = "v_05.bin"

        def _unlink_after_bulk(_ready: str) -> None:
            vol.verify_still_mounted()
            (vanish_dir / vanish_target_1).unlink()

        rc_v1, v1_data, v1_ready, v1_err = run_pipe_vanish_probe(
            probe_bin, vanish_dir, "after-bulk", _unlink_after_bulk
        )

        # Recreate v_05.bin and run g2-vanish after-batch1 (mid-enumeration unlink)
        with open(vanish_dir / vanish_target_1, "wb") as fh:
            fh.write(b"vanish")
            fh.flush()
            os.fsync(fh.fileno())

        vanish_target_2_holder: list[str] = []
        vanish_unseen_available: list[bool] = []

        def _unlink_after_batch1(ready: str) -> None:
            vol.verify_still_mounted()
            kv = parse_kv_tokens(ready)
            seen = set(kv.get("names", "").split(",")) if kv.get("names") else set()
            unseen = [n for n in vanish_names if n not in seen]
            vanish_unseen_available.append(bool(unseen))
            if unseen:
                chosen = unseen[0]
                vanish_target_2_holder.append(chosen)
                (vanish_dir / chosen).unlink()

        rc_v2, v2_data, v2_ready, v2_err = run_pipe_vanish_probe(
            probe_bin, vanish_dir, "after-batch1", _unlink_after_batch1
        )
    finally:
        for p, mode_bits in reversed(chmod_restore):
            try:
                if p.exists():
                    os.chmod(p, mode_bits)
            except OSError:
                pass

    # Evaluate against independent manifest oracle + captured on-disk directory contents
    failures: list[str] = []
    notes: list[str] = []
    logical_manifest_names = set(manifest.keys())
    expected_on_disk_names, appledouble_sidecars, pop_failures = classify_populated_dir(
        populated_dir_names,
        logical_manifest_names,
        allow_appledouble=(fs_key == "exfat"),
    )
    failures.extend(pop_failures)
    if appledouble_sidecars:
        notes.append(f"captured {len(appledouble_sidecars)} AppleDouble ._* sidecar(s) on {fs_type}")

    vol_caps = sweep_data.get("vol_caps")
    if not isinstance(vol_caps, dict) or vol_caps.get("status") != "ok":
        failures.append(f"vol_caps query failed or returned non-ok status: {vol_caps}")
    expected_fsid_pair = parse_fstatfs_fsid(vol.fstatfs_info)

    # A. Buffer-size sweep validation
    bulk_sweep = sweep_data.get("bulk_sweep", [])
    bulk_failures, bulk_notes, bulk_summary = evaluate_g2_bulk_sweep(
        bulk_sweep, expected_on_disk_names, fs_key=fs_key
    )
    failures.extend(bulk_failures)
    notes.extend(bulk_notes)
    erange_sizes = bulk_summary["erange_sizes"]
    ok_sizes = bulk_summary["ok_sizes"]

    single_sweep = sweep_data.get("single_sweep", [])
    single_trunc_sizes: list[int] = []
    single_ok_sizes: list[int] = []
    reported_req_sizes: set[int] = set()
    for r in single_sweep:
        sz = r["buf_size"]
        st = r["status"]
        if st == "insufficient_buffer":
            single_trunc_sizes.append(sz)
            req_sz = r.get("required_size", 0)
            if req_sz <= sz:
                failures.append(
                    f"single_sweep buf={sz}: insufficient_buffer required_size={req_sz} <= buf_size"
                )
            else:
                reported_req_sizes.add(req_sz)
        elif st == "ok":
            single_ok_sizes.append(sz)
        else:
            failures.append(
                f"single_sweep buf={sz}: unexpected status={st} errno={r.get('errno')}"
            )
    if not single_trunc_sizes:
        failures.append("single_sweep: expected insufficient_buffer on small buffers")
    if len(reported_req_sizes) > 1:
        failures.append(f"single_sweep: inconsistent required_size across trials: {sorted(reported_req_sizes)}")
    elif len(reported_req_sizes) == 1:
        req_threshold = next(iter(reported_req_sizes))
        for r in single_sweep:
            if r["buf_size"] >= req_threshold and r["status"] != "ok":
                failures.append(
                    f"single_sweep buf={r['buf_size']} >= required_size={req_threshold} "
                    f"did not return ok (got {r['status']})"
                )
    if 65536 not in single_ok_sizes or 1048576 not in single_ok_sizes:
        failures.append(f"single_sweep: expected ok at 64 KiB and 1 MiB, got {single_ok_sizes}")

    # B. Individual & combined mask sweep validation
    mask_sweep = sweep_data.get("mask_sweep", [])
    mask_mismatches: list[str] = []
    known_pack_inval_anomalies: list[dict[str, Any]] = []
    default_rows_by_mask: dict[str, dict[str, Any]] = {
        row["mask"]: row for row in mask_sweep if row.get("layout") == "default"
    }
    for row in mask_sweep:
        if row["bulk_status"] != "ok":
            failures.append(
                f"mask {row['mask']} ({row['layout']}): bulk_status={row['bulk_status']} "
                f"errno={row['bulk_errno']}"
            )
            continue
        if (
            row["bulk_entries"] != len(expected_on_disk_names)
            or row.get("unique_names") != len(expected_on_disk_names)
        ):
            failures.append(
                f"mask {row['mask']} ({row['layout']}): bulk_entries={row['bulk_entries']} "
                f"unique_names={row.get('unique_names')} != {len(expected_on_disk_names)}"
            )
        default_row = default_rows_by_mask.get(row["mask"])
        for cls in ("reg", "dir", "lnk"):
            rep = row.get(cls)
            if rep is None:
                continue
            if rep.get("status") != "ok":
                failures.append(
                    f"mask {row['mask']} ({row['layout']}) {cls}: single status={rep.get('status')} "
                    f"errno={rep.get('errno')}"
                )
            else:
                if rep.get("match") is not True:
                    mask_mismatches.append(
                        f"{row['mask']}({row['layout']},{cls}): bulk_ret={rep.get('bulk_ret')} "
                        f"single_ret={rep.get('single_ret')}"
                    )
                if row["layout"] == "pack_inval":
                    pi_failures, pi_anomalies = evaluate_g2_pack_inval_pair(
                        row["mask"],
                        cls,
                        default_row.get(cls) if default_row else None,
                        rep,
                        fs_key=fs_key,
                        vol_caps=vol_caps,
                        expected_fsid_pair=expected_fsid_pair,
                    )
                    failures.extend(pi_failures)
                    known_pack_inval_anomalies.extend(pi_anomalies)

    if mask_mismatches:
        notes.append(f"mask bulk-vs-single differences ({len(mask_mismatches)}): {mask_mismatches[:5]}")
        if fs_key == "apfs":
            failures.append(f"APFS mask bulk-vs-single mismatches: {mask_mismatches[:5]}")
    if known_pack_inval_anomalies:
        notes.append(
            f"recorded {len(known_pack_inval_anomalies)} known XNU/FSKit pack_inval anomaly instance(s)"
        )

    # Verify paired real-identity control masks return real mount identity in default layout.
    if expected_fsid_pair is not None:
        rfsid_row = default_rows_by_mask.get("ext_realfsid_with_cmn_fsid")
        if rfsid_row and rfsid_row.get("reg") and rfsid_row["reg"].get("status") == "ok":
            got_rfsid = (rfsid_row["reg"].get("bulk_vals") or {}).get("realfsid")
            if got_rfsid != [expected_fsid_pair[0], expected_fsid_pair[1]]:
                failures.append(
                    f"ext_realfsid_with_cmn_fsid (default, reg): expected realfsid="
                    f"{list(expected_fsid_pair)}, got {got_rfsid!r}"
                )
        rdev_row = default_rows_by_mask.get("ext_realdevid_with_cmn_devid")
        if rdev_row and rdev_row.get("reg") and rdev_row["reg"].get("status") == "ok":
            got_rdev = (rdev_row["reg"].get("bulk_vals") or {}).get("realdevid")
            if got_rdev != expected_fsid_pair[0]:
                failures.append(
                    f"ext_realdevid_with_cmn_devid (default, reg): expected realdevid="
                    f"{expected_fsid_pair[0]}, got {got_rdev!r}"
                )

    # C. 3-API comparison against independent manifest + captured on-disk directory
    entries = sweep_data.get("entries", [])
    ent_failures, ent_notes, ephemeral_zero_byte_fileids, alloc_diffs = evaluate_g2_entries_identity(
        entries,
        manifest,
        expected_on_disk_names,
        appledouble_sidecars,
        fs_key=fs_key,
        vol_caps=vol_caps,
        has_hardlinks=has_hardlinks,
    )
    failures.extend(ent_failures)
    notes.extend(ent_notes)

    reopen_stable = sweep_data.get("reopen_id_stable")
    reopen_nonempty_stable = sweep_data.get("reopen_nonempty_id_stable")
    pid_state = (vol_caps or {}).get("persistent_object_ids_state", "unknown")
    if pid_state == "valid_supported":
        if reopen_stable is not True:
            failures.append(f"reopen_id_stable={reopen_stable} on {fs_type}")
    else:
        if reopen_nonempty_stable is not True:
            failures.append(
                f"reopen_nonempty_id_stable={reopen_nonempty_stable} on {fs_type} "
                f"(persistent_object_ids_state={pid_state})"
            )

    # D. Denied entry validation (APFS & HFS+J)
    denied = sweep_data.get("denied")
    if has_denied:
        if (
            not isinstance(denied, dict)
            or denied.get("openat_errno") != errno_mod.EACCES
            or denied.get("getattrlistat_errno") != errno_mod.EACCES
            or denied.get("fstatat_errno") != errno_mod.EACCES
        ):
            failures.append(f"denied check expected EACCES on all 3 APIs, got {denied}")

    # E. Vanished entry validation
    if rc_v1 != 0 or v1_data is None:
        failures.append(f"g2-vanish after-bulk failed (rc={rc_v1}): {v1_err}")
    else:
        v1_by_name = {e["name"]: e for e in v1_data.get("entries", [])}
        vt = v1_by_name.get(vanish_target_1)
        if not vt or vt.get("single_errno") != errno_mod.ENOENT or vt.get("fstatat_errno") != errno_mod.ENOENT:
            failures.append(f"g2-vanish after-bulk target {vanish_target_1} expected ENOENT, got {vt}")
        for surv in vanish_names:
            if surv == vanish_target_1:
                continue
            se = v1_by_name.get(surv)
            if (
                not se
                or se.get("single_status") != "ok"
                or se.get("single_errno") != 0
                or se.get("fstatat_errno") != 0
            ):
                failures.append(f"g2-vanish after-bulk survivor {surv} failed: {se}")

    v2_target = vanish_target_2_holder[0] if vanish_target_2_holder else None
    if rc_v2 != 0 or v2_data is None:
        failures.append(f"g2-vanish after-batch1 failed (rc={rc_v2}): {v2_err}")
    else:
        if not vanish_unseen_available or not vanish_unseen_available[0]:
            failures.append("g2-vanish after-batch1: no unseen entry remained after batch 1")
        if v2_data.get("batches", 0) <= 1:
            failures.append(f"g2-vanish after-batch1: expected >1 batches, got {v2_data.get('batches')}")
        v2_entries = v2_data.get("entries", [])
        v2_names = [e["name"] for e in v2_entries]
        if len(v2_names) != len(set(v2_names)):
            failures.append("g2-vanish after-batch1 produced duplicate names")
        expected_survivors = set(vanish_names) - ({v2_target} if v2_target else set())
        missing_surv = expected_survivors - set(v2_names)
        if missing_surv:
            failures.append(f"g2-vanish after-batch1 lost surviving entries: {sorted(missing_surv)}")
        for e in v2_entries:
            if e["name"] in expected_survivors and e.get("entry_error") not in (None, 0):
                failures.append(f"g2-vanish after-batch1 survivor {e['name']} had entry_error={e.get('entry_error')}")
        notes.append(
            f"vanish after-batch1: target={v2_target} observed_in_bulk={v2_target in set(v2_names)} "
            f"batches={v2_data.get('batches')} total_entries={len(v2_names)}"
        )

    notes.append(
        f"fs={fs_type} manifest_entries={len(manifest)} symlink_supported={symlink_supported} "
        f"erange_sizes={erange_sizes} ok_sizes_count={len(ok_sizes)} "
        f"single_trunc_count={len(single_trunc_sizes)} mask_trials={len(mask_sweep)} "
        f"reopen_id_stable={reopen_stable} alloc_vs_blocks_diffs={alloc_diffs}"
    )

    observations = {
        "fs_type": fs_type,
        "mount_line": vol.mount_line,
        "fstatfs": vol.fstatfs_info,
        "manifest_count": len(manifest),
        "populated_dir_count": len(expected_on_disk_names),
        "appledouble_sidecars": appledouble_sidecars,
        "symlink_supported": symlink_supported,
        "symlink_error": symlink_error,
        "vol_caps": vol_caps,
        "rep_names": sweep_data.get("rep_names"),
        "bulk_sweep_summary": bulk_summary,
        "bulk_sweep": bulk_sweep,
        "single_sweep": single_sweep,
        "mask_sweep": mask_sweep,
        "known_xnu_pack_inval_anomalies": known_pack_inval_anomalies,
        "ephemeral_zero_byte_fileids": ephemeral_zero_byte_fileids,
        "reopen_id_stable": reopen_stable,
        "reopen_nonempty_id_stable": reopen_nonempty_stable,
        "denied": denied,
        "vanish_after_bulk": {"ready": v1_ready, "target": vanish_target_1, "data": v1_data},
        "vanish_after_batch1": {"ready": v2_ready, "target": v2_target, "data": v2_data},
        "entries": entries,
    }

    if failures:
        return ExperimentResult(
            gate="G2",
            experiment=exp_name,
            verdict="FAIL",
            summary=f"{fs_type} G2 validation failed ({len(failures)} failure(s))",
            observations=observations,
            details=failures + notes,
        )

    return ExperimentResult(
        gate="G2",
        experiment=exp_name,
        verdict="PASS",
        summary=(
            f"{fs_type} G2 sweep, mask matrix ({len(mask_sweep)} trials), 3-API manifest "
            f"({len(manifest)} entries), and vanish probes passed"
        ),
        observations=observations,
        details=notes,
    )


def run_g5_host_ext_experiment(probe_bin: Path) -> ExperimentResult:
    rc, out, err = run_cmd([str(probe_bin), "g5-host-ext"])
    if rc != 0 or not out.strip():
        return ExperimentResult(
            gate="G5",
            experiment="G5.A_host_firmlinks",
            verdict="ERROR",
            summary=f"g5-host-ext failed (exit {rc})",
            observations={"stderr": err.strip(), "stdout": out.strip()[:1000]},
        )

    data = json.loads(out)
    ids = {row["path"]: row for row in data.get("identities", [])}
    pb = {(row["parent"], row["entry"]): row for row in data.get("parent_bulk", [])}

    failures: list[str] = []
    notes: list[str] = []

    root = ids.get("/")
    data_vol = ids.get("/System/Volumes/Data")
    apps = ids.get("/Applications")
    users = ids.get("/Users")
    data_users = ids.get("/System/Volumes/Data/Users")

    if not (root and data_vol and apps and users and data_users):
        failures.append("Missing one or more expected host identity paths")
    else:
        for label, row in (
            ("/", root),
            ("/System/Volumes/Data", data_vol),
            ("/Applications", apps),
            ("/Users", users),
            ("/System/Volumes/Data/Users", data_users),
        ):
            if "error" in row:
                failures.append(f"query_single({label!r}) failed: {row.get('error')}")
            if row.get("lstat_errno") != 0:
                failures.append(f"lstat({label!r}) failed: errno={row.get('lstat_errno')}")
            for field_name in ("realdevid", "realfsid", "fileid"):
                if row.get(field_name) is None:
                    failures.append(f"query_single({label!r}) omitted {field_name}")

        if not failures:
            if root["realdevid"] == data_vol["realdevid"]:
                failures.append("/ and /System/Volumes/Data share identical realdevid")
            if root["realfsid"] == data_vol["realfsid"]:
                failures.append("/ and /System/Volumes/Data share identical realfsid")
            if (
                users["realdevid"] != data_users["realdevid"]
                or users["realdevid"] != data_vol["realdevid"]
                or users["realfsid"] != data_users["realfsid"]
                or users["realfsid"] != data_vol["realfsid"]
                or users["fileid"] != data_users["fileid"]
            ):
                failures.append("/Users and /System/Volumes/Data/Users alias identity mismatch")
            if apps["realdevid"] != data_vol["realdevid"] or apps["realfsid"] != data_vol["realfsid"]:
                failures.append("/Applications did not resolve onto Data volume realdevid/realfsid")
            if users.get("sf_firmlink") is not False or apps.get("sf_firmlink") is not False:
                failures.append(
                    "Single-call getattrlist(FSOPT_NOFOLLOW) on /Users or /Applications did not report sf_firmlink=false"
                )
            if users.get("nofirmlinkpath") != "/System/Volumes/Data/Users":
                failures.append(f"/Users nofirmlinkpath={users.get('nofirmlinkpath')!r} != '/System/Volumes/Data/Users'")
            if apps.get("nofirmlinkpath") != "/System/Volumes/Data/Applications":
                failures.append(
                    f"/Applications nofirmlinkpath={apps.get('nofirmlinkpath')!r} != '/System/Volumes/Data/Applications'"
                )

            for entry in ("Applications", "Users"):
                brow = pb.get(("/", entry))
                if not brow or brow.get("status") != "ok":
                    failures.append(f"parent_bulk('/', {entry!r}) failed: {brow}")
                elif brow.get("sf_firmlink") is not True or brow.get("realdevid") != root["realdevid"]:
                    failures.append(f"parent_bulk('/', {entry!r}) did not report System SF_FIRMLINK=true")

    home_row = pb.get(("/System/Volumes/Data", "home"))
    notes.append(f"/System/Volumes/Data/home parent_bulk: {home_row}")

    if failures:
        return ExperimentResult(
            gate="G5",
            experiment="G5.A_host_firmlinks",
            verdict="FAIL",
            summary=f"G5 host firmlink probe failed ({len(failures)} failure(s))",
            observations=data,
            details=failures + notes,
        )
    return ExperimentResult(
        gate="G5",
        experiment="G5.A_host_firmlinks",
        verdict="PASS",
        summary=(
            "Host REALDEVID/REALFSID/NOFIRMLINKPATH and parent-bulk SF_FIRMLINK "
            "verified on boot volume group"
        ),
        observations=data,
        details=notes,
    )


def run_g5_nested_mounts_experiment(ctx: FixtureContext, probe_bin: Path) -> ExperimentResult:
    vol_a = ctx.create_volume(
        name="g5_vol_a",
        fs_type="APFS",
        expected_fstype="apfs",
        size="128m",
        volname="APFSDuG5VolA",
        owners=True,
    )
    mnt_a = vol_a.mountpoint
    vol_a.verify_still_mounted()

    # Create nested mountpoint inside vol_a and attach vol_b there.
    nested_mnt = mnt_a / "nested_b"
    nested_mnt.mkdir(mode=0o755)
    vol_b = ctx.create_volume(
        name="g5_vol_b",
        fs_type="APFS",
        expected_fstype="apfs",
        size="128m",
        volname="APFSDuG5VolB",
        owners=True,
        mountpoint=nested_mnt,
    )
    if vol_b.expected_fsid == vol_a.expected_fsid:
        raise RuntimeError("Nested vol_b did not receive a distinct f_fsid from vol_a")
    vol_a.verify_still_mounted()
    vol_b.verify_still_mounted()

    # Populate vol_a and vol_b with independent regular files (32 each) to discover
    # same-inode-number different-volume collisions inside the traversed root mnt_a.
    sub_a = mnt_a / "sub_a"
    sub_a.mkdir(mode=0o755)
    a_files_ino: dict[str, int] = {}
    for i in range(32):
        p = sub_a / f"f_{i:02d}.bin"
        with open(p, "wb") as fh:
            fh.write(b"volA" * 16)
            fh.flush()
            os.fsync(fh.fileno())
        a_files_ino[f"sub_a/f_{i:02d}.bin"] = os.lstat(p).st_ino

    sub_b = nested_mnt / "sub_b"
    sub_b.mkdir(mode=0o755)
    b_files_ino: dict[str, int] = {}
    for i in range(32):
        p = sub_b / f"g_{i:02d}.bin"
        with open(p, "wb") as fh:
            fh.write(b"volB" * 16)
            fh.flush()
            os.fsync(fh.fileno())
        b_files_ino[f"nested_b/sub_b/g_{i:02d}.bin"] = os.lstat(p).st_ino

    # Add a hard link inside vol_b
    os.link(sub_b / "g_00.bin", sub_b / "g_00_hl.bin")
    b_files_ino["nested_b/sub_b/g_00_hl.bin"] = os.lstat(sub_b / "g_00_hl.bin").st_ino

    root_a_ino = os.lstat(mnt_a).st_ino
    root_b_ino = os.lstat(nested_mnt).st_ino
    colliding_file_inos = sorted(set(a_files_ino.values()) & set(b_files_ino.values()))

    # Run g5-walk rooted at mnt_a (so both root_a_ino=2 and root_b_ino=2 are in scope):
    # 1) default (crossing OFF)
    # 2) --cross-mounts (forward)
    # 3) --cross-mounts --reverse-order
    rc_def, out_def, err_def = run_cmd([str(probe_bin), "g5-walk", str(mnt_a)])
    rc_fwd, out_fwd, err_fwd = run_cmd([str(probe_bin), "g5-walk", str(mnt_a), "--cross-mounts"])
    rc_rev, out_rev, err_rev = run_cmd(
        [str(probe_bin), "g5-walk", str(mnt_a), "--cross-mounts", "--reverse-order"]
    )
    if rc_def != 0 or rc_fwd != 0 or rc_rev != 0:
        return ExperimentResult(
            gate="G5",
            experiment="G5.B_nested_mounts_and_collisions",
            verdict="ERROR",
            summary=f"g5-walk failed (rc_def={rc_def}, rc_fwd={rc_fwd}, rc_rev={rc_rev})",
            observations={"err_def": err_def, "err_fwd": err_fwd, "err_rev": err_rev},
        )

    w_def = json.loads(out_def)
    w_fwd = json.loads(out_fwd)
    w_rev = json.loads(out_rev)

    failures: list[str] = []
    notes: list[str] = [
        f"root_a_ino={root_a_ino} root_b_ino={root_b_ino} "
        f"regular_file_ino_collisions={len(colliding_file_inos)} sample={colliding_file_inos[:5]}"
    ]

    os_meta_prefixes = (".fseventsd", ".Spotlight-V100", ".Trashes", ".TemporaryItems")

    def is_os_meta(rel_path: str) -> bool:
        parts = rel_path.split("/")
        return any(p in os_meta_prefixes for p in parts)

    for label, w in (("default", w_def), ("cross_fwd", w_fwd), ("cross_rev", w_rev)):
        non_meta_errs = [e for e in w.get("errors", []) if not is_os_meta(e.get("path", ""))]
        if non_meta_errs:
            failures.append(f"{label} scan encountered unexpected fixture errors: {non_meta_errs}")
        if w.get("errors"):
            notes.append(f"{label} scan os_meta_errors={len(w['errors']) - len(non_meta_errs)}")

    # Check crossing OFF: 1 segment (vol_a), 1 excluded edge at nested_b, 0 vol_b files
    if len(w_def["segments"]) != 1:
        failures.append(f"default scan expected 1 segment, got {len(w_def['segments'])}")
    def_edges = [e for e in w_def["edges"] if e["entry"] == "nested_b"]
    if (
        len(def_edges) != 1
        or def_edges[0]["disposition"] != "excluded"
        or def_edges[0].get("mntstatus") is None
        or (def_edges[0]["mntstatus"] & 1) == 0
    ):
        failures.append(f"default scan expected excluded DIR_MNTSTATUS_MNTPOINT edge at nested_b, got {def_edges}")
    def_file_list = [f["path"] for s in w_def["segments"] for f in s["files"] if not is_os_meta(f["path"])]
    def_files = set(def_file_list)
    if len(def_file_list) != len(def_files):
        failures.append(f"default scan reported duplicate file paths ({len(def_file_list)} vs {len(def_files)} unique)")
    if def_files != set(a_files_ino.keys()):
        failures.append(f"default scan file set mismatch: got {len(def_files)} expected {len(a_files_ino)}")

    # Check crossing ON (forward & reverse): 2 segments, 1 crossed edge, identical canonical sets
    def canonical_signature(walk: dict[str, Any], label: str) -> dict[int, dict[str, list[tuple[str, int]]]]:
        segs: dict[int, dict[str, list[tuple[str, int]]]] = {}
        for s in walk["segments"]:
            dev = s["realdevid"]
            if dev in segs:
                failures.append(f"{label} scan emitted duplicate segment for realdevid={dev}")
            raw_dirs = [(d["path"], d["fileid"]) for d in s["dirs"] if not is_os_meta(d["path"])]
            raw_files = [(f["path"], f["fileid"]) for f in s["files"] if not is_os_meta(f["path"])]
            if len(raw_dirs) != len({p for p, _ in raw_dirs}):
                failures.append(f"{label} scan emitted duplicate directory paths on realdevid={dev}")
            if len(raw_files) != len({p for p, _ in raw_files}):
                failures.append(f"{label} scan emitted duplicate file paths on realdevid={dev}")
            segs[dev] = {
                "dirs": sorted(raw_dirs),
                "files": sorted(raw_files),
            }
        return segs

    if len(w_fwd["segments"]) != 2:
        failures.append(f"crossing forward scan expected 2 raw segments, got {len(w_fwd['segments'])}")
    if len(w_rev["segments"]) != 2:
        failures.append(f"crossing reverse scan expected 2 raw segments, got {len(w_rev['segments'])}")
    sig_fwd = canonical_signature(w_fwd, "cross_fwd")
    sig_rev = canonical_signature(w_rev, "cross_rev")
    if len(sig_fwd) != 2:
        failures.append(f"crossing scan expected 2 segments, got {len(sig_fwd)}")
    if sig_fwd != sig_rev:
        failures.append("crossing scan canonical (realdevid, path, fileid) sets differed between forward and reverse order")

    fwd_edges = [e for e in w_fwd["edges"] if e["entry"] == "nested_b"]
    rev_edges = [e for e in w_rev["edges"] if e["entry"] == "nested_b"]
    if (
        len(fwd_edges) != 1
        or fwd_edges[0]["disposition"] != "crossed"
        or fwd_edges[0]["from_dev"] == fwd_edges[0]["to_dev"]
    ):
        failures.append(f"crossing scan expected crossed edge with distinct realdevid, got {fwd_edges}")
    if fwd_edges != rev_edges:
        failures.append(f"crossing scan edges differed between forward and reverse order: fwd={fwd_edges} rev={rev_edges}")

    # Verify both root_a (fileid=2) and root_b (fileid=2) participated as distinct (realdevid, fileid)
    dev_a = w_fwd["root"]["realdevid"]
    dev_b = fwd_edges[0]["to_dev"] if fwd_edges else None
    if dev_a == dev_b or dev_b is None:
        failures.append(f"vol_a ({dev_a}) and vol_b ({dev_b}) did not produce distinct realdevids")
    else:
        dirs_a = dict(sig_fwd.get(dev_a, {}).get("dirs", []))
        dirs_b = dict(sig_fwd.get(dev_b, {}).get("dirs", []))
        files_a = dict(sig_fwd.get(dev_a, {}).get("files", []))
        files_b = dict(sig_fwd.get(dev_b, {}).get("files", []))
        if dirs_a.get(".") != root_a_ino or dirs_b.get("nested_b") != root_b_ino:
            failures.append(f"root dir fileid mismatch: volA={dirs_a.get('.')} volB={dirs_b.get('nested_b')}")
        if files_a != a_files_ino:
            failures.append("vol_a regular-file manifest mismatch in crossing scan")
        if files_b != b_files_ino:
            failures.append("vol_b regular-file manifest mismatch in crossing scan")

    observations = {
        "vol_a_mount": vol_a.mount_line,
        "vol_b_mount": vol_b.mount_line,
        "root_a_ino": root_a_ino,
        "root_b_ino": root_b_ino,
        "colliding_file_inos": colliding_file_inos,
        "walk_default": w_def,
        "walk_cross_fwd": w_fwd,
        "walk_cross_rev": w_rev,
    }

    if failures:
        return ExperimentResult(
            gate="G5",
            experiment="G5.B_nested_mounts_and_collisions",
            verdict="FAIL",
            summary=f"G5 nested mount/collision validation failed ({len(failures)} failure(s))",
            observations=observations,
            details=failures + notes,
        )
    if root_a_ino != root_b_ino or not colliding_file_inos:
        return ExperimentResult(
            gate="G5",
            experiment="G5.B_nested_mounts_and_collisions",
            verdict="INCONCLUSIVE",
            summary="No cross-volume inode collision occurred to test disambiguation",
            observations=observations,
            details=notes,
        )
    return ExperimentResult(
        gate="G5",
        experiment="G5.B_nested_mounts_and_collisions",
        verdict="PASS",
        summary=(
            f"Nested APFS mounts separated cleanly by (realdevid, fileid); "
            f"root collision ({root_a_ino}=={root_b_ino}) + {len(colliding_file_inos)} regular-file "
            f"collisions disambiguated identically across forward/reverse order"
        ),
        observations=observations,
        details=notes,
    )


def evaluate_g5_cursor_restart(
    reopen_data: dict[str, Any] | None,
    lseek_data: dict[str, Any] | None,
    expected_names: set[str],
) -> tuple[list[str], list[str], str]:
    """Validate G5.C cursor-restart observations (reopen + lseek).

    Returns (failures, notes, lseek_classification) where lseek_classification is one of:
      - 'supported_exact'
      - 'unsupported_errno'
      - 'inconsistent_after_lseek_ok'
      - 'prerequisite_not_met'
      - 'harness_error'
    """
    failures: list[str] = []
    notes: list[str] = []
    n_expected = len(expected_names)

    if reopen_data is None:
        failures.append("g5-restart reopen returned no valid JSON payload")
    else:
        b1 = reopen_data.get("batch1_count", 0)
        if b1 <= 0 or b1 >= n_expected:
            failures.append(
                f"g5-restart reopen prerequisite not met: batch1_count={b1} (expected 0 < b1 < {n_expected})"
            )
        if reopen_data.get("lseek_ret") is not None or reopen_data.get("lseek_errno") is not None:
            failures.append(
                f"g5-restart reopen unexpectedly reported non-null lseek fields: "
                f"ret={reopen_data.get('lseek_ret')} errno={reopen_data.get('lseek_errno')}"
            )
        if reopen_data.get("bulk_errno") != 0:
            failures.append(f"g5-restart reopen bulk_errno={reopen_data.get('bulk_errno')} != 0")
        names = reopen_data.get("restart_names", [])
        if (
            reopen_data.get("restart_entry_count") != n_expected
            or reopen_data.get("restart_unique_names") != n_expected
            or len(names) != n_expected
            or set(names) != expected_names
        ):
            failures.append(f"g5-restart reopen manifest mismatch: {reopen_data}")

    if lseek_data is None:
        failures.append("g5-restart lseek returned no valid JSON payload")
        return failures, notes, "harness_error"

    l_b1 = lseek_data.get("batch1_count", 0)
    l_ret = lseek_data.get("lseek_ret")
    l_err = lseek_data.get("lseek_errno")
    l_bulk_err = lseek_data.get("bulk_errno")
    l_names = lseek_data.get("restart_names", [])
    l_count = lseek_data.get("restart_entry_count")
    l_uniq = lseek_data.get("restart_unique_names")

    if l_b1 <= 0 or l_b1 >= n_expected:
        failures.append(
            f"g5-restart lseek prerequisite not met: batch1_count={l_b1} (expected 0 < b1 < {n_expected})"
        )
        return failures, notes, "prerequisite_not_met"

    if isinstance(l_ret, int) and l_ret < 0 and isinstance(l_err, int) and l_err != 0:
        notes.append(
            f"cursor restart lseek(0): unsupported_errno ret={l_ret} errno={l_err} "
            f"({errno_mod.errorcode.get(l_err, '?')})"
        )
        return failures, notes, "unsupported_errno"

    if l_ret == 0 and l_err == 0:
        exact_ok = (
            l_bulk_err == 0
            and l_count == n_expected
            and l_uniq == n_expected
            and len(l_names) == n_expected
            and set(l_names) == expected_names
        )
        if exact_ok:
            notes.append(
                f"cursor restart lseek(0): supported_exact batch1={l_b1} ret=0 errno=0 "
                f"bulk_errno=0 entries={l_count} unique={l_uniq} exact_match=True"
            )
            return failures, notes, "supported_exact"
        failures.append(
            f"g5-restart lseek(0) returned 0 but post-seek enumeration was inconsistent: "
            f"bulk_errno={l_bulk_err} entries={l_count} unique={l_uniq} expected={n_expected}"
        )
        return failures, notes, "inconsistent_after_lseek_ok"

    failures.append(f"g5-restart lseek(0) returned unexpected status: ret={l_ret} errno={l_err}")
    return failures, notes, "harness_error"


def run_g5_races_and_restart_experiment(ctx: FixtureContext, probe_bin: Path) -> ExperimentResult:
    vol = ctx.create_volume(
        name="g5_races",
        fs_type="APFS",
        expected_fstype="apfs",
        size="128m",
        volname="APFSDuG5Races",
        owners=True,
    )
    mnt = vol.mountpoint
    vol.verify_still_mounted()

    ext_sentinel = mnt / "external_sentinel"
    ext_sentinel.mkdir(mode=0o755)
    ext_sentinel_ino = os.lstat(ext_sentinel).st_ino
    with open(ext_sentinel / "secret.bin", "wb") as fh:
        fh.write(b"outside")
        fh.flush()
        os.fsync(fh.fileno())

    race_results: list[dict[str, Any]] = []
    failures: list[str] = []
    notes: list[str] = []

    trial_idx = 0
    for window in ("after-bulk", "after-lookup"):
        for mutation in ("replace_dir", "replace_symlink", "unlink"):
            trial_idx += 1
            trial_root = mnt / f"race_t{trial_idx}"
            trial_root.mkdir(mode=0o755)
            target = trial_root / "target_dir"
            target.mkdir(mode=0o755)
            with open(target / "old.bin", "wb") as fh:
                fh.write(b"old")
                fh.flush()
                os.fsync(fh.fileno())
            old_ino = os.lstat(target).st_ino

            alt = trial_root / "alt_dir"
            alt.mkdir(mode=0o755)
            with open(alt / "new.bin", "wb") as fh:
                fh.write(b"new")
                fh.flush()
                os.fsync(fh.fileno())
            new_ino = os.lstat(alt).st_ino

            aside = trial_root / "aside_dir"
            symlink_meta: dict[str, Any] = {}

            def _mutate(
                _ready: str,
                *,
                _mut: str = mutation,
                _tgt: Path = target,
                _alt: Path = alt,
                _aside: Path = aside,
                _smeta: dict[str, Any] = symlink_meta,
            ) -> None:
                vol.verify_still_mounted()
                if _mut == "replace_dir":
                    os.rename(_tgt, _aside)
                    os.rename(_alt, _tgt)
                elif _mut == "replace_symlink":
                    os.rename(_tgt, _aside)
                    os.symlink("../external_sentinel", _tgt)
                    lst = os.lstat(_tgt)
                    st = os.stat(_tgt)
                    _smeta["link_ino"] = lst.st_ino
                    _smeta["is_symlink"] = os.path.islink(_tgt)
                    _smeta["resolved_ino"] = st.st_ino
                    _smeta["resolved_is_dir"] = os.path.isdir(_tgt)
                elif _mut == "unlink":
                    os.rename(_tgt, _aside)

            rc, data, ready, err = run_pipe_probe(
                [str(probe_bin), "g5-race", str(trial_root), "target_dir", window],
                _mutate,
            )
            race_results.append(
                {
                    "window": window,
                    "mutation": mutation,
                    "old_ino": old_ino,
                    "new_ino": new_ino,
                    "symlink_meta": symlink_meta or None,
                    "rc": rc,
                    "ready": ready,
                    "data": data,
                    "stderr": err,
                }
            )
            if rc != 0 or data is None:
                failures.append(f"race {window}/{mutation} failed (rc={rc}): {err}")
                continue

            if data.get("lookup_decode_error") is not None or data.get("open_decode_error") is not None:
                failures.append(f"race {window}/{mutation}: unexpected decode error in {data}")
            if data.get("bulk_fileid") != old_ino:
                failures.append(f"race {window}/{mutation}: bulk_fileid {data.get('bulk_fileid')} != old_ino {old_ino}")

            if mutation == "replace_dir":
                if window == "after-bulk":
                    if data.get("lookup_fileid") != new_ino or data.get("open_fileid") != new_ino:
                        failures.append(f"race after-bulk/replace_dir expected new_ino={new_ino}, got {data}")
                else:
                    if data.get("lookup_fileid") != old_ino or data.get("open_fileid") != new_ino:
                        failures.append(
                            f"race after-lookup/replace_dir expected lookup={old_ino} open={new_ino}, got {data}"
                        )
            elif mutation == "replace_symlink":
                # Independently verify symlink target prerequisite: target_dir is a symlink
                # resolving to the live directory external_sentinel (so openat would succeed
                # if O_NOFOLLOW were absent).
                if (
                    not symlink_meta.get("is_symlink")
                    or not symlink_meta.get("resolved_is_dir")
                    or symlink_meta.get("resolved_ino") != ext_sentinel_ino
                ):
                    failures.append(
                        f"race {window}/replace_symlink fixture prerequisite failed: {symlink_meta}"
                    )
                if window == "after-bulk":
                    if data.get("lookup_objtype") != 5 or data.get("lookup_fileid") != symlink_meta.get("link_ino"):
                        failures.append(
                            f"race after-bulk/replace_symlink expected lookup VLNK(5) with "
                            f"link_ino={symlink_meta.get('link_ino')}, got {data}"
                        )
                else:
                    if data.get("lookup_objtype") != 2 or data.get("lookup_fileid") != old_ino:
                        failures.append(
                            f"race after-lookup/replace_symlink expected lookup VDIR(2) with old_ino={old_ino}, got {data}"
                        )
                if data.get("open_errno") not in (errno_mod.ENOTDIR, errno_mod.ELOOP):
                    failures.append(
                        f"race {window}/replace_symlink expected open_errno in "
                        f"(ENOTDIR={errno_mod.ENOTDIR}, ELOOP={errno_mod.ELOOP}), got {data.get('open_errno')}"
                    )
                elif data.get("open_fileid") is not None or data.get("open_fgetattr_errno") is not None:
                    failures.append(
                        f"race {window}/replace_symlink expected no opened FD after refusal, got {data}"
                    )
                else:
                    notes.append(
                        f"race {window}/replace_symlink: openat(O_DIRECTORY|O_NOFOLLOW) refused symlink to "
                        f"live dir (ino={ext_sentinel_ino}) with errno={data.get('open_errno')} "
                        f"({errno_mod.errorcode.get(data.get('open_errno', -1), '?')})"
                    )
            elif mutation == "unlink":
                if window == "after-bulk":
                    if (
                        data.get("lookup_errno") != errno_mod.ENOENT
                        or data.get("open_errno") != errno_mod.ENOENT
                        or data.get("open_fgetattr_errno") is not None
                    ):
                        failures.append(f"race after-bulk/unlink expected ENOENT on lookup & open, got {data}")
                else:
                    if (
                        data.get("lookup_errno") != 0
                        or data.get("lookup_fileid") != old_ino
                        or data.get("open_errno") != errno_mod.ENOENT
                        or data.get("open_fgetattr_errno") is not None
                    ):
                        failures.append(
                            f"race after-lookup/unlink expected lookup=0/fileid={old_ino} open=ENOENT, got {data}"
                        )

    # Cursor restart (reopen vs. lseek) on a 24-file directory
    restart_dir = mnt / "restart_dir"
    restart_dir.mkdir(mode=0o755)
    restart_expected = {f"item_{i:02d}.bin" for i in range(24)}
    for nm in sorted(restart_expected):
        with open(restart_dir / nm, "wb") as fh:
            fh.write(b"r")
            fh.flush()
            os.fsync(fh.fileno())

    rc_reopen, out_reopen, err_reopen = run_cmd([str(probe_bin), "g5-restart", str(restart_dir), "reopen"])
    rc_lseek, out_lseek, err_lseek = run_cmd([str(probe_bin), "g5-restart", str(restart_dir), "lseek"])

    reopen_data = json.loads(out_reopen) if rc_reopen == 0 and out_reopen.strip() else None
    lseek_data = json.loads(out_lseek) if rc_lseek == 0 and out_lseek.strip() else None

    if rc_reopen != 0:
        failures.append(f"g5-restart reopen exited {rc_reopen}: {err_reopen.strip()}")
    if rc_lseek != 0:
        failures.append(f"g5-restart lseek exited {rc_lseek}: {err_lseek.strip()}")
    restart_failures, restart_notes, lseek_class = evaluate_g5_cursor_restart(
        reopen_data, lseek_data, restart_expected
    )
    failures.extend(restart_failures)
    notes.extend(restart_notes)

    observations = {
        "mount_line": vol.mount_line,
        "ext_sentinel_ino": ext_sentinel_ino,
        "race_trials": race_results,
        "restart_reopen": reopen_data,
        "restart_lseek": lseek_data,
        "lseek_classification": lseek_class,
    }
    if failures:
        return ExperimentResult(
            gate="G5",
            experiment="G5.C_races_and_cursor_restart",
            verdict="FAIL",
            summary=f"G5 race/restart validation failed ({len(failures)} failure(s))",
            observations=observations,
            details=failures + notes,
        )
    return ExperimentResult(
        gate="G5",
        experiment="G5.C_races_and_cursor_restart",
        verdict="PASS",
        summary=(
            "All 6 deterministic bulk->lookup and lookup->open race trials and "
            "cursor restart (reopen + lseek observation) passed"
        ),
        observations=observations,
        details=notes,
    )


def run_g5_mode_and_acl_denial_experiment(ctx: FixtureContext, probe_bin: Path) -> ExperimentResult:
    vol = ctx.create_volume(
        name="g5_deny",
        fs_type="APFS",
        expected_fstype="apfs",
        size="128m",
        volname="APFSDuG5Deny",
        owners=True,
    )
    mnt = vol.mountpoint
    vol.verify_still_mounted()

    scan = mnt / "scan"
    scan.mkdir(mode=0o755)

    deny_mode = scan / "deny_mode"
    deny_acl = scan / "deny_acl"
    a_dir = scan / "a"
    b_dir = a_dir / "b"
    deny_nested = b_dir / "deny_nested"
    ok_sibling = a_dir / "ok_sibling"
    ok_top = scan / "ok_top"

    for d in (deny_mode, deny_acl, a_dir, b_dir, deny_nested, ok_sibling, ok_top):
        d.mkdir(mode=0o755, exist_ok=True)
    for fpath in (
        deny_mode / "hidden.bin",
        deny_acl / "hidden.bin",
        deny_nested / "hidden.bin",
        ok_sibling / "twin.bin",
        ok_top / "twin.bin",
    ):
        with open(fpath, "wb") as fh:
            fh.write(b"payload")
            fh.flush()
            os.fsync(fh.fileno())

    current_user = pwd.getpwuid(os.getuid()).pw_name
    acl_applied = False
    acl_err = ""
    rc = -1
    out = ""
    err = ""
    try:
        os.chmod(deny_mode, 0o000)
        os.chmod(deny_nested, 0o000)
        # Keep deny_acl mode at 0755 so denial proves ACL enforcement independently of POSIX mode
        rc_acl, _, err_acl = run_cmd(
            ["chmod", "+a", f"user:{current_user} deny list,search", str(deny_acl)]
        )
        if rc_acl != 0:
            acl_err = err_acl.strip()
        else:
            acl_applied = True
            rc, out, err = run_cmd([str(probe_bin), "g5-walk", str(scan)])
    finally:
        if acl_applied:
            run_cmd(["chmod", "-N", str(deny_acl)])
        for d in (deny_nested, deny_mode):
            try:
                if d.exists():
                    os.chmod(d, 0o700)
            except OSError:
                pass

    if not acl_applied:
        return ExperimentResult(
            gate="G5",
            experiment="G5.D_mode_and_acl_denial",
            verdict="INCONCLUSIVE",
            summary=f"chmod +a failed to apply ACL on disposable APFS image: {acl_err}",
            observations={"mount_line": vol.mount_line, "acl_error": acl_err},
        )
    if rc != 0 or not out.strip():
        return ExperimentResult(
            gate="G5",
            experiment="G5.D_mode_and_acl_denial",
            verdict="ERROR",
            summary=f"g5-walk failed on denial fixture (exit {rc})",
            observations={"stderr": err.strip(), "stdout": out.strip()[:1000]},
        )

    walk = json.loads(out)
    failures: list[str] = []
    notes: list[str] = []

    raw_errors = walk.get("errors", [])
    err_by_path: dict[str, dict[str, Any]] = {}
    for e in raw_errors:
        epath = e.get("path", "")
        if epath in err_by_path:
            failures.append(f"Duplicate error recorded for path {epath!r}: {e}")
        err_by_path[epath] = e

    raw_visited_files = [f["path"] for s in walk.get("segments", []) for f in s["files"]]
    visited_files = set(raw_visited_files)
    if len(raw_visited_files) != len(visited_files):
        failures.append(
            f"Duplicate visited file paths reported ({len(raw_visited_files)} vs {len(visited_files)} unique)"
        )
    partial_dirs = set(walk.get("partial_dirs", []))

    expected_denied = ("deny_mode", "deny_acl", "a/b/deny_nested")
    if set(err_by_path.keys()) != set(expected_denied):
        failures.append(f"Unexpected error path set: got {sorted(err_by_path.keys())} expected {sorted(expected_denied)}")
    for dpath in expected_denied:
        e = err_by_path.get(dpath)
        if e is None:
            failures.append(f"Expected openat error on {dpath}, got none")
        else:
            notes.append(f"{dpath}: operation={e['operation']} errno={e['errno']}")
            if e.get("operation") != "openat":
                failures.append(f"{dpath}: expected operation='openat', got {e.get('operation')!r}")
            if e["errno"] not in (errno_mod.EACCES, errno_mod.EPERM):
                failures.append(f"{dpath}: expected EACCES/EPERM, got errno={e['errno']}")

    for forbidden in ("deny_mode/hidden.bin", "deny_acl/hidden.bin", "a/b/deny_nested/hidden.bin"):
        if forbidden in visited_files:
            failures.append(f"Denied file {forbidden} was unexpectedly visited")

    expected_ok = {"ok_top/twin.bin", "a/ok_sibling/twin.bin"}
    if visited_files != expected_ok:
        failures.append(f"Readable sibling mismatch: got {sorted(visited_files)} expected {sorted(expected_ok)}")

    expected_partial = {".", "a", "a/b"}
    if partial_dirs != expected_partial:
        failures.append(f"Ancestor partial propagation mismatch: got {sorted(partial_dirs)} expected {sorted(expected_partial)}")

    observations = {
        "mount_line": vol.mount_line,
        "walk": walk,
    }
    if failures:
        return ExperimentResult(
            gate="G5",
            experiment="G5.D_mode_and_acl_denial",
            verdict="FAIL",
            summary=f"G5 mode/ACL denial validation failed ({len(failures)} failure(s))",
            observations=observations,
            details=failures + notes,
        )
    return ExperimentResult(
        gate="G5",
        experiment="G5.D_mode_and_acl_denial",
        verdict="PASS",
        summary=(
            "POSIX mode (chmod 000) and macOS ACL (chmod +a) denials preserved original errnos, "
            "spared readable siblings, and propagated partial through ancestors (a/b -> a -> .)"
        ),
        observations=observations,
        details=notes,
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
        if "g2" in gates:
            results.append(
                run_g2_fs_experiment(
                    ctx,
                    probe_bin,
                    fs_key="apfs",
                    fs_type="APFS",
                    expected_fstype="apfs",
                    volname="APFSDuG2APFS",
                    owners=True,
                )
            )
            results.append(
                run_g2_fs_experiment(
                    ctx,
                    probe_bin,
                    fs_key="hfsj",
                    fs_type="Journaled HFS+",
                    expected_fstype="hfs",
                    volname="APFSDuG2HFSJ",
                    owners=True,
                )
            )
            results.append(
                run_g2_fs_experiment(
                    ctx,
                    probe_bin,
                    fs_key="exfat",
                    fs_type="ExFAT",
                    expected_fstype="exfat",
                    volname="APFSDuExFAT",
                    owners=False,
                )
            )
        if "g5" in gates:
            results.append(run_g5_host_ext_experiment(probe_bin))
            results.append(run_g5_nested_mounts_experiment(ctx, probe_bin))
            results.append(run_g5_races_and_restart_experiment(ctx, probe_bin))
            results.append(run_g5_mode_and_acl_denial_experiment(ctx, probe_bin))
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
