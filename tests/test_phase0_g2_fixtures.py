#!/usr/bin/env python3
"""Focused regression tests for Phase 0 G2 fixture acceptance helpers.

Exercises both positive controls and negative controls (injected regressions)
without touching any filesystem or creating hdiutil images.
"""

from __future__ import annotations

import errno as errno_mod
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_phase0_fixtures as fx  # noqa: E402


class TestClassifyPopulatedDir(unittest.TestCase):
    def test_exact_match_and_exfat_sidecars(self) -> None:
        logical = {"a", "reg_00.bin", "sub_empty"}
        on_disk, sidecars, failures = fx.classify_populated_dir(
            ["a", "reg_00.bin", "sub_empty"], logical, allow_appledouble=False
        )
        self.assertEqual(failures, [])
        self.assertEqual(sidecars, [])
        self.assertEqual(on_disk, logical)

        # ExFAT with AppleDouble sidecars
        on_disk2, sidecars2, failures2 = fx.classify_populated_dir(
            ["._a", "._reg_00.bin", "a", "reg_00.bin", "sub_empty"],
            logical,
            allow_appledouble=True,
        )
        self.assertEqual(failures2, [])
        self.assertEqual(sidecars2, ["._a", "._reg_00.bin"])
        self.assertEqual(on_disk2, logical | {"._a", "._reg_00.bin"})

        # ExFAT with zero sidecars (e.g., OS build that does not emit ._*)
        on_disk3, sidecars3, failures3 = fx.classify_populated_dir(
            ["a", "reg_00.bin", "sub_empty"], logical, allow_appledouble=True
        )
        self.assertEqual(failures3, [])
        self.assertEqual(sidecars3, [])
        self.assertEqual(on_disk3, logical)

    def test_rejects_unexpected_extra_and_orphan_sidecars(self) -> None:
        logical = {"a", "reg_00.bin"}
        # Orphan ._not_in_manifest on ExFAT must fail
        _, _, f1 = fx.classify_populated_dir(
            ["._orphan", "a", "reg_00.bin"], logical, allow_appledouble=True
        )
        self.assertTrue(f1)

        # Non-sidecar extra entry on ExFAT must fail
        _, _, f2 = fx.classify_populated_dir(
            ["stray.txt", "a", "reg_00.bin"], logical, allow_appledouble=True
        )
        self.assertTrue(f2)

        # Sidecar on APFS/HFS+J (allow_appledouble=False) must fail
        _, _, f3 = fx.classify_populated_dir(
            ["._a", "a", "reg_00.bin"], logical, allow_appledouble=False
        )
        self.assertTrue(f3)

        # Missing logical entry must fail
        _, _, f4 = fx.classify_populated_dir(["a"], logical, allow_appledouble=True)
        self.assertTrue(f4)


class TestEvaluateG2BulkSweep(unittest.TestCase):
    @staticmethod
    def _ok_row(sz: int, names: list[str], batches: int) -> dict[str, object]:
        return {
            "buf_size": sz,
            "status": "ok",
            "errno": 0,
            "batches": batches,
            "entry_count": len(names),
            "unique_names": len(set(names)),
            "names": names,
        }

    @staticmethod
    def _err_row(sz: int, err: int, pre_names: list[str] | None = None) -> dict[str, object]:
        pn = pre_names or []
        return {
            "buf_size": sz,
            "status": "errno",
            "errno": err,
            "batches": len(pn),
            "entry_count": len(pn),
            "unique_names": len(set(pn)),
            "names": pn,
        }

    def test_valid_apfs_and_hfsj_sweeps(self) -> None:
        names = ["a", "b", "._a"]
        expected = set(names)
        apfs_sweep = [
            self._err_row(16, errno_mod.ERANGE),
            self._err_row(24, errno_mod.ERANGE),
            self._err_row(128, errno_mod.ERANGE, ["a"]),
            self._ok_row(256, names, batches=2),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails, _, summary = fx.evaluate_g2_bulk_sweep(apfs_sweep, expected, fs_key="apfs")
        self.assertEqual(fails, [])
        self.assertEqual(summary["pre_erange_counts"], {"128": 1})

        hfsj_sweep = [
            self._err_row(16, errno_mod.EINVAL),
            self._err_row(64, errno_mod.EINVAL),
            self._err_row(96, errno_mod.ERANGE, ["a"]),
            self._ok_row(256, names, batches=2),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails_h, _, summary_h = fx.evaluate_g2_bulk_sweep(hfsj_sweep, expected, fs_key="hfsj")
        self.assertEqual(fails_h, [])
        self.assertEqual(summary_h["einval_sizes"], [16, 64])
        self.assertEqual(summary_h["erange_sizes"], [96])

    def test_rejects_einval_on_apfs_non_monotone_and_omitted_sidecar(self) -> None:
        names = ["a", "._a"]
        expected = set(names)

        # EINVAL on APFS must fail
        bad_apfs = [
            self._err_row(16, errno_mod.EINVAL),
            self._err_row(24, errno_mod.ERANGE),
            self._ok_row(256, names, batches=2),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails, _, _ = fx.evaluate_g2_bulk_sweep(bad_apfs, expected, fs_key="apfs")
        self.assertTrue(any("unexpected EINVAL" in f for f in fails))

        # Non-monotone EINVAL after ERANGE on HFS+J must fail
        bad_hfsj = [
            self._err_row(16, errno_mod.EINVAL),
            self._err_row(96, errno_mod.ERANGE),
            self._err_row(128, errno_mod.EINVAL),
            self._ok_row(256, names, batches=2),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails2, _, _ = fx.evaluate_g2_bulk_sweep(bad_hfsj, expected, fs_key="hfsj")
        self.assertTrue(any("non-monotone EINVAL" in f for f in fails2))

        # Omitted AppleDouble sidecar in bulk_sweep must fail
        omitted = [
            self._err_row(16, errno_mod.ERANGE),
            self._err_row(24, errno_mod.ERANGE),
            self._ok_row(256, ["a"], batches=2),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails3, _, _ = fx.evaluate_g2_bulk_sweep(omitted, expected, fs_key="exfat")
        self.assertTrue(any("buf=256" in f for f in fails3))

        # Missing multi-batch coverage must fail
        no_multi = [
            self._err_row(16, errno_mod.ERANGE),
            self._err_row(24, errno_mod.ERANGE),
            self._ok_row(256, names, batches=1),
            self._ok_row(65536, names, batches=1),
            self._ok_row(1048576, names, batches=1),
        ]
        fails4, _, _ = fx.evaluate_g2_bulk_sweep(no_multi, expected, fs_key="apfs")
        self.assertTrue(any("multi-batch" in f for f in fails4))


class TestEvaluateG2PackInvalPair(unittest.TestCase):
    @staticmethod
    def _rep(
        *,
        cmn: str = "0x80000009",
        file_m: str = "0x00000000",
        ext: str = "0x00000000",
        vals: dict[str, object] | None = None,
        match: bool = True,
    ) -> dict[str, object]:
        return {
            "status": "ok",
            "bulk_ret": {
                "cmn": cmn,
                "vol": "0x00000000",
                "dir": "0x00000000",
                "file": file_m,
                "ext": ext,
            },
            "bulk_vals": vals or {"objtype": 1},
            "default_vs_pack_inval_match": match,
        }

    def test_accepts_substantiated_hfsj_and_exfat_anomalies(self) -> None:
        # HFS+J unsupported PRIVATESIZE=0 and REALFSID=real
        d_rep = self._rep(cmn="0x80000009", ext="0x00000000", vals={"objtype": 1})
        p_rep = self._rep(
            cmn="0xa0000009",
            ext="0x00000088",
            vals={"objtype": 1, "privatesize": 0, "realfsid": [16777241, 25]},
            match=False,
        )
        fails, anoms = fx.evaluate_g2_pack_inval_pair(
            "combined_full",
            "reg",
            d_rep,
            p_rep,
            fs_key="hfsj",
            vol_caps={"nativeattr": {"file": "0x0000362f"}},
            expected_fsid_pair=(16777241, 25),
        )
        self.assertEqual(fails, [])
        self.assertEqual(len(anoms), 2)

        # ExFAT non-native RSRCLENGTH/RSRCALLOCSIZE == 0
        d_ex = self._rep(
            cmn="0x80000009",
            file_m="0x00000607",
            vals={"objtype": 1, "linkcount": 1, "totalsize": 16, "allocsize": 4096,
                  "datalength": 16, "dataallocsize": 4096},
        )
        p_ex = self._rep(
            cmn="0xa0000009",
            file_m="0x00003607",
            vals={"objtype": 1, "linkcount": 1, "totalsize": 16, "allocsize": 4096,
                  "datalength": 16, "dataallocsize": 4096, "rsrclength": 0, "rsrcallocsize": 0},
            match=False,
        )
        fails_ex, anoms_ex = fx.evaluate_g2_pack_inval_pair(
            "combined_full",
            "reg",
            d_ex,
            p_ex,
            fs_key="exfat",
            vol_caps={"nativeattr": {"file": "0x00000626"}},
            expected_fsid_pair=(16777239, 24),
        )
        self.assertEqual(fails_ex, [])
        self.assertEqual(len(anoms_ex), 2)

    def test_rejects_garbage_values_dropped_bits_and_apfs_mismatch(self) -> None:
        # Non-zero garbage in unsupported privatesize must fail
        d_rep = self._rep(ext="0x00000000", vals={"objtype": 1})
        bad_priv = self._rep(
            cmn="0xa0000009", ext="0x00000008", vals={"objtype": 1, "privatesize": 42}, match=False
        )
        f1, _ = fx.evaluate_g2_pack_inval_pair(
            "ext_privatesize", "reg", d_rep, bad_priv,
            fs_key="hfsj", vol_caps={}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("expected 0" in f for f in f1))

        # Wrong realfsid must fail
        bad_fsid = self._rep(
            cmn="0xa0000009", ext="0x00000080", vals={"objtype": 1, "realfsid": [999, 999]}, match=False
        )
        f2, _ = fx.evaluate_g2_pack_inval_pair(
            "ext_realfsid", "reg", d_rep, bad_fsid,
            fs_key="hfsj", vol_caps={}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("not in allowed" in f for f in f2))

        # Default-returned field value changed in pack_inval must fail
        d_val = self._rep(file_m="0x00000002", vals={"objtype": 1, "totalsize": 4096})
        p_val = self._rep(cmn="0xa0000009", file_m="0x00000002", vals={"objtype": 1, "totalsize": 8192}, match=False)
        f3, _ = fx.evaluate_g2_pack_inval_pair(
            "file_totalsize", "reg", d_val, p_val,
            fs_key="hfsj", vol_caps={}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("value mismatch" in f for f in f3))

        # Bit returned in default dropped in pack_inval must fail
        d_drop = self._rep(ext="0x00000040", vals={"objtype": 1, "realdevid": 16777241})
        p_drop = self._rep(cmn="0xa0000009", ext="0x00000000", vals={"objtype": 1}, match=False)
        f4, _ = fx.evaluate_g2_pack_inval_pair(
            "ext_realdevid", "reg", d_drop, p_drop,
            fs_key="hfsj", vol_caps={}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("dropped in pack_inval" in f for f in f4))

        # HFS+J fileattr flip must fail (only ExFAT non-native rsrc is allowed)
        d_hf = self._rep(file_m="0x00000000", vals={"objtype": 1})
        p_hf = self._rep(cmn="0xa0000009", file_m="0x00001000", vals={"objtype": 1, "rsrclength": 0}, match=False)
        f5, _ = fx.evaluate_g2_pack_inval_pair(
            "file_rsrclength", "reg", d_hf, p_hf,
            fs_key="hfsj", vol_caps={"nativeattr": {"file": "0x0000362f"}}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("unexpected fileattr bits" in f for f in f5))

        # APFS mismatch must always fail
        f6, _ = fx.evaluate_g2_pack_inval_pair(
            "ext_privatesize", "reg", d_rep, self._rep(match=False),
            fs_key="apfs", vol_caps={}, expected_fsid_pair=(1, 26)
        )
        self.assertTrue(f6)

        # Non-zero entry_error in pack_inval when default had none must fail (D2 regression)
        bad_err = self._rep(
            cmn="0xa0000009", ext="0x00000000", vals={"objtype": 1, "entry_error": 13}, match=False
        )
        f7, _ = fx.evaluate_g2_pack_inval_pair(
            "ext_realdevid_no_objtype", "reg", d_rep, bad_err,
            fs_key="hfsj", vol_caps={}, expected_fsid_pair=(16777241, 25)
        )
        self.assertTrue(any("entry_error mismatch" in f for f in f7))


class TestEvaluateG2EntriesIdentity(unittest.TestCase):
    @staticmethod
    def _entry(
        name: str,
        *,
        objtype: int,
        ftype: str,
        size: int,
        fileid: int | None,
        st_ino: int,
        file_ret: str = "0x00000007",
    ) -> dict[str, object]:
        return {
            "name": name,
            "bulk": {
                "ret": {"file": file_ret},
                "objtype": objtype,
                "fileid": fileid,
                "totalsize": size if objtype != 2 else None,
                "linkcount": 1 if objtype != 2 else None,
                "allocsize": 4096 if size > 0 else 0,
            },
            "single_status": "ok",
            "single_errno": 0,
            "bulk_single_match": True,
            "fstatat": {
                "errno": 0,
                "type": ftype,
                "st_ino": st_ino,
                "st_nlink": 1,
                "st_size": size,
                "st_blocks_bytes": 4096 if size > 0 else 0,
            },
        }

    def test_exfat_zero_byte_drift_allowed_only_for_zero_byte_reg(self) -> None:
        manifest = {
            "a": {"type": "reg", "size": 0},
            "nonempty.bin": {"type": "reg", "size": 16},
            "sub": {"type": "dir", "size": None},
            "sym": {"type": "lnk", "size": 1},
        }
        entries = [
            self._entry("a", objtype=1, ftype="reg", size=0, fileid=18446744073709551494, st_ino=18446744073709551611),
            self._entry("._a", objtype=1, ftype="reg", size=4096, fileid=10, st_ino=10),
            self._entry("nonempty.bin", objtype=1, ftype="reg", size=16, fileid=11, st_ino=11),
            self._entry("sub", objtype=2, ftype="dir", size=0, fileid=12, st_ino=12, file_ret="0x00000000"),
            self._entry("sym", objtype=5, ftype="lnk", size=1, fileid=13, st_ino=13),
        ]
        on_disk = set(manifest.keys()) | {"._a"}
        exfat_caps = {"persistent_object_ids_state": "valid_unsupported"}
        fails, _, eph, _ = fx.evaluate_g2_entries_identity(
            entries, manifest, on_disk, ["._a"],
            fs_key="exfat", vol_caps=exfat_caps, has_hardlinks=False
        )
        self.assertEqual(fails, [])
        self.assertEqual(len(eph), 1)
        self.assertEqual(eph[0]["name"], "a")

        # Same drift on a symlink must FAIL even on ExFAT
        bad_sym = list(entries)
        bad_sym[4] = self._entry("sym", objtype=5, ftype="lnk", size=1, fileid=13, st_ino=99)
        fails_sym, _, _, _ = fx.evaluate_g2_entries_identity(
            bad_sym, manifest, on_disk, ["._a"],
            fs_key="exfat", vol_caps=exfat_caps, has_hardlinks=False
        )
        self.assertTrue(any("entry sym: fileid 13 != st_ino 99" in f for f in fails_sym))

        # Zero fileid on 0-byte ExFAT file must FAIL
        bad_zero = list(entries)
        bad_zero[0] = self._entry("a", objtype=1, ftype="reg", size=0, fileid=0, st_ino=18446744073709551611)
        fails_zero, _, _, _ = fx.evaluate_g2_entries_identity(
            bad_zero, manifest, on_disk, ["._a"],
            fs_key="exfat", vol_caps=exfat_caps, has_hardlinks=False
        )
        self.assertTrue(any("missing or zero" in f for f in fails_zero))

        # Same 0-byte drift on APFS (persistent_object_ids_state=valid_supported) must FAIL
        fails_apfs, _, _, _ = fx.evaluate_g2_entries_identity(
            entries[:1] + entries[2:], manifest, set(manifest.keys()), [],
            fs_key="apfs",
            vol_caps={"persistent_object_ids_state": "valid_supported"},
            has_hardlinks=False,
        )
        self.assertTrue(any("entry a: fileid" in f for f in fails_apfs))


if __name__ == "__main__":
    unittest.main()
