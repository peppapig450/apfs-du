# Phase 0 Gate G2 Filesystem Investigation Report

**Date:** 2026-12-16
**Scope:** Independent root-cause investigation of Phase 0 Gate G2 discrepancies on Journaled HFS+ (`hfs`), ExFAT fixture creation failure (`exfat`), volume capability declarations, `getattrlistbulk(2)` `ERANGE` recovery semantics, and G2 harness experimental validity.
**Status:** Investigation complete (snapshot as of 2026-12-16, prior to follow-on probe, fixture, and design-document updates). Section 7 records the recommendations derived from this investigation.

---

## 1. Executive Summary

Independent reproduction, raw wire-buffer diagnostics, and primary-source inspection of XNU (`xnu-12377.1.9`) and HFS (`hfs-715.100.10`) establish clear root causes for all six investigated areas. The observed G2 failures do **not** stem from a wire-decoding defect in `tools/phase0/attr_decoder.hpp`; instead, they arise from a combination of **specific Darwin VFS and HFS+ kernel behaviors/bugs** and **harness defects/unverified assumptions**:

1. **HFS+J small-buffer `EINVAL` vs. `ERANGE` (HFS+ filesystem-specific implementation):** In `hfs_readdirattr_internal()` (`hfs_attrlist.c:304–312`), HFS+ computes `maxentries = uio_resid(uio) / (fixedblocksize + HFS_AVERAGE_NAME_SIZE)` and returns `EINVAL` whenever `maxentries < 1`. On the tested host, the transition from `EINVAL` to `ERANGE` occurred at `49 → 50 B` (`minimal`, 1-byte resolution), `73 → 74 B` (`base`, 1-byte resolution), and within `(132, 136]` (`full`, 4-byte step), matching `fixedblocksize + 22`. Omitting `ATTR_CMN_OBJTYPE` forces XNU to bypass `hfs_vnop_getattrlistbulk` and use VFS `readdirattr()`, completely eliminating `EINVAL`. Neither APFS nor ExFAT returns `EINVAL` for small buffers.
2. **HFS+J & ExFAT `FSOPT_PACK_INVAL_ATTRS` mismatch (XNU VFS bug):** In `vfs_attr_pack_internal()` (`vfs_attrlist.c:2894–2899, 3099–3104`), when `FSOPT_PACK_INVAL_ATTRS` is set, XNU temporarily sets `vap->va_supported = vap->va_active` to force packing of unsupported attributes, then masks `ab.actual` back against `ab.valid` for `commonattr`, `dirattr`, and `fileattr`—**but omits `ab.actual.forkattr &= ab.valid.forkattr`**. Consequently, on both HFS+J and ExFAT, `FSOPT_PACK_INVAL_ATTRS` falsely sets unsupported `ATTR_CMNEXT_*` bits in `returned.forkattr` and emits fabricated `0` values (`PRIVATESIZE`, `CLONEID`, `EXT_FLAGS`, `CLONE_REFCNT`) in both `getattrlistat` and `getattrlistbulk`. On ExFAT, `ATTR_FILE_RSRCLENGTH | ATTR_FILE_RSRCALLOCSIZE` (valid but non-native) also flip `0 → 1` under `FSOPT_PACK_INVAL_ATTRS`.
3. **HFS+J request-dependent `ATTR_CMNEXT_REALFSID` (XNU VFS bug) and `ATTR_CMNEXT_REALDEVID` bulk-vs-single split (HFS+ + harness interaction):**
   - `ATTR_CMNEXT_REALFSID` maps to `va_fsid64`. In `vattr_get_alt_data()` (`vfs_attrlist.c:2575–2577`), XNU clears unsupported `va_fsid64` from `va_active` only when `ATTR_CMN_FSID` is requested—not when `ATTR_CMNEXT_REALFSID` is requested alone. On HFS+J, requesting `ATTR_CMNEXT_REALFSID` alone causes `getattrlist_fixupattrs()` to strip it (`ext=0x00000000`), whereas adding `ATTR_CMN_FSID` (and *only* `ATTR_CMN_FSID`, not `ATTR_CMN_DEVID` or `ATTR_CMNEXT_REALDEVID`) causes it to be returned with the real `f_fsid`.
   - Additionally, `hfs_attrlist.c:1370` populates `va_devid` only when `ATTR_CMN_DEVID` is requested. Because the G2 harness's individual-mask sweep omits `ATTR_CMN_OBJTYPE`, it silently forced XNU out of `hfs_vnop_getattrlistbulk` into VFS `readdirattr()` and masked a real HFS+J bulk-vs-single discrepancy: with `ATTR_CMN_OBJTYPE` present and `ATTR_CMN_DEVID` absent, `getattrlistat` returns `ATTR_CMNEXT_REALDEVID` while `getattrlistbulk` omits it.
4. **Volume capability declarations (`ATTR_VOL_ATTRIBUTES` & `ATTR_VOL_CAPABILITIES`):**
   - XNU's `ATTR_VOL_ATTRIBUTES` handler (`vfs_attrlist.c:1613–1629`) never ORs `VFS_DFLT_ATTR_CMN_EXT` into `validattr.forkattr`. Thus HFS+J and ExFAT report `validattr.forkattr = 0` and `nativeattr.forkattr = 0` even though VFS synthesizes `ATTR_CMNEXT_NOFIRMLINKPATH`, `REALDEVID`, and `REALFSID`.
   - Conversely, all three tested APFS volumes (`/`, `/System/Volumes/Data`, and a disposable APFS sparse image) report `VOL_CAP_FMT_CLONE_MAPPING` as **valid-unsupported (`valid=1, cap=0`)**, even though `validattr.forkattr = nativeattr.forkattr = 0x00001ffc` and APFS returns `ATTR_CMNEXT_CLONEID` and `ATTR_CMNEXT_CLONE_REFCNT`. These two signals establish different guarantees (selector availability vs. volume-format capability) and must be reconciled empirically in Gate G4.
5. **ExFAT fixture creation failure (Harness bug, not a host/privilege limitation):** `scripts/run_phase0_fixtures.py:2327` passes `-volname APFSDuG2ExFAT` (13 characters), exceeding ExFAT's 11-character UTF-16 volume-label limit (`newfs_exfat(8)`). `newfs_exfat` exits with status `1` (`bad volume name`), which `hdiutil` misreports as `Operation not permitted` (`strerror(1)`). Changing only the volume name to 11 characters (`APFSDuExFAT`) allows unprivileged (`uid=501`) creation, attachment (via FSKit `exfat`), and full G2 probing of a disposable `GPTSPUD`/`SPARSE` ExFAT image—revealing two real ExFAT behaviors: OS-created `._*` AppleDouble sidecar files and within-scan `fileid`/`st_ino` drift specifically on 0-byte regular files (`UINT64_MAX - N`).
6. **Enumeration recovery after partial `ERANGE`:** On APFS, HFS+J, and FSKit ExFAT, `ERANGE` after partial enumeration (30 entries on APFS, 4 on HFS+J, 2 on ExFAT before hitting the 180-byte filename) leaves the kernel directory cursor unadvanced (`vfs_attrlist.c:4417–4428`). Growing the buffer to 64 KiB on the **same FD** resumed cleanly at `long_xxx...` with zero duplicates and zero omissions on all three filesystems, as did `lseek(fd, 0, SEEK_SET)` and closing/reopening the FD (`reopen_fd`). Because `getattrlistbulk(2)` only formally documents `lseek(0)` or reopen for restart after EOF—not cursor preservation after `ERANGE`—`reopen_fd` remains the required transactional baseline guarantee, while same-FD growth and `lseek(0)` are observational recovery strategies.

---

## 2. Experimental Environment and Source Revisions

### 2.1 Tested Host & Toolchain

| Field | Value |
|---|---|
| Date (local) | 2026-12-16 |
| Repository Revision | `7bbe8d7` (`7bbe8d7803ea5f506b748fcdbacba1436a186b0d`) |
| OS | macOS 26.7.3 (`BuildVersion 25G342`) |
| Kernel | `Darwin 25.6.0` (`root:xnu-12377.161.15.701.48~2/RELEASE_ARM64_T8103 arm64`) |
| Credentials | Unprivileged standard user (`uid=501`) |
| CLT SDK | `26.5` (`BuildVersion 25F70`), `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` (queried via `DEVELOPER_DIR="/Library/Developer/CommandLineTools" xcrun --show-sdk-version`) |
| Compiler | `/Library/Developer/CommandLineTools/usr/bin/clang++` — `Apple clang version 21.0.0 (clang-2100.1.1.101)` |
| Meson / Ninja | Meson `1.12.1`, Ninja `1.13.2`, configured with `--native-file apple-clt.ini` |
| Deployment Target | `mmacosx-version-min=15.0` |

### 2.2 Consulted Open-Source Implementation Revisions & Applicability Limits

| Repository | File | Revision / Tag | Commit Date |
|---|---|---|---|
| `apple-oss-distributions/xnu` | `bsd/vfs/vfs_attrlist.c` | `f6217f891ac0` (`xnu-12377.1.9`) | 2025-10-16 |
| `apple-oss-distributions/hfs` | `core/hfs_attrlist.c` | `d1bac2f062e6` (`hfs-715.100.10`) | 2026-04-17 |

**Applicability caveat:** The running kernel is `xnu-12377.161.15.701.48~2`, a later point release on the same `xnu-12377` major branch as `xnu-12377.1.9`, and the exact shipping HFS+ driver revision on macOS 26.7.3 is not directly exposed by `uname`. Source findings from these revisions are therefore treated as **behavior established from a specific implementation revision** and paired with direct behavioral verification on the running host. APFS and FSKit ExFAT implementations are not consulted in source form; all claims about APFS and ExFAT reflect **documented public API contracts** and **observed behavior on the tested host**.

---

## 3. Original Observations and Reproduction Methodology

### 3.1 Baseline Reproduction (Directly Reproducible via Repository & System Tools)

At repository revision `7bbe8d7`, configure and compile with the pinned CLT toolchain, verify unit tests, and run the unmodified G2 fixture harness:

```sh
meson setup build --native-file apple-clt.ini
meson compile -C build
meson test -C build --no-rebuild
python3 scripts/run_phase0_fixtures.py --gates g2 --out-dir /tmp/apfsdu-g2-repro
```

Observed baseline outcomes on macOS 26.7.3 (`25G342`, `uid=501`):
- **`G2_apfs`: `PASS`** — 33 manifest entries, `erange_sizes=[16, 24, 32, 48, 64, 96, 128, 192]`, `ok_sizes=[256, 512, 1024, 4096, 65536, 1048576]`, all 48 mask trials matched across bulk/single and `default`/`pack_inval`.
- **`G2_hfsj`: `FAIL` (24 failures total: `5 + 1 + 18`)** —
  - **5 `bulk_sweep` unexpected-errno failures:** `errno=22` (`EINVAL`) at `buf_size = 16, 24, 32, 48, 64` (while `96, 128, 192` returned `errno=34` / `ERANGE` after enumerating 4 entries).
  - **1 `bulk_sweep` assertion failure:** `expected ERANGE at 16/24 B, got erange_sizes=[96, 128, 192]`.
  - **18 `mask_sweep` decoded-mismatch failures:** `default vs pack_inval decoded mismatch` on `reg`, `dir`, and `lnk` (3 classes × 6 masks): `combined_full`, `ext_privatesize`, `ext_realfsid`, `ext_cloneid`, `ext_ext_flags`, and `ext_clone_refcnt`.
  - *(Additional baseline observation, non-failing on HFS+J):* `ATTR_CMNEXT_REALFSID` (`0x80`) was returned in `combined_full default` (`ext=0x000000e0`) but omitted in `ext_realfsid default` (`ext=0x00000000`).
- **`G2_exfat`: `INCONCLUSIVE`** — `hdiutil create (g2_exfat) failed (1): hdiutil: create failed - Operation not permitted`. Directly reproducible via the standalone system command in §4.4 (`hdiutil create ... -verbose -debug`).

### 3.2 Standalone Diagnostic Experiments (External Diagnostic Programs)

To isolate harness, VFS, filesystem, and environmental causes without modifying repository files during the investigation, additional targeted diagnostics were run at `uid=501` using temporary C++ and Python diagnostic programs external to the repository (compiled with the same CLT toolchain against `src/core/` and `tools/phase0/attr_decoder.hpp`, and operating only on freshly created, identity-verified disposable `hdiutil` sparse images that were detached and removed after each run). Their methodology, parameters, and verbatim evidence are preserved in §4 so another engineer can independently reimplement and verify them; selected controls and recovery probes are planned for inclusion in `tools/phase0/` in follow-on commits `6b`–`6c`:

1. **Threshold sweep (`getattrlistbulk` with `FSOPT_ATTR_CMN_EXTENDED`):** Fresh directory FD per size across 38 buffer sizes (`16`–`256 B`, with 1-byte steps around `48`–`52 B` and `72`–`76 B`, and 4-byte steps around `120`–`144 B`) on disposable APFS, HFS+J, and ExFAT images using four masks: `minimal_with_objtype`, `base_with_objtype`, `base_no_objtype`, and `full_with_objtype`.
2. **Extended-attribute raw wire matrix:** 14 mask combinations × 2 layouts (`default`, `FSOPT_PACK_INVAL_ATTRS`) × 2 APIs (`getattrlistat`, `getattrlistbulk`) on `reg_00.bin`, capturing raw wire hex bytes, returned masks, and decoded values via `tools/phase0/attr_decoder.hpp`.
3. **Mid-enumeration recovery trials:** 5 trials across 4 modes (`same_fd_grow` at `128 B` and `192 B`, `same_fd_lseek0` at `128 B`, `reopen_fd` at `128 B`, and offset-0 `same_fd_grow` at `64 B`) growing to `64 KiB` on APFS, HFS+J, and ExFAT.
4. **Volume capability queries:** `ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES | ATTR_VOL_ATTRIBUTES` on mount roots and subdirectories, both with and without `FSOPT_ATTR_CMN_EXTENDED`, on host `/` and `/System/Volumes/Data` plus disposable APFS, HFS+J, and ExFAT volumes.
5. **ExFAT 11-character volume-name check:** Running `run_g2_fs_experiment` and the standalone diagnostics above against a disposable `GPTSPUD`/`SPARSE` ExFAT image using an 11-character volume label (`APFSDuExFAT` / `APFSDuExF2`).

---

## 4. Findings and Supporting Evidence

### 4.1 HFS+J Insufficient-Buffer Behavior (`EINVAL` vs. `ERANGE`)

- **Documented public API guarantee:** `getattrlistbulk(2)` documents `[ERANGE]` as *"The buffer was too small"* and lists `[EINVAL]` only for bad `bitmapcount`, invalid attributes, volume attributes, or missing `ATTR_CMN_NAME`/`ATTR_CMN_RETURNED_ATTRS`. It does **not** document `EINVAL` for small buffers.
- **Implementation revision (`hfs-715.100.10`, `core/hfs_attrlist.c:267, 304–312` & `xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:4353–4356, 4417–4428`):**
  - `getattrlistbulk()` dispatches to `VNOP_GETATTRLISTBULK` only when `ATTR_CMN_OBJTYPE` is requested (and none of `UUID`/`GRPUUID`/`EXTENDED_SECURITY` are requested); otherwise it sets `error = ENOTSUP` and falls back to VFS `readdirattr()`.
  - `hfs_vnop_getattrlistbulk()` delegates to `hfs_readdirattr_internal()`, which computes a catalog batch-size estimate before reading any entries:
    ```c
    fixedblocksize = (sizeof(u_int32_t) + hfs_attrblksize(alist)); /* 4 bytes for length */
    maxentries = uio_resid(uio) / (fixedblocksize + HFS_AVERAGE_NAME_SIZE);
    ...
    if (maxentries < 1) {
        error = EINVAL;
        goto exit2;
    }
    ```
  - `hfs_attrblksize()` (`hfs_attrlist.c:1122–1192`) sums the sizes of `commonattr`, `dirattr`, and `fileattr` fields it recognizes—omitting `ATTR_CMN_RETURNED_ATTRS` (20 B), `ATTR_CMN_ERROR` (4 B), and all `forkattr` (`ATTR_CMNEXT_*`) fields.
  - Because `hfs_readdirattr_internal()` returns `error = EINVAL` (non-zero), XNU `getattrlistbulk()` (`vfs_attrlist.c:4422`: `else if (!error && !eofflag) error = ERANGE;`) does **not** convert it to `ERANGE` and returns `EINVAL` directly to userspace.
  - Once `buf_size >= fixedblocksize + HFS_AVERAGE_NAME_SIZE`, `maxentries >= 1`, so HFS+ reads entries and packs via `vfs_attr_pack()`. When an entry (such as the 180-byte `long_xxx...`, wire record length 256 B) does not fit, `vfs_attr_pack()` leaves `uio_resid` unchanged with `error == 0`, `count == 0`, and `eofflag == 0`, which XNU translates to `ERANGE`.
- **Observed behavior on tested host (macOS 26.7.3):**

| Mask | `hfs_attrblksize` + 4 (`fixedblocksize`) | Formula (`+ 22`) | HFS+J `max_EINVAL` | HFS+J `min_ERANGE` | HFS+J Cutoff Precision | APFS `max_EINVAL` | ExFAT `max_EINVAL` |
|---|---:|---:|---:|---:|---|---:|---:|
| `minimal_with_objtype` | `24 + 4 = 28 B` | `50 B` | `49 B` | `50 B` | Exact (1 B step) | None (`ERANGE` from `16 B`) | None (`ERANGE` from `16 B`) |
| `base_with_objtype` | `48 + 4 = 52 B` | `74 B` | `73 B` | `74 B` | Exact (1 B step) | None (`ERANGE` from `16 B`) | None (`ERANGE` from `16 B`) |
| `base_no_objtype` | *(bypasses HFS VNOP)* | None | **None** | `16 B` (`OK` at `72 B`) | Confirmed fallback | None (`ERANGE` from `16 B`) | None (`ERANGE` from `16 B`) |
| `full_with_objtype` | `108 + 4 = 112 B` | `134 B` | `132 B` | `136 B` | Bracketed `(132, 136]` (4 B step) | None (`ERANGE` from `16 B`) | None (`ERANGE` from `16 B`) |

- **Conclusion:** Confirmed **HFS+ filesystem-specific implementation behavior** (`maxentries < 1 → EINVAL`). Because `HFS_AVERAGE_NAME_SIZE` is an internal HFS+ heuristic rather than a public API guarantee, observed thresholds should be recorded as empirical observations rather than hardcoded as acceptance constants.

---

### 4.2 Extended Attribute Behavior (`FSOPT_PACK_INVAL_ATTRS`, `ATTR_CMNEXT_REALFSID` & `ATTR_CMNEXT_REALDEVID`)

#### A. `default` vs. `FSOPT_PACK_INVAL_ATTRS` discrepancy

- **Documented public API guarantee:** `getattrlist(2)` and `getattrlistbulk(2)` state that under `FSOPT_PACK_INVAL_ATTRS`, unsupported attributes are still packed with default/placeholder values, and *"The attributes actually returned can be determined by looking at the `attribute_set_t` structure returned for the `ATTR_CMN_RETURNED_ATTRS` attribute."* Unsupported attribute bits in `returned` **must remain 0**.
- **Implementation revision (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:2893–2900, 3097–3106`):**
  - When `return_valid && pack_invalid` and `!VATTR_ALL_SUPPORTED(vap)`:
    1. Line 2896 calls `getattrlist_fixupattrs(&ab.valid, vap, use_fork)` to clear unsupported bits from `ab.valid` (including `ab.valid.forkattr`).
    2. Line 2899 executes `vap->va_supported = vap->va_active;` so the packing routines pack every requested attribute.
    3. `attr_pack_common_extended()` (`vfs_attrlist.c:2425–2549`) checks `VATTR_IS_SUPPORTED(vap, ...)`—which is now **true**—packs the zeroed field from `vap`, and sets `ab.actual.forkattr |= ATTR_CMNEXT_*`.
    4. Lines 3099–3104 mask `ab.actual` back against `ab.valid`:
       ```c
       if (pack_invalid) {
           /* Only report the attributes that are valid */
           ab.actual.commonattr &= ab.valid.commonattr;
           ab.actual.dirattr &= ab.valid.dirattr;
           ab.actual.fileattr &= ab.valid.fileattr;
       }
       ```
       **`ab.actual.forkattr &= ab.valid.forkattr;` is omitted.**
- **Observed behavior on tested host (both HFS+J and FSKit ExFAT, `reg_00.bin`):**
  - On **both** HFS+J and ExFAT, for `ATTR_CMNEXT_PRIVATESIZE` (`0x0008`), `ATTR_CMNEXT_CLONEID` (`0x0100`), `ATTR_CMNEXT_EXT_FLAGS` (`0x0200`), and `ATTR_CMNEXT_CLONE_REFCNT` (`0x1000`), `default` omits the bit (`ret.ext=0x00000000`, decoded `null`), whereas `FSOPT_PACK_INVAL_ATTRS` sets the bit in `ret.ext` and emits a fabricated `0` value in both `getattrlistat` and `getattrlistbulk`.
  - **Verbatim wire hex excerpt (`ext_privatesize_plus_objtype`, `getattrlistat`, `reg_00.bin`, identical 56-byte wire records on both HFS+J and ExFAT):**
    ```text
    default    (56 B, ret.cmn=0x80000009, ret.ext=0x00000000, priv=null):
      38000000 09000080 00000000 00000000 00000000 00000000 14000000 0b000000 01000000 00000000 00000000 7265675f30302e62696e0000
    pack_inval (56 B, ret.cmn=0x80000009, ret.ext=0x00000008, priv=0):
      38000000 09000080 00000000 00000000 00000000 08000000 14000000 0b000000 01000000 00000000 00000000 7265675f30302e62696e0000
                                                   ^^ offset 20: returned.forkattr flipped 0x00 -> 0x08 with zero 8-byte payload
    ```
  - **Additional ExFAT `fileattr` observation:** On FSKit ExFAT in `combined_full` (`reg` and `lnk`), `bulk_ret.file` is `0x00000607` in `default` vs. `0x00003607` in `pack_inval` (`ATTR_FILE_RSRCLENGTH | ATTR_FILE_RSRCALLOCSIZE` = `0x3000`, which are in ExFAT's `validattr.file=0x362f` but **not** `nativeattr.file=0x0626`, flipping `0 → 1` with value `0`).
  - **Severity for `apfs-du`:** Under `FSOPT_PACK_INVAL_ATTRS`, a caller cannot distinguish an unsupported `ATTR_CMNEXT_*` attribute from a genuinely returned zero—directly violating *"Unknown is not zero"*.

#### B. Request-dependent availability of `ATTR_CMNEXT_REALFSID` (and `ATTR_CMNEXT_REALDEVID`)

- **Implementation revision (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:615–616, 2463–2497, 2575–2577` & `hfs-715.100.10`, `core/hfs_attrlist.c:1370–1379`):**
  - `getattrlist_common_extended_tab` maps `ATTR_CMNEXT_REALFSID` to `VATTR_BIT(va_fsid64)` and `ATTR_CMNEXT_REALDEVID` to `VATTR_BIT(va_devid)`.
  - `vattr_get_alt_data()` (`vfs_attrlist.c:2575–2577`) clears unsupported `va_fsid64` from `va_active` **only if `alp->commonattr & ATTR_CMN_FSID`**, ignoring `alp->forkattr & ATTR_CMNEXT_REALFSID`.
  - In `hfs_attrlist.c:1370–1379` (`vattr_data_for_common_attrs`, used by `hfs_vnop_getattrlistbulk`), HFS+ sets `va_devid` only when `ATTR_CMN_DEVID` is requested and `va_fsid64` only when `ATTR_CMN_FSID` is requested.
- **Observed behavior on tested host (HFS+J `reg_00.bin`):**

| Requested Mask (HFS+J) | Layout | `getattrlistat` `ret.ext` & value | `getattrlistbulk` `ret.ext` & value |
|---|---|---|---|
| `REALFSID` only | `default` | `0x00000000` (`null`) | `0x00000000` (`null`) |
| `REALFSID` only | `pack_inval` | `0x00000080` (`16777241:25`) | `0x00000080` (`16777241:25`) |
| `REALFSID` + `ATTR_CMN_OBJTYPE` | `default` | `0x00000000` (`null`) | `0x00000000` (`null`) |
| `REALFSID` + `ATTR_CMN_DEVID` | `default` | `0x00000000` (`null`) | `0x00000000` (`null`) |
| `REALFSID` + `REALDEVID` | `default` | `0x00000040` (`rdev=16777241`, `rfsid=null`) | `0x00000040` (`rdev=16777241`, `rfsid=null`) |
| **`REALFSID` + `ATTR_CMN_FSID`** | `default` | **`0x00000080` (`16777241:25`)** | **`0x00000080` (`16777241:25`)** |
| **`REALFSID` + `ATTR_CMN_FSID` + `OBJTYPE`** | `default` | **`0x00000080` (`16777241:25`)** | **`0x00000080` (`16777241:25`)** |
| `REALDEVID` only *(no `OBJTYPE`)* | `default` | `0x00000040` (`16777241`) | `0x00000040` (`16777241`) *(VFS fallback)* |
| **`REALDEVID` + `ATTR_CMN_OBJTYPE`** | `default` | **`0x00000040` (`16777241`)** | **`0x00000000` (`null`)** *(HFS VNOP)* |
| **`REALDEVID` + `CMN_DEVID` + `OBJTYPE`** | `default` | **`0x00000040` (`16777241`)** | **`0x00000040` (`16777241`)** |

- **Verbatim wire hex excerpt (`ext_realfsid_only` vs. `ext_realdevid_plus_objtype`, HFS+J `reg_00.bin`):**
  ```text
  ext_realfsid_only default    single (52 B, ret.ext=0x00000000): 340000000100008000000000000000000000000000000000100000000b00000000000000000000007265675f30302e62696e0000
  ext_realfsid_only pack_inval single (52 B, ret.ext=0x00000080): 340000000100008000000000000000000000000080000000100000000b00000019000001190000007265675f30302e62696e0000
  ext_realdevid_plus_objtype default single (52 B, ret.ext=0x40): 340000000900008000000000000000000000000040000000100000000b00000001000000190000017265675f30302e62696e0000
  ext_realdevid_plus_objtype default bulk   (56 B, ret.ext=0x00): 380000000900008000000000000000000000000000000000140000000b0000000100000000000000000000007265675f30302e62696e0000
  ```

On FSKit ExFAT, `REALFSID` (`16777239:24`) and `REALDEVID` (`16777239`) succeeded across all combinations in both `single` and `bulk`.

---

### 4.3 Volume Capability Declarations (`ATTR_VOL_ATTRIBUTES` & `ATTR_VOL_CAPABILITIES`)

- **Documented public API guarantee:** `getattrlist(2)` defines `ATTR_VOL_ATTRIBUTES` (`validattr` = supported attributes, `nativeattr` = natively supported), and `<sys/attr.h>` defines capability bits in `vol_capabilities_attr_t` as a three-state model: **valid-supported** (`valid=1, cap=1`), **valid-unsupported** (`valid=1, cap=0`), and **unknown** (`valid=0`).
  - `VOL_CAP_FMT_CLONE_MAPPING` (`0x04000000`): volume format supports full clone tracking.
  - `VOL_CAP_FMT_PERSISTENTOBJECTIDS` (`0x00000001`): object IDs persist across unmount/remount and support ID-based lookup (VolFS)—a **cross-mount persistence** guarantee, distinct from within-mount/within-scan ID stability.
  - `VOL_CAP_FMT_HARDLINKS` (`0x00000004`): volume supports hard links.
- **Implementation revision (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:683–686, 1613–1629`):** XNU defines `VFS_DFLT_ATTR_CMN_EXT`, but `ATTR_VOL_ATTRIBUTES` packing ORs only `VFS_DFLT_ATTR_CMN`, `_VOL`, `_DIR`, and `_FILE` into `validattr`—never `validattr.forkattr`. Passing `FSOPT_ATTR_CMN_EXTENDED` on a volume attribute query had no effect on APFS, HFS+J, or ExFAT.
- **Observed behavior on tested host (macOS 26.7.3):**

| Volume | `caps_fmt` / `valid_fmt` | `CLONE_MAPPING` | `PERSISTENTOBJECTIDS` | `HARDLINKS` | `validattr.fork` / `nativeattr.fork` | `ATTR_CMNEXT_*` returned (`combined_full default`, `reg`) |
|---|---|---|---|---|---|---|
| APFS `/` (System) | `0x039b6edf` / `0x07ffffff` | **valid-unsupported** (`1/0`) | valid-supported (`1/1`) | valid-supported (`1/1`) | `0x00001ffc` / `0x00001ffc` | `0x000013c8` (+ `NOFIRMLINKPATH` when requested) |
| APFS `/System/Volumes/Data` | `0x019b6edf` / `0x07ffffff` | **valid-unsupported** (`1/0`) | valid-supported (`1/1`) | valid-supported (`1/1`) | `0x00001ffc` / `0x00001ffc` | `0x000013e8` |
| APFS disposable sparse image | `0x009b6edf` / `0x07ffffff` | **valid-unsupported** (`1/0`) | valid-supported (`1/1`) | valid-supported (`1/1`) | `0x00001ffc` / `0x00001ffc` | `0x000013e8` (`bulk` & `single`) |
| HFS+J disposable sparse image | `0x001d6e9f` / `0x007d7fff` | **unknown** (`valid=0`) | valid-supported (`1/1`) | valid-supported (`1/1`) | `0x00000000` / `0x00000000` | `0x000000e0` (`bulk` & `single`) |
| FSKit ExFAT disposable image | `0x00402e22` / `0x00ffffff` | **unknown** (`valid=0`) | **valid-unsupported** (`1/0`) | **valid-unsupported** (`1/0`) | `0x00000000` / `0x00000000` | `bulk`: `0x000000c0`; `single`: `0x000000e0` |

- **Key takeaways:**
  1. `validattr.forkattr == 0` does **not** mean VFS-synthesized extended attributes (`NOFIRMLINKPATH`, `REALDEVID`, `REALFSID`) are unavailable.
  2. On macOS 26.7.3 APFS, `VOL_CAP_FMT_CLONE_MAPPING` is **valid-unsupported (`1/0`)** while `validattr.forkattr = nativeattr.forkattr = 0x00001ffc` and `CLONEID`/`CLONE_REFCNT` are returned. Why APFS leaves `VOL_CAP_FMT_CLONE_MAPPING` unset is an **unresolved question**; Gate G4 must evaluate `CLONEID`/`CLONE_REFCNT` accuracy empirically alongside `VOL_CAP_FMT_CLONE_MAPPING`.
  3. On FSKit ExFAT, `bulk` omits `ATTR_FILE_RSRCLENGTH` (`0x1000`), `ATTR_FILE_RSRCALLOCSIZE` (`0x2000`), and `ATTR_CMNEXT_NOFIRMLINKPATH` (`0x20`) that `single` returns (`file=0x0607, ext=0xc0` vs. `file=0x3607, ext=0xe0`).

---

### 4.4 ExFAT Fixture Creation (`Operation not permitted`) & Unprivileged Feasibility

- **Reproduction command:**
  ```sh
  hdiutil create -size 128m -type SPARSE -layout GPTSPUD -fs ExFAT \
    -volname APFSDuG2ExFAT -verbose -debug /tmp/exfat_test
  ```
- **Verbatim failure excerpt:**
  ```text
  format: about to formatDevEntry:/dev/disk4s1 executable:/System/Library/Filesystems/exfat.fs/Contents/Resources/newfs_exfat arguments:(
      "-v",
      APFSDuG2ExFAT
  )
  newfs_exfat: APFSDuG2ExFAT: bad volume name, conatins invalid characters.
  format: formatDevEntry: returned 1
  ...
  DIHLDiskImageCreate() returned 1
  hdiutil: create: returning 1
  hdiutil: create failed - Operation not permitted
  ```
- **Documented contract (`newfs_exfat(8)`):**
  - `-v volume-name`: *"The name will be converted to UTF-16, and must be no longer than 11 UTF-16 characters."*
  - `DIAGNOSTICS`: *"Exit status is 0 on success and 1 on error."*
- **Root cause:** **Harness defect** (`scripts/run_phase0_fixtures.py:2327`). `APFSDuG2ExFAT` is 13 characters (> 11). `newfs_exfat` rejected the label and exited `1`, and `hdiutil` formatted child exit code `1` as POSIX `EPERM` (`Operation not permitted`).
- **Feasibility verified:** Using the exact same unprivileged `hdiutil create -size 128m -type SPARSE -layout GPTSPUD -fs ExFAT` command with an 11-character label (`APFSDuExFAT`), creation, attachment (`exfat, local, nodev, nosuid, noowners, noatime, nobrowse, fskit`), verification, probing, and detachment all succeeded at `uid=501` with no alternative formatting procedure and no elevated privileges.
- **New FSKit ExFAT behavioral observations (macOS 26.7.3; unverified on `macos-15`):**
  1. **AppleDouble `._*` sidecar files:** Populating 29 entries in `run_g2_fs_experiment` produced 58 enumerated entries (29 manifest entries + 29 `._*` sidecars). In the isolated recovery fixture (26 entries without symlinks), 52 entries appeared (26 + 26 `._*`).
  2. **Within-scan `fileid`/`st_ino` drift on 0-byte regular files:** All five 0-byte regular files (`a`, `reg_00.bin`, `reg_06.bin`, `reg_12.bin`, `reg_18.bin`) received high synthetic IDs (`18446744073709551490`–`18446744073709551494` in `bulk` vs. `18446744073709551551`–`18446744073709551611` in `fstatat`) that drifted across lookups and reopen (`reopen_id_stable=False`). All 24 non-empty regular files, directories, and symlinks had small positive matching IDs (`fileid == st_ino`, e.g., `._a → 10`, `._long_xxx... → 11`, `long_xxx... → 12`). Note that `VOL_CAP_FMT_PERSISTENTOBJECTIDS == 0` alone only declares lack of cross-mount persistence; the within-scan 0-byte drift is an independent empirical observation (and ExFAT declares `VOL_CAP_FMT_HARDLINKS == 0`, so hard-link deduplication does not apply).

---

### 4.5 Enumeration Recovery After Partial `ERANGE`

- **Documented public API guarantee (`getattrlistbulk(2)`):** Documents `lseek(dirfd, 0, SEEK_SET)` or closing/reopening `dirfd` to restart iteration after EOF (`0`). It does **not** formally guarantee cursor preservation after `ERANGE` (or `EINVAL`), nor same-FD resumption after `ERANGE`.
- **Implementation revision (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:4331–4339, 4417–4428` & `hfs-715.100.10`, `core/hfs_attrlist.c:492–498, 528–578`):**
  - `getattrlistbulk()` updates `fvdata->fv_offset` and `fp->fp_glob->fg_offset` **only** when `count > 0`; on `ERANGE` (`count == 0, error == 0, !eofflag`), the saved offset is left unchanged.
  - In `readdirattr()`, `direntry_done(fvd)` runs only after `uiomove()` succeeds; in `hfs_readdirattr_internal()`, when `actualcount == 0`, the prior `dirhint` at `index - 1` is re-inserted.
  - `lseek(dirfd, 0, SEEK_SET)` zeroes `fg_offset`, causing `vfs_attrlist.c:4331` to reset `fv_offset = 0`, free `fv_buf`, and clear `fv_eofflag`.
- **Observed behavior on tested host (macOS 26.7.3; APFS & HFS+J = 33-entry fixture, ExFAT = 26-entry + 26 `._*` = 52-entry fixture):**

| Filesystem | Strategy (Classification) | Init Buf | Pre-Error (`batches / entries / errno`) | Post-Recovery (`64 KiB`: `entries / errno`) | Overlap | Union Unique / Actual Dir | First Post-Recovery Entry |
|---|---|---:|---|---:|---:|---:|---|
| APFS | `reopen_fd` *(required baseline)* | 128 B | `30 / 30 / ERANGE(34)` | `33 / 0` | `30` | `33 / 33` | `sub_empty` |
| APFS | `same_fd_grow` *(observational)* | 128 B | `30 / 30 / ERANGE(34)` | `3 / 0` | `0` | `33 / 33` | `long_xxx...` |
| APFS | `same_fd_grow` *(observational)* | 192 B | `15 / 30 / ERANGE(34)` | `3 / 0` | `0` | `33 / 33` | `long_xxx...` |
| APFS | `same_fd_grow` *(offset-0 obs.)* | 64 B | `0 / 0 / ERANGE(34)` | `33 / 0` | `0` | `33 / 33` | `sub_empty` |
| APFS | `same_fd_lseek0` *(observational)* | 128 B | `30 / 30 / ERANGE(34)` | `33 / 0` (`lseek=0`) | `30` | `33 / 33` | `sub_empty` |
| HFS+J | `reopen_fd` *(required baseline)* | 128 B | `4 / 4 / ERANGE(34)` | `33 / 0` | `4` | `33 / 33` | `a` |
| HFS+J | `same_fd_grow` *(observational)* | 128 B | `4 / 4 / ERANGE(34)` | `29 / 0` | `0` | `33 / 33` | `long_xxx...` |
| HFS+J | `same_fd_grow` *(observational)* | 192 B | `2 / 4 / ERANGE(34)` | `29 / 0` | `0` | `33 / 33` | `long_xxx...` |
| HFS+J | `same_fd_grow` *(offset-0 obs.)* | 64 B | `0 / 0 / EINVAL(22)` | `33 / 0` | `0` | `33 / 33` | `a` |
| HFS+J | `same_fd_lseek0` *(observational)* | 128 B | `4 / 4 / ERANGE(34)` | `33 / 0` (`lseek=0`) | `4` | `33 / 33` | `a` |
| ExFAT | `reopen_fd` *(required baseline)* | 128 B | `2 / 2 / ERANGE(34)` | `52 / 0` | `2` | `52 / 52` | `a` |
| ExFAT | `same_fd_grow` *(observational)* | 128 B | `2 / 2 / ERANGE(34)` | `50 / 0` | `0` | `52 / 52` | `long_xxx...` |
| ExFAT | `same_fd_grow` *(observational)* | 192 B | `1 / 2 / ERANGE(34)` | `50 / 0` | `0` | `52 / 52` | `long_xxx...` |
| ExFAT | `same_fd_grow` *(offset-0 obs.)* | 64 B | `0 / 0 / ERANGE(34)` | `52 / 0` | `0` | `52 / 52` | `a` |
| ExFAT | `same_fd_lseek0` *(observational)* | 128 B | `2 / 2 / ERANGE(34)` | `52 / 0` (`lseek=0`) | `2` | `52 / 52` | `a` |

- **Conclusion:** On macOS 26.7.3 across APFS, HFS+J, and FSKit ExFAT, both continuation and restart strategies yielded complete, duplicate-free results under their respective semantics:
  - **Continuation (`same_fd_grow`):** Pre-error entries and post-recovery entries were strictly disjoint (`overlap == 0`), so the combined stream (`pre + post`) contained every directory entry exactly once with zero duplicates and zero omissions.
  - **Restart (`reopen_fd` and `same_fd_lseek0`):** Restarting from offset `0` intentionally re-enumerated the pre-error entries (`overlap == pre_count`), and the restarted pass itself was complete and duplicate-free (requiring callers to transactionally discard pre-error partial entries before committing the restarted pass).
  - Because `getattrlistbulk(2)` does not formally guarantee cursor preservation after `ERANGE`, `docs/APFS-DISK-USAGE-DESIGN.md` §5 item 4 should clarify that `ERANGE` can occur **mid-enumeration** (not only on an empty buffer) and retain **transactional directory-batch semantics** (`reopen_fd` / discard-and-reconcile).

---

### 4.6 Experimental Validity Audit of Existing G2 Implementation

| Component | Classification | Finding & Impact |
|---|---|---|
| `tools/phase0/attr_decoder.hpp` | **No confirmed defect** | `ByteCursor` decoding, alignment/bounds/NUL validation, and `default`/`pack_inval` layout handling all functioned accurately on real APFS, HFS+J, and ExFAT buffers. |
| `scripts/run_phase0_fixtures.py:2327` | **Confirmed harness defect** | `volname="APFSDuG2ExFAT"` (13 chars > 11-char ExFAT limit) caused `G2_exfat` creation failure and `INCONCLUSIVE` verdict. |
| `tools/phase0/probe/g2_enumeration.cpp:627` | **Confirmed experimental-design defect** | Individual-mask sweep omits `ATTR_CMN_OBJTYPE` for `cmn_*` and `ext_*` cases, silently bypassing `VNOP_GETATTRLISTBULK` (`vfs_attrlist.c:4355`) and hiding the HFS+J bulk-vs-single `ATTR_CMNEXT_REALDEVID` split. |
| `tools/phase0/probe/g2_enumeration.cpp:514–525` | **Confirmed probe selection defect** | `rep_reg` picks the first `VREG` in bulk order (`"a"`, 0 bytes on ExFAT), causing spurious `fileid` drift failures in `combined_minimal`/`combined_base` and risking selecting a `._*` sidecar. |
| `tools/phase0/probe/g2_enumeration.cpp:694–755, 798–830` & `scripts/run_phase0_fixtures.py:1384–1394` | **Evidence retention limitation** | `mask_sweep` discards decoded values; `entries_json` omits `realfsid`/`devid`/`fsid`/`chgtime`; `run_phase0_fixtures.py` truncates `entries` to 5 samples and drops `bulk_sweep` names (and `g2_enumeration.cpp:580` omits `names` on non-`ok` trials). |
| `scripts/run_phase0_fixtures.py:1144–1145` | **Unverified assumption in acceptance** | Hardcodes `ERANGE` at `16 B` and `24 B` on all filesystems, rejecting legitimate HFS+ `EINVAL` (`maxentries < 1`). |
| `scripts/run_phase0_fixtures.py:1218–1221` | **Conflated kernel bug & decoder check** | Asserts `default_vs_pack_inval_match == True` on non-APFS volumes despite XNU's `vfs_attr_pack_internal` `forkattr` bug (and ExFAT's non-native `RSRCLENGTH`/`RSRCALLOCSIZE` flip). |
| `scripts/run_phase0_fixtures.py:1134, 1241, 1274` | **Missing non-APFS fixture controls** | Does not capture actual populated directory entries (including `._*` AppleDouble sidecars on ExFAT) and asserts `fileid == st_ino` across lookups even on 0-byte ExFAT files. |
| `tools/phase0/probe/g2_enumeration.cpp:328` | **Minor API-contract deviation** | Queries `ATTR_VOL_CAPABILITIES`/`ATTR_VOL_ATTRIBUTES` on `manifest_dir` rather than the mount point (`f_mntonname`). |
| `tools/phase0/probe/g2_enumeration.cpp` (overall) | **Missing recovery control** | Never tests mid-enumeration `ERANGE` recovery (`reopen_fd` vs. `same_fd_grow` vs. `lseek(0)`). |
| `tests/test_phase0_g2_decoder.cpp` | **Synthetic-vs-kernel gap** | Synthetic `pack_inval` unit tests exercise the documented contract (unsupported `forkattr` bits cleared), not XNU's `vfs_attr_pack_internal` bug. |

---

## 5. Confirmed Implementation Defects

### 5.1 External (Darwin / XNU / HFS+) Defects & Quirks
1. **XNU `vfs_attr_pack_internal()` (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:3099–3104`):** Missing `ab.actual.forkattr &= ab.valid.forkattr;` under `FSOPT_PACK_INVAL_ATTRS`, falsely setting unsupported `ATTR_CMNEXT_*` bits with fabricated zero values (confirmed on macOS 26.7.3 on both HFS+J and ExFAT).
2. **XNU `vattr_get_alt_data()` (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:2575–2577`):** Checks `ATTR_CMN_FSID` but omits `ATTR_CMNEXT_REALFSID` when clearing unsupported `va_fsid64`, causing request-dependent omission of `ATTR_CMNEXT_REALFSID` on HFS+J.
3. **HFS+ `hfs_readdirattr_internal()` (`hfs-715.100.10`, `core/hfs_attrlist.c:304–312`):** Returns `EINVAL` instead of `ERANGE` when `uio_resid < fixedblocksize + HFS_AVERAGE_NAME_SIZE`.
4. **HFS+ `vattr_data_for_common_attrs()` (`hfs-715.100.10`, `core/hfs_attrlist.c:1370–1379`):** Populates `va_devid`/`va_fsid64` only when `ATTR_CMN_DEVID`/`ATTR_CMN_FSID` are requested.
5. **XNU `ATTR_VOL_ATTRIBUTES` (`xnu-12377.1.9`, `bsd/vfs/vfs_attrlist.c:1616–1619`):** Never ORs `VFS_DFLT_ATTR_CMN_EXT` into `validattr.forkattr`.

### 5.2 Repository (Phase 0 Harness / Probe) Defects
1. **`scripts/run_phase0_fixtures.py:2327`:** 13-character ExFAT volume name (`APFSDuG2ExFAT`) violates `newfs_exfat(8)`'s 11-character limit.
2. **`tools/phase0/probe/g2_enumeration.cpp:627`:** Omission of `ATTR_CMN_OBJTYPE` in individual-mask bulk tests bypasses `VNOP_GETATTRLISTBULK`.
3. **`tools/phase0/probe/g2_enumeration.cpp:514–525`:** Representative `VREG` selection does not skip 0-byte or `._*` entries.
4. **`tools/phase0/probe/g2_enumeration.cpp:694–755, 798–830`:** `entries_json` omits `realfsid`/`devid`/`fsid`/`chgtime`, and `mask_sweep` discards decoded values.

---

## 6. Architectural Implications for `apfs-du`

1. **Never use `FSOPT_PACK_INVAL_ATTRS` in production:** Already specified in §3, now reinforced as a hard correctness invariant against XNU's `returned.forkattr` zero-fabrication bug.
2. **Always pair `ATTR_CMNEXT_REALFSID` with `ATTR_CMN_FSID` and `ATTR_CMNEXT_REALDEVID` with `ATTR_CMN_DEVID`:** Prevents silent omission of real volume identity on HFS+ and similar filesystems.
3. **Always include `ATTR_CMN_OBJTYPE` in production `getattrlistbulk` masks:** Ensures dispatch to native `VNOP_GETATTRLISTBULK` instead of per-vnode VFS `readdirattr()` emulation.
4. **Separate volume capability states (`valid-supported`, `valid-unsupported`, `unknown`) from attribute availability:**
   - Do not gate APFS clone metadata solely on `VOL_CAP_FMT_CLONE_MAPPING` (observed `valid-unsupported` on macOS 26.7.3 APFS while `CLONEID`/`CLONE_REFCNT` are returned; reconcile in Gate G4).
   - Do not infer `ATTR_CMNEXT_*` unavailability from `validattr.forkattr == 0`.
   - Do not assume within-scan `fileid` stability on filesystems with `VOL_CAP_FMT_PERSISTENTOBJECTIDS == 0` (empirically falsified for 0-byte files on FSKit ExFAT).
5. **Preserve transactional recovery semantics for mid-enumeration `ERANGE`:** Clarify in §5 that `ERANGE` can occur mid-enumeration after prior batches succeeded; retain transactional reopen/discard-and-reconcile semantics rather than treating same-FD `ERANGE` resumption as a guaranteed Darwin API contract.
6. **Account for OS-generated AppleDouble `._*` entries on non-native filesystems:** Production accounting treats `._*` files as real regular files occupying real disk space; test oracles must capture actual populated directory contents explicitly so omissions cannot hide behind optional sidecar filters.

---

## 7. Recommended Changes (Snapshot at Investigation Completion)

1. **`scripts/run_phase0_fixtures.py`:** Fix ExFAT `volname` to ≤11 chars; capture actual populated directory contents (verifying any extra entries beyond the logical manifest are `._<manifest_name>`); enforce `EINVAL* → ERANGE+ → OK+` monotonicity on HFS+J without hardcoding `74`; restrict known `pack_inval` anomalies strictly to substantiated `forkattr` bits (and ExFAT non-native `RSRCLENGTH`/`RSRCALLOCSIZE`) with verified zero/real values; enforce strict `fileid == st_ino` on all persistent-ID volumes and on non-empty files, dirs, and symlinks on ExFAT; retain full `entries` and pre-`ERANGE` names.
2. **`tools/phase0/probe/g2_enumeration.cpp` & `tools/phase0/phase0_probe.cpp`:** Query `vol_caps` on mount root (`fstatfs` → `f_mntonname`) and export `persistent_object_ids_*`/`hardlinks_*`; include `ATTR_CMN_OBJTYPE` in individual-mask cases plus targeted `REALFSID`/`REALDEVID` control masks; skip `._*` and 0-byte files for `rep_reg`; serialize decoded values in `mask_sweep` and `realfsid`/`devid`/`fsid`/`chgtime` in `entries_json`; add `g2-recovery` mid-enumeration recovery probe.
3. **`docs/APFS-DISK-USAGE-DESIGN.md`:** Incorporate substantiated findings into §3, §5 item 4, §11 G2 row, and a compact `E3` evidence entry in §13 cross-referencing this report.
4. **`docs/phase0-evidence-ledger.md`:** Update after `6b`–`6c` land and CI (`macos-15`, `macos-latest`) runs complete.

---

## 8. Remaining Uncertainties and Proposed Follow-Up Experiments

1. **Why APFS reports `VOL_CAP_FMT_CLONE_MAPPING` as `valid-unsupported (1/0)` on macOS 26.7.3:** Closed-source APFS behavior; test on CI `macos-15`/`macos-latest` and on a disposable APFS image *after* creating `clonefile(2)` clones (Gate G4).
2. **macOS 15 (`macos-15` CI runner) and network filesystems (`smbfs`/`nfs`):** Verify whether XNU's `FSOPT_PACK_INVAL_ATTRS` `forkattr` bug, `REALFSID` pairing requirement, and FSKit ExFAT behaviors reproduce on macOS 15.x; verify `smbfs`/`nfs` recovery behavior if a test mount is available.
3. **Trigger for `._*` AppleDouble creation on FSKit ExFAT:** Inspect `xattr -l` on newly created ExFAT files (e.g., `com.apple.provenance` or macOS metadata) to confirm what causes AppleDouble creation even for plain `open(..., "wb")` + `fsync()`.

---

## 9. Primary-Source References

- **Local CLT SDK Header:** `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/attr.h` (SDK `26.5`, `25F70`) — `FSOPT_PACK_INVAL_ATTRS`, `ATTR_CMNEXT_*`, `VOL_CAP_FMT_*`, `ATTR_BULK_REQUIRED`.
- **Local Manual Pages:** `getattrlist(2)`, `getattrlistbulk(2)`, `hdiutil(1)`, `newfs_exfat(8)` (macOS 26.7.3).
- **XNU Source (`apple-oss-distributions/xnu`, commit `f6217f891ac0`, tag `xnu-12377.1.9`):** [`bsd/vfs/vfs_attrlist.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0/bsd/vfs/vfs_attrlist.c) — `getattrlist_common_extended_tab` (L610–623), `VFS_DFLT_ATTR_CMN_EXT` (L683–686), `getattrlist_fixupattrs` (L862–926), `ATTR_VOL_ATTRIBUTES` packing (L1613–1629), `attr_pack_common_extended` (L2425–2550), `vattr_get_alt_data` (L2575–2577), `vfs_attr_pack_internal` (L2868–3106), `readdirattr` (L4000–4180), `getattrlistbulk` (L4204–4439).
- **HFS Source (`apple-oss-distributions/hfs`, commit `d1bac2f062e6`, tag `hfs-715.100.10`):** [`core/hfs_attrlist.c`](https://github.com/apple-oss-distributions/hfs/blob/d1bac2f062e6/core/hfs_attrlist.c) — `hfs_vnop_getattrlistbulk` (L157–178), `hfs_readdirattr_internal` (L189–335, L462–585), `hfs_attrblksize` (L1122–1192), `vattr_data_for_common_attrs` (L1346–1430).
