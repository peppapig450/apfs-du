# Phase 0 Evidence Ledger

Versioned empirical ledger for `apfs-du` Phase 0 validation gates (G1–G9), per [docs/APFS-DISK-USAGE-DESIGN.md](APFS-DISK-USAGE-DESIGN.md) §11.

Evidence tags follow §1 of the design doc:
- `[EMPIRICALLY TESTED]` — observed directly on a recorded host/build/revision with verbatim output captured below.
- `[UNVERIFIED — PHASE 0 GATE]` — required experiment not yet executed or incomplete; gate remains `OPEN`.

> [!NOTE]
> All entries in this baseline are **read-only host probes** on standard system paths (`/`, `/bin`, `/System/Volumes/Data`, `/Applications`, `/Users`, `/System/Volumes/Data/Users`). No `hdiutil` sparse-image mutations, CI runner checks, or personal user-directory scans have been executed yet.

---

## 1. Host, Toolchain & Source Context

| Field | Value |
|---|---|
| Date (local) | 2026-12-12 |
| OS | macOS 26.7.3 (`BuildVersion 25G342`) |
| Architecture | `arm64` |
| Toolchain Configuration | Command Line Tools via `--native-file apple-clt.ini` (`~/.local/share/meson/native/apple-clt.ini`) |
| Compiler | `/Library/Developer/CommandLineTools/usr/bin/clang++` — `Apple clang version 21.0.0 (clang-2100.1.1.101)` (`Target: arm64-apple-darwin25.6.0`) |
| Linker | `ld64 1267` (`/Library/Developer/CommandLineTools/usr/bin/ld`) |
| Build System | Meson `1.12.1` (Ninja `1.13.2`) |
| CLT SDK (`DEVELOPER_DIR=/Library/Developer/CommandLineTools xcrun --show-sdk-version`) | `26.5` (`BuildVersion 25F70`, `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk -> MacOSX26.5.sdk`) |
| Mach-O Recorded SDK (`vtool -show-build`) | `26.5` (matches CLT SDK) |
| Source Revision | `133ff64` (clean working tree prior to updating this ledger) |
| Credentials | Unprivileged standard user (`uid=501`) |
| Build Action | Compiled CLT build (`meson compile -C build`, 0 warnings under `-Wall -Wextra -Wpedantic -Werror`, configured with `--native-file apple-clt.ini`) and verified via `scripts/verify_phase0_gate.py` (default + ASan/UBSan, `clang-format`, `run-clang-tidy`) |

**SDK query note:** Bare `xcrun --show-sdk-version` fails on this host (`SDK "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" cannot be located`) because `xcode-select -p` points to `/Applications/Xcode.app/Contents/Developer`. The Meson native file `apple-clt.ini` avoids implicit Xcode discovery by pinning `/Library/Developer/CommandLineTools/usr/bin/clang++` and `-isysroot /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`, and CLT SDK metadata is queried with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`.

---

## 2. Mach-O & ABI Contract Verification

`[EMPIRICALLY TESTED]` Target: `build/phase0_probe` (source revision `133ff64`, built with CLT Apple clang `21.0.0` + `MacOSX26.5.sdk`).

| Check | Command | Observed Result | Outcome |
|---|---|---|---|
| Architecture | `lipo -archs build/phase0_probe` | `arm64` | **PASS** |
| Linked Dylibs | `otool -L build/phase0_probe` | `/usr/lib/libc++.1.dylib` (compat 1.0.0, current 2100.43.0); `/usr/lib/libSystem.B.dylib` (compat 1.0.0, current 1356.0.0) | **PASS** (standard Apple system libraries only; zero private SPI or third-party dylibs) |
| Build Version / Min OS | `vtool -show-build build/phase0_probe` | `LC_BUILD_VERSION`: `platform MACOS`, `minos 15.0`, `sdk 26.5`, `tool LD`, `version 1267.0` | **PASS** (`minos 15.0` confirmed; `sdk 26.5` matches CLT `MacOSX26.5.sdk`) |

---

## 3. Root Mount Context (`fstatfs_sampler /`)

`[EMPIRICALLY TESTED]` Command: `./build/fstatfs_sampler /` → exit code `0`.

| Field | Value |
|---|---|
| `path` | `/` |
| `f_fstypename` | `apfs` |
| `f_mntonname` | `/` |
| `f_fsid` | `0x01000013:0x0000001a(16777235,26)` |
| `f_bsize` | `4096` |
| `f_blocks` | `59840624` |
| `f_bfree` / `f_bavail` | `3531543` / `3531543` (`14465200128` bytes) |

---

## 4. Read-Only Host Baseline Observations (G1, G2, G5)

All rows below are `[EMPIRICALLY TESTED]` from `./build/phase0_probe` (exit code `0`) on `macOS 26.7.3 (25G342)`, `arm64`, CLT SDK `26.5 (25F70)`, source revision `133ff64`, credentials `uid=501`.

### 4.1 G1 — Nonmaterialization and Atime Guards (Read-Only Setter/Readback)

| Case | Actor / Scope | Acquisition Path | Requested Policy | Observed Readback / `errno` | Outcome |
|---|---|---|---|---|---|
| G1-host-1 | `main` / `IOPOL_SCOPE_PROCESS` | `setiopolicy_np` + `getiopolicy_np` (before any path lookup) | `IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES` = `1` (`OFF`); `IOPOL_TYPE_VFS_ATIME_UPDATES` = `1` (`OFF`) | `readback=1` for both, `errno=0` | **PASS** (setter/readback) |
| G1-host-2 | `main` / `IOPOL_SCOPE_THREAD` | `setiopolicy_np` + `getiopolicy_np` (before any path lookup) | `MATERIALIZE_DATALESS_FILES=1`, `ATIME_UPDATES=1` | `readback=1` for both, `errno=0` | **PASS** (setter/readback) |
| G1-host-3 | `worker` (`std::thread`) / `IOPOL_SCOPE_PROCESS` | `getiopolicy_np` | Verify inherited process-scope policies (`1`, `1`) | `readback=1` for both, `errno=0` | **PASS** (process scope visible to worker) |
| G1-host-4 | `worker` (`std::thread`) / `IOPOL_SCOPE_THREAD` | `setiopolicy_np` + `getiopolicy_np` | `MATERIALIZE_DATALESS_FILES=1`, `ATIME_UPDATES=1` | `readback=1` for both, `errno=0` | **PASS** (worker thread guard established) |

### 4.2 G2 — Base ABI, Enumeration and Wire Layout (Read-Only System Volume Sample)

Requested masks (`tools/phase0/phase0_probe.cpp`):
- **Single (`single_req`):** `cmn=0x82040009` (`RETURNED_ATTRS | NAME | OBJTYPE | FLAGS | FILEID`), `dir=0x00000004` (`DIR_MOUNTSTATUS`), `file=0x00000007` (`LINKCOUNT | TOTALSIZE | ALLOCSIZE`), `ext=0x000013c8` (`PRIVATESIZE | REALDEVID | REALFSID | CLONEID | EXT_FLAGS | CLONE_REFCNT`), options `FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW` (+ `FSOPT_PACK_INVAL_ATTRS` in `pack_inval`).
- **Bulk (`bulk_req`):** `single_req` with `cmn |= ATTR_CMN_ERROR` (`cmn=0xa2040009`), options `FSOPT_ATTR_CMN_EXTENDED` (+ `FSOPT_PACK_INVAL_ATTRS` in `pack_inval`).

| Case | Mount / Target | Acquisition Path | Requested Mask (`cmn,dir,file,ext`) | Returned Mask (`cmn,dir,file,ext`) | Decoded Values / `errno` | Outcome |
|---|---|---|---|---|---|---|
| G2-host-1 | APFS `/` · `/bin/ls` (`VREG`) | `getattrlist` (`default`) | `0x82040009, 0x00000004, 0x00000007, 0x000013c8` | `0x82040009, 0x00000000, 0x00000007, 0x000013c8` | `rec_len=112`, `name=ls`, `objtype=1`, `flags=0x00080020`, `fileid=1152921500312571398`, `total=154208`, `alloc=40960`, `priv=0`, `err=none` | **PASS** |
| G2-host-2 | APFS `/` · `/bin/ls` (`VREG`) | `getattrlist` (`FSOPT_PACK_INVAL_ATTRS`) | `0x82040009, 0x00000004, 0x00000007, 0x000013c8` | `0x82040009, 0x00000000, 0x00000007, 0x000013c8` | Identical to G2-host-1 (`rec_len=112`); `records_match == true` | **PASS** |
| G2-host-3 | APFS `/` · `/bin` → `ls` (`VREG`) | `getattrlistbulk` (`default`, 64 KiB buf) | `0xa2040009, 0x00000004, 0x00000007, 0x000013c8` | `0x82040009, 0x00000000, 0x00000007, 0x000013c8` | `rec_len=120`, 37 entries in 1 batch to EOF; all decoded fields match G2-host-1; `ATTR_CMN_ERROR` omitted when error=0 (`err=none`) | **PASS** |
| G2-host-4 | APFS `/` · `/bin` → `ls` (`VREG`) | `getattrlistbulk` (`FSOPT_PACK_INVAL_ATTRS`, 64 KiB buf) | `0xa2040009, 0x00000004, 0x00000007, 0x000013c8` | `0xa2040009, 0x00000000, 0x00000007, 0x000013c8` | `rec_len=120`, 37 entries in 1 batch to EOF; all decoded fields match G2-host-3; `ATTR_CMN_ERROR` bit set with `err=0` | **PASS** |

**Key G2 observations:**
- Single and bulk wire decoders (`ByteCursor`) agreed on every decoded field for `/bin/ls` across both `default` and `FSOPT_PACK_INVAL_ATTRS` layouts.
- Under `getattrlistbulk` + `FSOPT_PACK_INVAL_ATTRS`, the kernel sets `ATTR_CMN_ERROR` (`0x20000000`) in `returned.commonattr` with value `0` even when no entry error occurred, whereas `default` omits `ATTR_CMN_ERROR` when `error == 0` while still reserving 4 bytes in `rec_len` (leaving a 4-byte gap between decoded fixed fields and `ATTR_CMN_NAME` variable data).
- `ATTR_DIR_MOUNTSTATUS` (`0x00000004`) was cleanly omitted in `returned.dirattr` (`0x00000000`) for regular file `/bin/ls`.
- `/bin/ls` on the sealed System volume reported `total=154208`, `alloc=40960` (`UF_COMPRESSED` set in `flags=0x00080020`), and `priv=0`.

### 4.3 G5 — Volume Identity (`REALDEVID`/`REALFSID`) and Firmlink Detection (Read-Only Host Boot Volume Group)

Requested masks (`tools/phase0/phase0_probe.cpp`):
- **Single (`id_req`):** `cmn` = `RETURNED_ATTRS | OBJTYPE | FLAGS | FILEID`, `dir` = `DIR_MOUNTSTATUS`, `ext` = `REALDEVID | REALFSID` (`FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW`).
- **Parent bulk (`bulk_req`):** `id_req` plus `ATTR_CMN_NAME | ATTR_CMN_ERROR` on `/` (`FSOPT_ATTR_CMN_EXTENDED`).

| Case | Target Path | Acquisition Path | `st_dev` / `st_ino` (`lstat`) | `fileid` | `flags` (`sf_firmlink`) | `mntstatus` | `realdevid` | `realfsid` | Outcome |
|---|---|---|---|---|---|---|---|---|---|
| G5-host-1 | `/` | `lstat` + `getattrlist(NOFOLLOW)` | `16777232` / `2` | `2` | `0x00100000` (`0`) | `0x00000001` | `16777235` | `0x01000013:0x0000001a(16777235,26)` | **PASS** (System volume; matches `fstatfs(/)`) |
| G5-host-2 | `/System/Volumes/Data` | `lstat` + `getattrlist(NOFOLLOW)` | `16777232` / `1152921500311879682` | `1152921500311879682` | `0x00100000` (`0`) | `0x00000001` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (Data volume; `REALDEVID`/`REALFSID` separate where `st_dev` collided) |
| G5-host-3 | `/Applications` | `lstat` + `getattrlist(NOFOLLOW)` | `16777232` / `234541021` | `234541021` | `0x00100000` (`0`) | `0x00000000` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (single `NOFOLLOW` traversed firmlink to Data target) |
| G5-host-4 | `/Users` | `lstat` + `getattrlist(NOFOLLOW)` | `16777232` / `23248` | `23248` | `0x00100000` (`0`) | `0x00000000` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (alias matches `/System/Volumes/Data/Users`) |
| G5-host-5 | `/System/Volumes/Data/Users` | `lstat` + `getattrlist(NOFOLLOW)` | `16777232` / `23248` | `23248` | `0x00100000` (`0`) | `0x00000000` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (identical `(realdevid=16777232, fileid=23248)` to `/Users`) |
| G5-host-6a | `/Applications` | `getattrlistbulk("/")` (`parent_bulk`) | — | `1152921500311879701` | `0x00900000` (`1`) | `0x00000000` | `16777235` | `0x01000013:0x0000001a(16777235,26)` | **PASS** (`SF_FIRMLINK=1`, System source `realdevid=16777235`) |
| G5-host-6b | `/Applications` | `getattrlist(NOFOLLOW)` (`single_nofollow`) | — | `234541021` | `0x00100000` (`0`) | `0x00000000` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (confirms `NOFOLLOW` cannot detect firmlink) |
| G5-host-7a | `/Users` | `getattrlistbulk("/")` (`parent_bulk`) | — | `1152921500312571357` | `0x00900000` (`1`) | `0x00000000` | `16777235` | `0x01000013:0x0000001a(16777235,26)` | **PASS** (`SF_FIRMLINK=1`, System source `realdevid=16777235`) |
| G5-host-7b | `/Users` | `getattrlist(NOFOLLOW)` (`single_nofollow`) | — | `23248` | `0x00100000` (`0`) | `0x00000000` | `16777232` | `0x01000010:0x0000001a(16777232,26)` | **PASS** (confirms `NOFOLLOW` cannot detect firmlink) |

**Key G5 observations:**
- **`st_dev` collision resolved:** `lstat()` reported `st_dev=16777232` for both `/` and `/System/Volumes/Data`. Unpacking `ATTR_CMNEXT_REALDEVID` and `ATTR_CMNEXT_REALFSID` cleanly distinguished the System volume (`16777235`, `0x01000013:0x0000001a`, matching `fstatfs(/)`) from the Data volume (`16777232`, `0x01000010:0x0000001a`).
- **Firmlink detection requires parent bulk:** `getattrlist(..., FSOPT_NOFOLLOW)` traversed `/Applications` and `/Users` to their Data-volume targets (`sf_firmlink=0`, Data `realdevid=16777232`). Parent `getattrlistbulk("/")` reported the underlying System-volume firmlink source (`sf_firmlink=1`, `flags=0x00900000`, System `realdevid=16777235`).
- **`ATTR_DIR_MOUNTSTATUS` on firmlinks:** `mntstatus` was `0x00000000` on `/Applications` and `/Users` even in `parent_bulk` (whereas mountpoints `/` and `/System/Volumes/Data` reported `0x00000001`). Firmlink detection must therefore check `SF_FIRMLINK` in parent bulk records, not rely on `ATTR_DIR_MOUNTSTATUS` alone.

---

## 5. Verbatim Probe Output

### `./build/fstatfs_sampler /` (exit code `0`)

```text
path=/
monotonic_ns=623803410231291
f_bsize=4096
f_blocks=59840624
f_bfree=3531543
f_bavail=3531543
f_fsid=0x01000013:0x0000001a(16777235,26)
f_fstypename=apfs
f_mntonname=/
free_bytes=14465200128
avail_bytes=14465200128
```

### `./build/phase0_probe` (exit code `0`)

```text
G1 actor=main scope=PROCESS policy=VFS_MATERIALIZE_DATALESS_FILES set=1 readback=1 status=OK
G1 actor=main scope=PROCESS policy=VFS_ATIME_UPDATES set=1 readback=1 status=OK
G1 actor=main scope=THREAD policy=VFS_MATERIALIZE_DATALESS_FILES set=1 readback=1 status=OK
G1 actor=main scope=THREAD policy=VFS_ATIME_UPDATES set=1 readback=1 status=OK
G1 actor=worker scope=PROCESS policy=VFS_MATERIALIZE_DATALESS_FILES readback=1 status=OK
G1 actor=worker scope=PROCESS policy=VFS_ATIME_UPDATES readback=1 status=OK
G1 actor=worker scope=THREAD policy=VFS_MATERIALIZE_DATALESS_FILES set=1 readback=1 status=OK
G1 actor=worker scope=THREAD policy=VFS_ATIME_UPDATES set=1 readback=1 status=OK
G1 uid=501 status=PASS
G2 mode=single layout=default path=/bin/ls rec_len=112 ret=(cmn=0x82040009,dir=0x00000000,file=0x00000007,ext=0x000013c8) name=ls objtype=1 flags=0x00080020 fileid=1152921500312571398 total=154208 alloc=40960 priv=0 err=none
G2 mode=single layout=pack_inval path=/bin/ls rec_len=112 ret=(cmn=0x82040009,dir=0x00000000,file=0x00000007,ext=0x000013c8) name=ls objtype=1 flags=0x00080020 fileid=1152921500312571398 total=154208 alloc=40960 priv=0 err=none
G2 mode=bulk layout=default path=/bin/ls rec_len=120 ret=(cmn=0x82040009,dir=0x00000000,file=0x00000007,ext=0x000013c8) name=ls objtype=1 flags=0x00080020 fileid=1152921500312571398 total=154208 alloc=40960 priv=0 err=none
G2 mode=bulk layout=pack_inval path=/bin/ls rec_len=120 ret=(cmn=0xa2040009,dir=0x00000000,file=0x00000007,ext=0x000013c8) name=ls objtype=1 flags=0x00080020 fileid=1152921500312571398 total=154208 alloc=40960 priv=0 err=0
G2 bulk_summary dir=/bin default_entries=37(batches=1) pack_inval_entries=37(batches=1)
G2 status=PASS
G5 identity path=/ st_dev=16777232 st_ino=2 fileid=2 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000001 realdevid=16777235 realfsid=0x01000013:0x0000001a(16777235,26)
G5 identity path=/System/Volumes/Data st_dev=16777232 st_ino=1152921500311879682 fileid=1152921500311879682 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000001 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 identity path=/Applications st_dev=16777232 st_ino=234541021 fileid=234541021 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000000 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 identity path=/Users st_dev=16777232 st_ino=23248 fileid=23248 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000000 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 identity path=/System/Volumes/Data/Users st_dev=16777232 st_ino=23248 fileid=23248 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000000 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 firmlink_cmp path=/Applications via=parent_bulk fileid=1152921500311879701 flags=0x00900000 sf_firmlink=1 mntstatus=0x00000000 realdevid=16777235 realfsid=0x01000013:0x0000001a(16777235,26)
G5 firmlink_cmp path=/Applications via=single_nofollow fileid=234541021 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000000 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 firmlink_cmp path=/Users via=parent_bulk fileid=1152921500312571357 flags=0x00900000 sf_firmlink=1 mntstatus=0x00000000 realdevid=16777235 realfsid=0x01000013:0x0000001a(16777235,26)
G5 firmlink_cmp path=/Users via=single_nofollow fileid=23248 flags=0x00100000 sf_firmlink=0 mntstatus=0x00000000 realdevid=16777232 realfsid=0x01000010:0x0000001a(16777232,26)
G5 status=PASS
```

---

## 6. Gate Status Tracker (G1–G9)

Per §11, no gate is signed off until all required host, disposable `hdiutil` image, and CI (`macos-15`, `macos-latest`) controls pass.

| Gate | Status | Completed in Read-Only Host Baseline | Remaining Open Work |
|---|---|---|---|
| **G1** — Nonmaterialization & atime | **OPEN** (host setter/readback PASS) | `[EMPIRICALLY TESTED]` Process- and thread-scope `setiopolicy_np`/`getiopolicy_np` (`MATERIALIZE_DATALESS_FILES_OFF`, `ATIME_UPDATES_OFF`) verified on main and worker thread before any path lookup (`uid=501`, macOS 26.7.3). | `[UNVERIFIED — PHASE 0 GATE]` Writable `hdiutil` sparse-image atime suppression vs. positive unguarded control; simulated guard-failure zero-lookup test; fail-closed `SF_DATALESS`/`EDEADLK` adapter unit tests; CI (`macos-15`, `macos-latest`). |
| **G2** — Base ABI, enumeration & coverage | **OPEN** (host ABI + `/bin` baseline PASS) | `[EMPIRICALLY TESTED]` Mach-O `arm64`, `minos 15.0`, `sdk 26.5`, standard Apple dylibs only (`libc++.1`, `libSystem.B`); `getattrlist` and `getattrlistbulk` (`default` + `FSOPT_PACK_INVAL_ATTRS`) match on `/bin/ls` and 37-entry `/bin` bulk EOF. | `[UNVERIFIED — PHASE 0 GATE]` CI (`macos-15`, `macos-latest`) runs; buffer size sweep (16 B–1 MiB); files/dirs/symlinks/denied/vanished entries; non-APFS `hdiutil` HFS+J & ExFAT + mocked SMB/NFS; omitted-field & malformed-record injection under ASan/UBSan; immutable manifest verification. |
| **G3** — Scope, allocation granularity & private-byte budget | **OPEN** | None (not run). | `[UNVERIFIED — PHASE 0 GATE]` All-fork/data/resource/private/`st_blocks` matrix on `hdiutil` APFS fixtures (plain, sparse, inline, compressed, xattr, fork-heavy, dataless), CoW/allocation granularity check (explaining E1's 16 KiB `PRIVATESIZE`), open-hold residuals, per-mask cost from G9. |
| **G4** — Hard links, full & partial clones | **OPEN** | None (not run). | `[UNVERIFIED — PHASE 0 GATE]` `hdiutil` APFS link/clone/diverge/unlink/outside-peer matrix, edit-fraction & resource-only sweeps, full-stream admission controls, LCA/union oracle check under permuted order. |
| **G5** — Boundaries, firmlinks, identity & races | **OPEN** (host identity & firmlink baseline PASS) | `[EMPIRICALLY TESTED]` Unpacked `REALDEVID`/`REALFSID` separates `/` (`16777235`) from `/System/Volumes/Data` (`16777232`) despite identical `st_dev=16777232`; `/Users` and `/System/Volumes/Data/Users` match as alias pair (`fileid=23248`); parent `getattrlistbulk("/")` detects `SF_FIRMLINK=1` on `/Applications` and `/Users` while `getattrlist(NOFOLLOW)` does not. | `[UNVERIFIED — PHASE 0 GATE]` Default & crossing scans on nested `hdiutil` image and same-inode-number different-volume fixtures; directory replacement races, stale IDs, duplicate cursor restart, `chmod 000` ACL/mode denial, ancestor errno propagation. |
| **G6** — Selective extent mapping | **OPEN** | None (not run). | `[UNVERIFIED — PHASE 0 GATE]` `F_LOG2PHYS_EXT` ABI/offset/hole/clone/race/FIFO safety and benchmark utility matrix. |
| **G7** — Pins/holds & snapshot visibility | **OPEN** | None (not run). | `[UNVERIFIED — PHASE 0 GATE]` `fs_snapshot_list` to EOF (root, nonroot FD, denied user) and open-hold unlink-until-close on `hdiutil` images. |
| **G8** — Directory stats, Foundation, SPI & invalidation | **OPEN** | None (not run). | `[UNVERIFIED — PHASE 0 GATE]` SDK header/export audit, `dirstat` / `GENCOUNT` invalidation matrix on `hdiutil` fixtures. |
| **G9** — Quantitative acquisition & distribution baseline | **OPEN** (Mach-O import check PASS) | `[EMPIRICALLY TESTED]` Clean import list (`libc++.1.dylib`, `libSystem.B.dylib`), `minos 15.0`, and `sdk 26.5` on `phase0_probe`. | `[UNVERIFIED — PHASE 0 GATE]` §10 cold/warm 100k+ bulk/rich/single/mapping trajectories, mask hit rates, syscall counts, and ≤1.25× budget check. |
