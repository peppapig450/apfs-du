# APFS-aware disk usage analyzer for macOS

**Technical design and implementation plan · December 2026 · CLI MVP · proposed, pending Phase 0**

## 1. Executive summary and feasibility

Build an ordinary-user scanner that reports how much file payload the namespace describes, how much allocated payload it references, and how much of that payload could be released together. Ship fork-aware reported sizes and hard-link-aware subtree accounting first. On qualifying APFS configurations, add reported private size, full-stream adjustments and physical bounds. Make uncertainty visible in both a readable tree and versioned JSON. Target macOS 15+ on Apple Silicon. Intel requires its own test lane.

[EMPIRICALLY TESTED] A 1 MiB source and two full clones reported the same stream ID and a full-stream count of three, with four names present because of an extra hard link. Overwriting 4 KiB of one clone split its stream ID from its siblings and yielded 16 KiB of reported private allocation (demonstrating that allocation/CoW granularity must be probed rather than hardcoded to 4 KiB). Every name continued to report 1 MiB through `st_blocks`. The exact host, command and transcript are in §13 E1. This is a reason to test partial clones separately from full clones.

[VERIFIED: Primary Source] The extended Darwin file-attribute interface describes file-level private bytes, a data-stream ID and a full-clone count. The device-offset query returns mapping coordinates. A snapshot listing returns entries. None of these response layouts supplies a complete set of per-range live owners, snapshot pins and open holds. The indistinguishable states in §4 explain why a generally exact deletion estimate cannot be recovered from those measurements. [Darwin attribute manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) · [fcntl manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2) · [Snapshot listing wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/fs_snapshot.c)

**Release boundary and gating.** MVP includes fast read-only scanning, safety guards, mount boundaries, non-APFS fallback, conditional APFS metadata and explicit incomplete results. The proposed implementation uses C++23 built with Meson and Apple Clang directly against the target macOS SDK. Selective extent mapping remains experimental. Raw APFS inspection, a TUI, privileged services, modification and persistent caching are outside the MVP. Phase 0 validation runs locally on `hdiutil` sparse images and read-only boot volume checks (and in CI on hosted `macos-15` / `macos-latest` runners) to unblock Phases 1–7.

**How to read the evidence.** A verified tag cites documentation, an SDK or a specific implementation and applies only to the stated contract. An empirical tag refers to an exact command and observation on one host. An unverified tag names a Phase 0 experiment and a fallback. Equations, byte budgets, thresholds, output formats and release decisions are design specifications. Test commands in §§9–11 are proposed experiments except where explicitly marked as tested.

## 2. Problem definition and prior art

A directory can contain several names for one file, several inodes for one data stream, and diverged streams that still reference some of the same blocks. A developer deleting a project while keeping its package store cares about a different quantity from someone sizing a backup of the whole workspace. Report the chosen root, basis and evidence alongside the number. Several current tools already recognize full clones. The engineering opportunity is order-independent subtree attribution, handling partial knowledge and showing deletion uncertainty.

| Tool | Verified behavior and comparison role |
| --- | --- |
| macOS `du` | [VERIFIED: Primary Source] Apple's source adds `st_blocks` or `st_size` in apparent mode, deduplicates hard links by device/inode by default, and has no clone extent accounting in this code path. `-l` counts hard links repeatedly and `-x` bounds the traversal. Use as the conventional allocated-size baseline. [Source](https://github.com/apple-oss-distributions/file_cmds/blob/main/du/du.c#L316) · [Manual](https://github.com/apple-oss-distributions/file_cmds/blob/main/du/du.1) |
| dust | [VERIFIED: Primary Source] Release v1.2.8 (`09f8f43`) derives Unix allocated sizes from 512-byte blocks, with a cap for suspicious reports, and tracks inode/device identity. Open PR #645 documents upstream hard-link dedup and proposes an opt-in full-clone path using clone ID and `EF_SHARES_ALL_BLOCKS`, plus a separate opt-in build feature that maps extents of `EF_MAY_SHARE_BLOCKS` files for partial clones. Compare the tagged release and optionally the explicitly pinned PR build in separate rows. [Release](https://github.com/bootandy/dust/releases/tag/v1.2.8) · [Source](https://github.com/bootandy/dust/blob/v1.2.8/src/platform.rs#L33) · [Open PR](https://github.com/bootandy/dust/pull/645) |
| dua | [VERIFIED: Primary Source] v3.0.3 (`aa40d19`) exposes `-A` for apparent size, `-l` to count each hard-link path, and macOS `--deduplicate-apfs-clones` for fully shared clones. Its clone stream key is (device, clone ID), and the later clone still contributes its non-data-fork allocation. The source includes an interactive clone-dedup fixture. Compare aggregate mode with the clone flag both off and on. [Release](https://github.com/Byron/dua-cli/releases/tag/v3.0.3) · [CLI](https://github.com/Byron/dua-cli/blob/v3.0.3/src/options.rs#L126) · [Clone accounting](https://github.com/Byron/dua-cli/blob/v3.0.3/src/inodefilter.rs#L159) · [Fixture](https://github.com/Byron/dua-cli/blob/v3.0.3/src/traverse.rs#L2344) |
| ncdu | [VERIFIED: Primary Source] v2.9 manual exposes allocated/apparent measurements and a shared/unique column for hard links. Binary export records stat block usage, apparent size and hard-link metadata. The manual identifies directory hard links and macOS firmlinks as unsupported. Use export for a reproducible noninteractive baseline and the UI for hard-link attribution comparisons. [Manual](https://dev.yorhel.nl/ncdu/man) · [Export format](https://dev.yorhel.nl/ncdu/binfmt) |
| DaisyDisk | [VERIFIED: Primary Source] 4.34 introduced full-clone detection. The vendor documents Sonoma 14+ for this feature, first-occurrence charging for full clones and hard links, and partial-clone totals as unresolved. Benchmark alternate folder orders and a partial-clone fixture on the recorded app version. [Release announcement](https://daisydiskapp.com/blog/daisydisk-4-34-released/) · [User guide](https://daisydiskapp.com/guide/4/en/HardLinks/) |
| apfs-compact | [VERIFIED: Primary Source] `natbro/apfs-compact` documents `usage DIR` output for logical, conventional allocated, private, and physical footprint. It describes physical footprint as union of `F_LOG2PHYS_EXT` extents and treats volume free-space delta as a separate measurement. Its compaction workflow can create full clones or near-duplicate partial clones. Use `usage` as an external comparison and reserve mutation commands for disposable fixtures. The upstream “exact” description is a project claim. Source declares version 0.1.1. [Upstream documentation](https://github.com/natbro/apfs-compact#measuring-what-was-reclaimed) · [Version source](https://github.com/natbro/apfs-compact/blob/main/Sources/ApfsCompactCore/Version.swift) |
| Radix | [VERIFIED: Primary Source] This is Colin Kim's macOS analyzer, release v1.9.0 (`a7deac0`). The upstream README advertises full-clone deduplication and partial-clone detection. The pinned metadata loader builds a (device, clone ID) identity after checking the reference count and tracks `EF_MAY_SHARE_BLOCKS`. The shared allocation accumulator charges a clone data fork once per identity while preserving differing resource-fork allocations. [Release](https://github.com/colinvkim/Radix/releases/tag/v1.9.0) · [README](https://github.com/colinvkim/Radix/blob/a7deac06818341f73a6fced9b86438fb8e6844dc/README.md#more-features) · [Metadata loader](https://github.com/colinvkim/Radix/blob/v1.9.0/Radix/Services/ScanMetadataLoader.swift#L675) · [Allocation accumulator](https://github.com/colinvkim/Radix/blob/v1.9.0/Radix/Services/SharedAllocationOwnerAccumulator.swift). [UNVERIFIED — PHASE 0 GATE] Pin the release and scan a base, full clone, offset-overwritten partial clone and independent copy in two sibling folders, both together and one folder at a time. Record whether the visible partial-clone number is an extent union, whole-file allocation, or an approximation. |
| pnpm | [VERIFIED: Primary Source] Current `packageImportMethod=auto` docs specify macOS clone → hardlink → copy, versus hardlink → clone → copy on Linux and Windows. Explicit clone, hardlink, copy and clone-or-copy are documented. Packages that will be written by patches or lifecycle scripts can take clone-or-copy even if hardlink or clone was requested. Test both default and forced modes. [Node-modules settings](https://pnpm.io/settings/node-modules#packageimportmethod) |
| uv | [VERIFIED: Primary Source] Current docs specify `link-mode` for package installation from the cache. They list clone, copy, hardlink and symlink, with clone as the macOS and Linux default and hardlink as the Windows default. Test macOS default, hardlink and copy against a warmed cache. [Settings](https://docs.astral.sh/uv/reference/settings/#link-mode) |
| Bun | [VERIFIED: Primary Source] `bun install` documents macOS `clonefile` as default and Linux/Windows hardlink as default. Explicit `--backend` can choose hardlink, clonefile, per-directory clonefile variant or copyfile. Failed hardlink/clone backends fall back to copy. Test default, hardlink and copy with a warmed cache. [Install backends](https://bun.sh/docs/pm/cli/install#platform-specific-backends) |

## 3. macOS/APFS API capability matrix

Read “bulk candidate” as legal to request for this class of entry. A returned bit, a documented meaning, and an accurate or cheap implementation on a particular filesystem are three different pieces of evidence. Table tags apply to the entire factual cell. Cost labels describe the proposed call budget. Actual latency, filesystem work, deployment floor and permission behavior not specifically documented below are [UNVERIFIED — PHASE 0 GATE] G1–G9 in §11. The support target is macOS 15.0 and later on arm64. An SDK declaration does not establish support on 15.0 installations.

| Interface / availability | Evidence, privilege and acquisition | Cost and use decision |
|---|---|---|
| `stat`/`lstat`/`fstatat`, `statfs`/`fstatfs` | [VERIFIED: Primary Source] The public SDK annotates `fstatat` for macOS 10.10. `stat` follows the final symlink. `lstat` and no-follow `fstatat` examine the entry. `st_blocks` uses 512-byte units, independent of `st_blksize`. `statfs` gives mount type, `f_fsid`, block size, free and available counts. Ordinary read/search and policy checks apply. [Darwin stat](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/stat.2) · [SDK declarations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h) · [Apple statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html) | One object per stat call, mount samples at boundaries. Context fields use `f_bfree×f_bsize` (free) and `f_bavail×f_bsize` (available to caller), sampled separately from directory metrics. Portable fallback with labeled size basis. Mount capacity is context, never an inode byte charge. |
| `getattrlist`, `fgetattrlist`, `getattrlistat` | [VERIFIED: Primary Source] Public. The manual dates path lookup to 10.0 and relative lookup to 10.10. macOS SDK `<unistd.h>` declares the FD variant from 10.6. Searchable ancestors required. Single-object, variable layout. A short buffer can truncate. Use returned attributes, full-size reporting and no-follow on relative names. Note: E2 confirmed `FSOPT_NOFOLLOW` still traverses firmlinks (see §5). [Apple manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) · [Darwin declarations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/unistd.h) | Targeted retries and mount/alias checks. Avoid a per-file follow-up in the common case. |
| `getattrlistbulk` | [VERIFIED: Primary Source] Public since 10.10. Needs read-open directory FD, `NAME` and `RETURNED_ATTRS`, admits nonvolume attributes subject to support, may omit single-call attributes. Add `OBJTYPE` and `ERROR`. Reports symlink itself and underlying mount/firmlink source. Count of records, 0 EOF, −1/errno on call failure. Current XNU may emulate enumeration per vnode. [Bulk manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2) · [XNU dispatch](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L3980-L4188) | Per batch, dependent on record size and mount. Default walker on G2 pass. |
| Volume attributes, bulk unavailable | [VERIFIED: Primary Source] Request `ATTR_VOL_INFO` with `ATTR_VOL_CAPABILITIES`/`ATTR_VOL_ATTRIBUTES` separately. Inspect valid and supported capability masks, `validattr` and `nativeattr`. `VOL_CAP_FMT_CLONE_MAPPING` advertises full-clone tracking. [XNU header](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h) · [Manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) | Once per actual mount and on remount. Advertised or native ≠ returned for every entry. |

**Attribute matrix.** [VERIFIED: Primary Source] macOS SDK `<sys/attr.h>`, `<sys/stat.h>` (inspected on SDK 15.4+) and `getattrlist(2)` contain the selectors/flags below. Put extended-common bits in `forkattr` and pass `FSOPT_ATTR_CMN_EXTENDED` explicitly for both acquisition paths. Current XNU adds the bit during bulk dispatch and also consults the original options during vnode-attribute setup. [XNU bulk dispatch](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L4052-L4150) These are public headers/manual contracts, distinct from APFS driver internals. [Apple attr.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h) · [Apple stat.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h) · [Bulk options](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2)

For **every row** below, bulk is a candidate, privilege is ordinary searchable/readable namespace with effective access policy, and per-selector first runtime release is [UNVERIFIED — PHASE 0 GATE] G2. Compile on the oldest available SDK, run identical single/bulk masks on local macOS and CI (`macos-15`, `macos-latest`), record bit/value/errno per object type/mount. Earlier releases need not be certified. No use of an unavailable value as zero. “Base” and “extra” indicate which mask incurs the cost, not constant-time guarantees.

| Selector / wire field | Documented meaning and limitations | Acquisition / validation |
|---|---|---|
| `ATTR_FILE_TOTALSIZE`, `ATTR_FILE_ALLOCSIZE` (`off_t` each) | [VERIFIED: Primary Source] Logical and charged allocation across forks. [File attributes](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1053-L1077) | Base, regular files. G3 tests scope including compression, allocation granularity and metadata. |
| `ATTR_FILE_DATALENGTH`, `ATTR_FILE_DATAALLOCSIZE` (`off_t` each) | [VERIFIED: Primary Source] Data-fork logical/allocated sizes. Generic XNU can substitute total fields for unavailable data fields. [Manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1119-L1133) · [XNU packing](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L2236-L2264) | Extra breakdown for stream deductions. Compare native and emulated behavior in G3. |
| `ATTR_FILE_RSRCLENGTH`, `ATTR_FILE_RSRCALLOCSIZE` (`off_t` each) | [VERIFIED: Primary Source] Resource-fork lengths/charges. Generic XNU can derive allocated size by rounding xattr length and translate some access/missing errors to zero. [XNU packing](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L2092-L2138) · [Manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1149-L1162) | Extra. Use a G3 fixture for a small fork, large fork and denied access. Do not implement xattr enumeration in the walker. |
| `ATTR_CMN_FILEID` (`u64`), `ATTR_FILE_LINKCOUNT` (`u32`), `ATTR_CMNEXT_LINKID` (`u64`) | [VERIFIED: Primary Source] Identify inode on mount, number of hard links, and individual link, respectively. In generic packing `LINKID` may fall back to file ID. [Object IDs](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L697-L719) · [Link fields](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1235-L1258) · [XNU fallback](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L2321-L2331) | IDs/count base, link ID diagnostic. Use parent+entry bytes to identify a name. G4/G5. |
| `ATTR_CMN_FLAGS` (`u32`), including `SF_DATALESS`, `UF_COMPRESSED`, `SF_FIRMLINK` and `SF_RESTRICTED` | [VERIFIED: Primary Source] BSD flags mark dataless, filesystem compression, firmlink and restricted system items. `SF_RESTRICTED` is a system restriction, not a TCC or read-denial verdict. [Apple stat.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h) · [Apple TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files) | Base, per entry. G1/G5 check before descent. |
| `ATTR_CMNEXT_PRIVATESIZE` (`off_t`) | [VERIFIED: Primary Source] Manual describes bytes outside clone and snapshot retention that deleting the file would free. No per-extent identity accompanies the scalar. [Extended attributes](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1235-L1244) | Extra, G3/G4/G7. A returned zero on the sealed system fixture is a report, not evidence for a general bound. Verify observed allocation granularity (see E1: 4 KiB write yielded 16 KiB private). |
| `ATTR_CMNEXT_CLONEID` (`u64`), `ATTR_CMNEXT_CLONE_REFCNT` (`u32`) | [VERIFIED: Primary Source] ID identifies a data stream. Count concerns full clones sharing all blocks. Neither describes the overlap of diverged streams. [Clone ID and count](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1292-L1356) | Extra, G4. Verify self/sentinel semantics, colliding IDs on different mounts, behavior across copies, writes and forks. |
| `ATTR_CMNEXT_EXT_FLAGS` (`u64`) | [VERIFIED: Primary Source] `EF_MAY_SHARE_BLOCKS` signals possible sharing. `EF_SHARES_ALL_BLOCKS` indicates full sharing. `EF_IS_SYNTHETIC` and `EF_NO_XATTRS` are additional classification hints. [Darwin flags](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h) · [Extended flags manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1300-L1337) | Extra, G4/G5. Bits alone identify neither peer nor byte count. |
| `ATTR_CMNEXT_REALDEVID` (`dev_t`), `REALFSID` (`fsid_t`), `NOFIRMLINKPATH` (`attrreference_t`) | [VERIFIED: Primary Source] Extended real volume identity and path without firmlink presentation. Hard-link paths may be ambiguous. [Darwin extended attributes](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1257-L1299) · [XNU implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L2337-L2368) | Real identity at boundary, path diagnostic on demand (variable length), tested in G5 (must unpack and verify actual values distinguishing `/` vs `/System/Volumes/Data`). |
| `ATTR_CMNEXT_RECURSIVE_GENCOUNT` (`u64`) | [VERIFIED: Primary Source] For APFS maintain-dir-stats directories. The manual specifies zero on unmarked directories. [Generation count](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L1337-L1344) | Diagnostic only, G8. Even a valid directory generation cannot establish closure of references outside it. |

**Other paths.** “Single” includes separate FD/volume calls, outside bulk enumeration.

| API, interface tier and scope | Evidence and access | Budget / decision |
|---|---|---|
| `fcntl` `F_LOG2PHYS` / `F_LOG2PHYS_EXT`, public SDK, single readable FD | [VERIFIED: Primary Source] Plain form queries current offset, gives device-relative byte offset, no useful run length. EXT uses packed `struct log2phys` (4-byte packing). Input logical byte offset in `l2p_devoffset` and requested length in `l2p_contigbytes`, output device offset and contiguous bytes. XNU handles an unmapped block with offset −1. Neither form returns an ownership list. [Apple fcntl](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2#L688-L713) · [XNU block mapping](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c#L3540-L3612) | [EMPIRICALLY TESTED] Both commands succeeded at UID 501 on the probe file (exact command and output in §13 E2). Plan one open per candidate plus ≥1 call/run. [UNVERIFIED — PHASE 0 GATE] G6 tests usable mount/permissions, holes, EOF, tails, races, fork coverage and runtime. Keep experimental. |
| `dirstat_np`/`dirstatat_np`, exported Apple Libc SPI, single root | [VERIFIED: Primary Source] Source header marks 10.13. Published implementation forces fallback in its APFS code path. Fallback recursively bulk-enumerates an arbitrary directory, uses non-directory allocated size (data-alloc fallback), tracks hard links, can skip failed entries, and has no extent union. Native fast stats use a distinct APFS selector. [Apple header](https://github.com/apple-oss-distributions/Libc/blob/main/libdarwin/h/dirstat.h) · [Apple implementation](https://github.com/apple-oss-distributions/Libc/blob/main/libdarwin/dirstat.c) | [EMPIRICALLY TESTED] Default and forced fallback returned 10,186,752 bytes and 1,171 descendants on the ordinary test directory. Fast-only returned errno 45 (§13 E2, exact probe). G8 compares default, forced fallback and fast-only on unmarked and maintained trees as standard user. Arbitrary directory sizing may cost a whole walk. No guarantee of a fast precomputed result or separately itemized forks/xattrs/clones. No production dependency. |
| `fs_snapshot_list`, public snapshot header, mount-root FD | [VERIFIED: Primary Source] SDK availability annotation 10.12 and `fs_snapshot_create(2)` man-page history 10.13 differ. Libsyscall uses bulk with `FSOPT_LIST_SNAPSHOT` and `flags=0`. Current XNU tests mount root. The manual describes a root/entitlement requirement. Listing follows a different path in the published implementation, and mutation has separate checks. [Public header](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/snapshot.h) · [Apple wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/fs_snapshot.c) · [XNU checks](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c#L3980-L4055) | [EMPIRICALLY TESTED] The standard user received three records in the first batch on `/`, zero on Data and `EINVAL` on `/usr/lib` (exact command in §13 E2). G7 enumerates to EOF. Optional, one batch per group of names. Values are visible list/unknown, not block pins. No default sudo or snapshot creation. |
| `fsctl`/`ffsctl` public entry points, APFS directory stats, extent refs | [VERIFIED: Primary Source] The command/payload and access checks depend on selector. Libc includes an APFS-specific header for `APFSIOC_GET_DIR_STATS_EXT`. Apple publishes on-disk extent/reference and directory-statistics record formats. These are different interfaces from a supported query over mounted live owners. [XNU dispatch](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c#L12730-L12814) · [Apple Libc](https://github.com/apple-oss-distributions/Libc/blob/main/libdarwin/dirstat.c) · [Apple APFS Reference, File-System Objects and Extents](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) | [VERIFIED: Primary Source] Generic `ffsctl` is annotated 10.6 in macOS SDK `<unistd.h>`. This investigation found no validated public selector for complete extent ownership. G8 checks SDK exposure and distribution status. The product uses supported read interfaces. Never turn on maintain-dir-stats to inspect a user's directory. |
| `setiopolicy_np`/`getiopolicy_np`, process/thread, no bulk | [VERIFIED: Primary Source] `MATERIALIZE_DATALESS_FILES_OFF` disables materialization at chosen scope. `ATIME_UPDATES_OFF` suppresses access-time updates. TN3150 warns even a metadata lookup can materialize intermediate directories. macOS SDK `<sys/resource.h>` and `setiopolicy_np(3)` expose both selectors. [Apple TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files) · [Darwin resource.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/resource.h) | Configure before the first path lookup, verify on workers. Standard user gate G1. Confirm behavior on atime-enforcing sparse image. Guard failures have a fail-closed branch. |
| Foundation `URLResourceKey`, public, per URL/prefetch candidate | [VERIFIED: Primary Source] Foundation `<NSURL.h>` annotates `fileAllocatedSize` 10.6, `totalFileAllocatedSize` 10.7 (may include metadata), `fileContentIdentifier`/`mayShareFileContent` 11.0 and `fileIdentifier` 13.3. A may-share hint can remain true with zero shared blocks. Capacity keys distinguish immediately available and usage-dependent capacity. [Apple resource keys](https://developer.apple.com/documentation/foundation/urlresourcekey) · [Total allocated size](https://developer.apple.com/documentation/foundation/urlresourcevalues/totalfileallocatedsize) | G3/G4/G9 compare metadata coverage and CPU, G1 gates safety. Diagnostic comparison only. Never add capacity estimates or purgeable bytes to free bytes, or apportion container free space among directories. |

[VERIFIED: Primary Source] macOS volume groups bridge selected System and Data paths using firmlinks. Synthetic root entries (`synthetic.conf(5)`) can be directories or symlinks. System snapshots and APFS container space sharing change how mount-wide free counts should be interpreted. [Apple WWDC19](https://developer.apple.com/videos/play/wwdc2019/710/) · [Platform Security](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web) · [Apple APFS overview](https://developer.apple.com/documentation/foundation/about-apple-file-system)

[VERIFIED: Primary Source] For packed results initialize `bitmapcount=5` and `reserved=0`, require `RETURNED_ATTRS`, and distinguish per-entry `ERROR` from syscall errno. In default layout only returned fields take space. With `PACK_INVAL_ATTRS`, requested slots can contain invalid padding. Use the returned-fields-only layout in production. Exercise both wire layouts in the parser tests. Single-result fields align to 4 bytes and a bulk record begins on an 8-byte boundary. Validate the length of each record, returned masks and referenced byte ranges before consuming values. [Apple layout contract](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2#L209-L350) · [Bulk contract](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2#L64-L207)

[EMPIRICALLY TESTED] On the research host, a full-clone trio had one common ID and count 3 despite an extra hard link. After a 4 KiB overwrite, the changed clone reported a different ID, count 1, 16 KiB private and the possible-sharing flag. This is single-call evidence on one writable volume. See §13 E1 for the exact command, source and values. G2/G4 still govern bulk and other configurations.

## 4. Formal storage accounting model

### 4.1 Scope and units

A scan root is one directory. Partition by actual mount instance. First collect canonical physical parent/child relations for reachable directories. If two routes reach the same Data subtree, unify the identities before assigning display parents. A volume reached through multiple disjoint entries can have multiple component roots. Emit one segment per connected in-scope component on that volume, never enumerate an unrequested common ancestor. Cross-component names on the same mount still inform external-reference checks for each component. With crossings enabled, render independently rooted volume segments and explicit boundary edges. All formulas below operate **within one segment**. Directory rows describe all included descendants, independently of display depth. Count namespace entries of all types for coverage. Charge regular-file payload only. Directories organize attribution. Symlinks, devices, sockets and FIFOs are leaves with no payload in this model. Exclude directory blocks, inode/catalog/extent-tree overhead, allocator slack outside reported allocations, and arbitrary xattr storage. Count a resource fork once when the selected basis includes it, even if it has an xattr interface. Compression and inline data require separate validation of what the reported counters cover. Physical footprint here means filesystem allocation units for the specified payload, never SSD media writes.

For a subtree T let N(T) be its observed regular-file names, I(T) their **distinct** (mount, file-ID) values, and H(i) all live namespace entries of inode i. A file with two names in different children appears once in each child's I and once in the parent's I. Define L_i and A_i as logical bytes and reported allocation on the segment's declared basis. Prefer the all-fork totals. Use separately named bases `darwin_all_forks` (logical and allocated fork totals) and `posix_stat` (`st_size` and `512 × st_blocks`). Never sum or compare unlike bases as if they described the same forks. Negotiate one basis per segment before accumulation. A missing field is unknown. Optional duplicate fields are consistency checks, never extra charges.

In the idealized stable state, E_i is the set of locally allocated byte ranges for this inode's included payload, in one comparable allocation domain. |E| is the measure of a disjoint union in bytes. B(b) is the set of name-bearing live inodes referencing unit b. S(b) marks a snapshot pin. O(b) marks another hold that survives namespace deletion, including a reference from an already-unlinked open inode. A unit is **private** if |B(b)|=1 and S(b)=0. A unit is **shared or snapshot-retained** if |B(b)|>1 or S(b)=1. O is modeled separately. Assume allocation freed only after last link/hold, with no new writers, for the deletion counterfactual. Model byte counts separately from the observed change in container free space.

### 4.2 Metrics and permitted precision

| JSON metric | Quantity for T | Evidence and output rule | Additivity |
|---|---|---|---|
| `apparent` | Σ L_i over I(T) | Exact sum of returned logical fields on declared basis with complete identity/coverage. Independent clones count independently. | Across disjoint inode sets only. |
| `allocated` | Σ A_i over I(T) | Exact **reported** allocation on declared basis. It may charge the same extent many times. Deep mode leaves this metric unchanged. | Across disjoint inode sets only. |
| `private` | Σ P_i over I(T), P_i = reported `PRIVATESIZE` | Exact sum of that field if all returned. Link count governs unlinking separately. Never label this sum reclaimable. Use P_i as a physical lower bound only for object classes passing the private-scope gate. | Across disjoint inode sets only. |
| `shared` | measure of b in ∪E_i with multiple live inode owners or S(b)=1 | Global sharing, referenced once within T. A single observed name can reference shared storage. Requires compatible coverage of active references and pins for exactness. When scopes align, A_i−P_i is the residual for one inode. Across inodes each residual carries multiplicity. It cannot be summed as a union. | Generally no. |
| `clone_adjusted` | C(T)=Σ A_i − Σ_g (k_g(T)−1)d_g, for full data-stream groups represented in T | Estimate. k counts distinct admitted inodes in T. d is their verified common **data** allocation. Preserve all other charges. Admit only same real volume, supported IDs/flags, compatible size and fork evidence, stable observations and group rules below. Singletons subtract zero. Unknown partial overlap can remain. If clone detection cannot run, return unavailable. | No across shared groups or inode boundaries. |
| `footprint` | F(T)=\|∪_{i∈I(T)} E_i\| | Exact only if coverage, address domain, completeness and stability establish the entire union, or constraints prove equal endpoints. Otherwise bounds below. Addresses observed in a live selective scan support conditional bounds. | Generally no. |
| `exclusive_live` | X(T)=measure of b in ∪E_i for which B(b)≠∅ and every referencing inode has H(i) entirely in T | All live namespace references contained. Ignores pins/other holds. Need coverage beyond T or positive proof of ownership. Assigned at LCA only for proven closure. | Siblings may gain new exclusive bytes at parent. |
| `reclaimable` | R(T)=measure of units counted by X(T) with S(b)=O(b)=0 | Counterfactual release of scoped payload after removal of all included names. A wall-clock free-space prediction would additionally need transaction timing, allocator/metadata changes and other activity. Default lower bound zero if holds unknown. | Generally no. |

The mathematical formulas and policy rules in §§4–6 are proposed definitions, derivations and decisions. Tagged platform contracts and conditions for substituting a report for a mathematical quantity appear in §3 and §11. Deletion here is a thought experiment performed only by the isolated fixture harness.

### 4.3 Bounds, evidence and a counterexample

For a stable, fully observed set with a validated common byte domain (G3 verifies scope alignment), suppose A_i=|E_i|. Then max_i A_i ≤ F ≤ Σ A_i, with empty maximum zero. If P_i is independently validated to count exactly the private units in E_i, set Q=Σ P_i, r_i=A_i−P_i. Private sets are mutually disjoint and disjoint from every residual set, so

    Q + max_i r_i ≤ F ≤ Q + Σ r_i
    max_i r_i ≤ shared ≤ Σ r_i
    shared = F − Q   (only under the same partition)

A certified common stream subtraction gives F ≤ C if every subtracted byte is proven identical and charged within A on that basis. Group IDs alone do not certify resource forks, compression representations or partial streams. As a conservative first admission rule, restrict to resident, uncompressed regular files, data-only with verified absence of other billed forks/streams, reported data allocation equal to A, same non-sentinel clone ID, full-sharing evidence for multi-member groups, equal logical and allocated data size, consistent validated full refcount. Treat absent flags, divergent metadata, zero/unknown identifier or ambiguous group semantics as ineligible. Do not use `private==0`, equal sizes, content hashes, or an external name as proof of equal extent sets. If the segment's clone capability passes but specific objects are unresolved, C may use their A unchanged with the partial-sharing reason. An unverified subtraction is never a bound.

Suppose some included units have certified comparable address sets M_i ⊆ E_i. Let U=∪M_i and m_i=|M_i|. Then |U| ≤ F ≤ |U| + Σ(A_i−m_i). Combine compatible independent lower bounds by max and upper bounds by min. This works even when unmapped files overlap mapped ones. Do not subtract both full-group and extent savings for the same bytes. If a hole, rounded tail or compressed region has unresolved accounting it remains unmapped. Cross-device addresses never match. Complete in-tree mappings still supply neither all external owners nor pin status.

Let D(T)={i∈I(T): H(i)⊆N(T)} for proven closed names. Under complete stable link counts use D exactly. With unknown closure use D_possible (everything except proven externally linked inodes) for upper bounds. Then 0 ≤ R ≤ X ≤ min(F_upper,Σ_{i∈D_possible} A_i). Proved globally private, snapshot-free units on closed inodes give a lower bound on X. They give a lower bound on R only when other holds can also be ruled out. A proven external owner of one unit excludes that unit, not every unit in the file. In a fully known ownership graph derive tighter bounds by summing the weights of certainly eligible/possibly eligible units. For a certified data stream with a proven live owner outside T (whether in a sibling directory inside the scan root or outside the scan root altogether), its d_g shared bytes cannot be released by deleting T. In the sum over D_possible subtract d_g for **each** admitted contributing inode of this group (its data charge there has multiplicity). Conversely, at any subtree T containing all live owners of group g (and all their hard links, with no external clones outside the scan root), the shared stream contributes d_g once to the upper bound (see §6 Step 4). Take the minimum of that adjusted upper and the independent F upper. Keep nonstream charges. This can give [0,0] for a pure full clone with a surviving peer outside T even when snapshots are unknown. A zero-width interval for a subset is still scoped to that subset.

If reported size is merely a charge without a proved relationship to E, do **not** even use allocated as a physical upper bound. Publish known report sums with provenance. For missing names or missing nonnegative fields, exact known contributions are a lower bound on a stable subtree report, with no finite upper absent independent evidence. Never carry an observed-only reclaimable lower bound through a coverage hole that could hide other owners. A detected race invalidates involved physical deductions. Report observed sums as observations, mark affected rows partial, suppress physical bounds without a coherent epoch. Distinguish unsupported scope from proven zero.

**Indistinguishability.** Three inodes each have 8 KiB of non-private data. In world A all three reference the same 8 KiB (union 8). In world B each pair shares a different 4 KiB (union 12). Size/private counters alone are identical. Even equal full-stream counts need not resolve partial overlap. Giving each of the three files one distinct private 4 KiB unit in both worlds makes each full-stream group a singleton while keeping identical per-file reports. Adding a snapshot to already-live-shared blocks can change R without changing their live interval union. No estimator can recover R uniquely from these observations.

### 4.4 External references, LCA and worked cases

On a stable, complete traversal, compare n_i (reported hard-link count) with distinct observed names for that inode, de-aliasing namespace views. n_i>observed at root establishes an unseen name, external to the root **only when coverage is complete**. Repeat against T to test closure at T. Equal counts establish name closure under these assumptions. n_i<observed, inconsistent counts, unstable identity, or raced data invalidate closure. A positive proof on one file never closes the scan globally.

Compare validated full-stream count c_g, normalized to *including self* by the fixture, to distinct observed inodes with that stream ID (deduplicate hard links first). c_g>k_g(root) signals unobserved full-stream peers. Locate them outside the root only on complete coverage and complete classification. Equality establishes at most full-stream closure. Partial peers, snapshots and other holds remain unknown. If semantics include other reference types or change across a write, withdraw this inference. Counter mismatches never produce negative bytes.

For known unit b, collect the parent directories of **all names of every owner**. Every ancestor of at least one parent references b. If all live owners/names are known and internal, credit |b| once at their lowest common ancestor (LCA) for `exclusive_live`. Propagate that credit to its ancestors. Credit `reclaimable` at that LCA only with pin/hold closure. An outside reference suppresses the exclusive credit throughout the root. An unknown reference widens bounds. No fabricated “owner” child or first-encounter attribution.

In a two-file example with 4 KiB units, `left/a` references {u,v}, `right/b` references {u,w}. Each sibling footprint is 8 KiB, parent 12 KiB. If no external references/pins/holds, each child releases 4 KiB and the parent releases 12 KiB. If a snapshot pins u, the corresponding releases are 4, 4, 8 KiB. If an outside hard link also names a, the parent releases only w, 4 KiB, in either snapshot case. A full-clone child can individually release zero while the pair together releases the complete shared stream.

### 4.5 Edge-case contract

| Fixture case | Accounting and coverage decision |
|---|---|
| Ordinary files, empty dirs, special files, symlinks | Count regular payload once per identity. Include empty directory rows. Count other types for diagnostics. Never follow links or open special files. Empty known scope gives measured zeros for supported metrics. |
| Sparse, independently allocated identical content | Logical bytes include holes, charged bytes use reports. Count independent objects/intervals even when content matches. Holes have no allocation address. |
| DECMPFS, inline payload | Preserve reported logical/allocated fields with their basis. Until the representation passes scope validation, private is a report only; physical/derived deductions for its uncovered bytes are unavailable. |
| Named resource fork, arbitrary small/large xattrs | Include forks on all-fork basis, preserve any fork omitted by a data mapping as a residual. Never add generic xattr length or compression xattr to fork totals. Recognize separate or inseparable billing in gate G3. |
| Hard links inside one dir, across siblings, outside root | Each containing subtree references the inode once. All names must disappear for its last live namespace reference to go away. |
| Full clones, chained clones, divergent clones | Collapse admitted equal streams only, regardless of creation history. Reclassify after writes. Full-stream groups can still share some blocks with other groups. |
| Partial clones, external full/partial peers | Per-inode private reports and conservative residuals. Selective mapping may tighten footprint. Unknown per-unit owners prevent positive shared reclaimability credit. |
| Snapshots and open-unlinked holds | Live report and referenced footprint can persist independently of R. A list of snapshot names gives no per-unit pin map. Record snapshot visibility separately. |
| Placeholder file/dir, nested provider root, eviction race | Count only available metadata. Zero allocated bytes only if actually reported. A skipped dataless directory creates a coverage hole. No content probe, followup or retry that could fetch it. |
| Firmlink, synthetic entry, overlapping mount view | Count one canonical directory traversal per actual (mount, dir-ID), record boundary/alias edge. Each segment has its own namespace policy. |
| HFS+, ExFAT, SMB, NFS | Use tested safe metadata basis per segment. Missing/stale IDs invalidate deduplication. Mark affected metrics unavailable instead of charging every name. |
| Denied path, rename/replacement, malformed record, interrupted/resource-limited pass | Retain independently established rows and errors. Propagate partial coverage to ancestors. Never fill a missing value with zero. |

## 5. Decision-gated architecture

The MVP is an unprivileged, read-only CLI with one metadata pass and a deterministic post-pass. Optional APFS fields improve answers only on the mounts/object classes that pass the gates. A mount capability record stores the backend, real mount identity and generation of that mount in this run, accepted masks, per-class evidence, tested scope, and reasons for disabling features. Keep discovery, OS decoding, observation normalization, set accounting and rendering separate. Only the discovery/read adapter performs filesystem calls. The model consumes synthetic observations equally well.

This section specifies the intended production architecture. Gate
references identify the empirical evidence required to qualify the
corresponding architectural decisions. The implementation schedule
and phase-specific acceptance criteria are defined in §11.

Phase 0 investigative utilities may exercise individual mechanisms or
minimal experimental models without implementing the complete production
architecture. Record the limits of such evidence explicitly. Properties
of the production implementation must be verified again when that
implementation exists.

1. **Startup and root resolution (G1, G5).** Before resolving even the input path, install and verify materialization-OFF and atime-updates-OFF policies at the supported scopes, on every I/O thread before its first lookup. Never loosen either policy on a retry. On a guard failure refuse traversal of any path where protection cannot be established. Open components against a held directory FD, with no symlink follow. Reject symlink root/components with a diagnostic. Handle relative paths using a held starting directory. Reject parent components crossing an unverified boundary. Inspect flags and real mount identity for each component. A user explicitly rooting a data volume can start a segment there. Unknown provider safety produces a skip/failure. [VERIFIED: Primary Source] Apple's opt-out guidance identifies `EDEADLK` as a possible outcome of access requiring materialization. Under the guard, record an expected dataless skip with its errno where the context confirms it. Otherwise retain the original I/O failure. [Apple TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files)
2. **Mount negotiation and firmlink detection (G2, G3, G5).** Get mount statistics and volume attributes separately. Check capability **valid** and **set**, then actual returned masks and value invariants. Cache by real mount instance (`REALDEVID`/`REALFSID` where validated), never by filesystem name or `st_dev` alone (E2 showed `stat`'s `st_dev` is identical for `/` and `/System/Volumes/Data`). For non-APFS start with baseline bulk or guarded `readdir`/`fstatat`, whichever passes on that mount. No APFS inference. Never apply physical-byte bounds to a remote server's `st_blocks` without a validated local allocation domain. When crossing is disabled, stop before descent. When enabled, segment at every verified real mount crossing and visit a physical directory only once. With ambiguous identity, stop the edge. **[EMPIRICALLY TESTED — Firmlink Trap]:** E2 demonstrated that single-path `getattrlist(..., FSOPT_NOFOLLOW)` still follows firmlinks and conceals `SF_FIRMLINK` (`/Applications` resolved directly to the Data target inode), whereas parent `getattrlistbulk` surfaces the System firmlink source with `SF_FIRMLINK` set. Accordingly, firmlink detection **must** occur via parent `getattrlistbulk` (`SF_FIRMLINK` and `ATTR_DIR_MOUNTSTATUS`) and/or `ATTR_CMNEXT_NOFIRMLINKPATH`, never single-call `getattrlist(..., FSOPT_NOFOLLOW)`. [VERIFIED: Primary Source] Darwin also defines `ATTR_DIR_MOUNTSTATUS` with mountpoint and trigger bits; qualify their reliability per mount in G5. Skip unresolved or automount-trigger edges before opening a child. At an admitted boundary verify the resolved directory FD's real mount and inode. A boot scan may exclude user data under the default boundary policy, which the summary must show. [Darwin attr.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h)
3. **Read path (G2).** Start modestly with aligned 64 KiB reusable buffers per worker. Request name, returned mask, object type, file ID/volume evidence, flags, per-entry error and required report sizes/link count. On verified APFS add only validated extension fields. Request data/fork breakdown lazily where clone admission requires it. Parser advances by checked record length, using returned bitmaps and the correct layout mode. No casts of packed bytes to native struct references. Validate count vs capacity, fit/alignment of next record, mandatory fields, signed `attrreference` offsets relative to the reference field, checked offset+length, and in-record terminator. Reject embedded separators/NUL before using a component. Reject impossible negative sizes or contradictions. Stop affected directory on malformed input. Never resume at a guessed offset.
4. **Recovery.** `ERANGE` grows the empty buffer up to a documented implementation cap (1 MiB initially). On unsupported masks retry minimal bulk on a freshly opened, identity-checked FD with a new cursor. If necessary restart guarded enumeration with `readdir`/`fstatat` or relative single attr calls. Build directory batches transactionally. Discard the prior attempt or reconcile the complete set by directory+raw name before committing. Never mix two iterators on the same cursor. Per-entry missing attrs remain missing. Retry individually only when guard, expected benefit and class permit. A reported zero with returned bit has a different representation from absent.
5. **Concurrency and races (G5, G9).** Bounded queue of directory IDs, one owner per directory cursor. Start with four local workers (one for unqualified/high-latency mounts until G9). Limit active directory FDs to `min(64, process soft FD limit less a 16-FD reserve)`, require at least one cursor plus a safe parent/root FD, and use a small bounded work batch. Coordinator assigns directory IDs. Workers return compact buffers to a single merger. If queue fills, claim local work without waiting on all other producers. Admit no unbounded pathname/FD queue. On reopen rebuild the component chain from directory parents, checking each expected identity. Probe/recheck before and after reads using file ID, size, change time and applicable generation. On change retry once, then mark raced. Correlate link/refcount inconsistencies across observations. These checks detect some changes. Live output always says `best_effort`. No promise of a point-in-time walk. A separately supplied, verified immutable fixture can use `immutable` consistency.
6. **Sharing (G3, G4).** Inode dedup precedes stream grouping. Unshared, single-link ordinary files fold directly into their parent directory's accumulators on the fly (§6). Keep full matches, possibly sharing and unknown as distinct internal states. External full-peer evidence affects ownership closure, not referenced bytes. Start with algebraic intervals in §4. Unknown snapshots/open handles keep R low endpoint at zero unless a gated independent argument establishes more.
7. **Experimental deep mode (G6).** Use a second guarded enumeration to recover candidate names from compact (mount, inode, parent) records without retaining all filenames. Match observations and change tokens before querying. Incomplete coverage of this second pass limits only deep evidence. Only on vetted local APFS, only resident ordinary data streams selected by sharing evidence or ambiguous partial group status. Recheck guard, parent and identity. Open read-only/nonblocking/no-follow and verify FD type and identity before `fcntl`. Prevent a regular-file-to-special-node substitution from causing device-open side effects by admitting deep opens only when the selected Darwin open mechanism or immutable source proves safe for that class. Otherwise skip. Never probe providers, compressed/resource streams or unmanaged devices by default. Initial experimental caps per scan are 100,000 mapping calls, 30 s spent in deep work, 256 MiB for all mapping state and 5 million owner-span incidences. Stop admitting new work when any cap is reached. A blocked kernel call can outlive the soft time budget. Validate positive progress, EOF, holes, signed offsets, comparability and changes before retaining runs. Partition by proven physical address domain. Normalize half-open intervals in allocation units, counting tails only where proven. Fall back per-file. No automatic deep scans or per-block full-volume walks. Merge reliable mapped intervals with unknown residuals using §4.3. Report no raw physical addresses.
8. **Diagnostics and cache.** Save operation, path component, errno, affected field and scope. Classify `EACCES` as access denied and `EPERM` as operation denied. Both remain original errnos. [VERIFIED: Primary Source] Apple distinguishes BSD permission failures from policy denials, and multiple access-control mechanisms can deny access. Attach “privacy restriction possible” only when context warrants it. [Apple file access errors](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox) Reserve confirmed TCC for externally established evidence. No privilege escalation. No persistent cache in MVP. [VERIFIED: Primary Source] Apple's event stream is advisory and dropped events can require a full scan. A future cache must invalidate all affected cross-subtree link/stream relations, mount epoch and snapshots as well as changed directory rows. [Apple FSEvents guide](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/UsingtheFSEventsFramework/UsingtheFSEventsFramework.html)

**Presentation contract for §8.** Every directory exposes the eight keys in §4.2. Metric quality is exactly `exact|estimated|bounded|unavailable`, plus independent row `coverage=complete|partial` and scan `consistency=best_effort|immutable`. Exact means exact on the specified observed basis under the stated consistency. An observation sum from a partial branch cannot be presented as the full subtree total. Use bounded `[known,+∞)` when justified for a stable nonnegative sum. Otherwise unavailable. Estimated values may carry separately proven bounds. Decimal byte strings, nullable endpoints. Null upper means unbounded/unknown only for bounded or estimated, no value for unavailable. Preserve genuine zero. The allowed per-metric and row reason codes are `missing_attribute, unsupported_fs, scope_mismatch, identity_unknown, external_link, external_clone, partial_sharing, snapshot_unknown, snapshot_present, open_holds_unknown, dataless_skipped, boundary, alias, access_denied, operation_denied, tcc_possible, raced, malformed, budget, guard_unavailable, mapping_incomplete, io_error, interrupted`. Intentional excluded mount/alias is a scope annotation. Inaccessible or unresolved in-scope content is partial. Lack of optional physical evidence changes quality without making namespace traversal partial. Emit directory rows only, including root. Scope always regular-file payload, no virtual cross-volume total. Human defaults show apparent, allocated, footprint interval and reclaimable interval with units and coverage. JSON always includes provenance and all eight.

## 6. Data structures, algorithms and memory budget

**Traversal storage and fast-path folding.** Plan fixed-width structure-of-arrays or equivalent packed vectors. All sizes below are proposed **resident budget charges**, subject to layout/RSS checks in Phase 6. Use checked `u64` inputs and a single reusable signed 128-bit difference scratch vector (`std::vector<__int128>` of length `D`) executed one metric pass at a time rather than storing dozens of simultaneous `i128` accumulators per directory. Serialize byte results as exact decimal strings. Partition by mount so a compact mount ID suffices. Parent IDs and offsets use `u32` with checked limits. On exhaustion emit a resource diagnostic before wrap. Names are raw bytes. Intern directory components only. No full paths per file. Reserve queue capacity before allocating observations, and use segmented slabs to avoid transient doubling.

**Unshared-file fast path.** During traversal, classify any regular file with verified `linkcount == 1`, `EF_MAY_SHARE_BLOCKS == 0`, `CLONE_REFCNT <= 1` (or clone tracking inactive), `PRIVATESIZE == ALLOCSIZE` (when private tracking active), resident/uncompressed, non-raced and complete required attributes as **purely additive**. Fold its `L`, `A`, `P` and coverage contributions directly into its parent directory's local additive totals and emit **no** `FileOccurrence` record. Retain `FileOccurrence` entries only for the complex subset $N_{\text{complex}}$ (hard-linked files, shared or potentially shared files, dataless/compressed/anomalous files, or segments with incomplete link/sharing metadata). On typical workstations, $N_{\text{complex}}$ is 5–30% of total regular names $N_{\text{total}}$, eliminating most global sorting and resident memory.

| Item | Concrete layout/charge | Count |
|---|---|---|
| File occurrence (complex subset only) | 8 × `u64` (file ID, L, A, P, data allocation, clone ID, extended flags, change token) plus 4 × `u32` (parent dir, link count, full refcount, validity/class bits). 80 B. Mount implicit in partition. Same-directory hard-link names count as separate entries. Use transactional directory membership to avoid double ingestion. | $N_{\text{complex}} \le N_{\text{total}}$ |
| Directory index + finalized totals | 16 B real ID/mount token, 12 × `u32` (48 B: parent, depth, names offset/len, first child, next sibling, preorder, end, heavy child, chain head, flags, diagnostics), 128 B compact local additive totals + finalized `u64`/status metric slots (populated sequentially by pass), and 32 B average name/arena budget. Total 224 B/dir. Keep a separate measured distribution for long names. | D |
| Group | 2 × `u64` key/value (stream or hard-link identity, common data size), 8 × `u32` (range start/length, owner/internal counts, first/LCA, flags, expected refs), 16 B scratch, totaling 64 B. Build hard-link and full-stream groups in separate passes. G is peak concurrently retained. | G |
| Sort/incidence workspace | Two `u32` file indexes and two `u32` parent/permutation indexes per retained occurrence, 16 B/$N_{\text{complex}}$. Reuse across sorting passes. Large fanouts consume member slots already in $N_{\text{complex}}$. No hash set per directory. | $N_{\text{complex}}$ |
| Directory lookup, scratch fold & fixed overhead | 32 B/dir for preallocated hash slots/load factor and ordering, plus 16 B/dir for the single reusable `std::vector<__int128>` difference-fold scratch buffer (48 B/dir combined). Traversal queues, 1–4 buffers, worker stacks, streaming encoder, diagnostics/allocator headroom initially charge 64 MiB total separately. | D + fixed |
| Experimental mapped runs | Two `u64` offsets (start, end), two `u32` owner/domain or event indexes = 24 B/run. Two packed (offset `u64`, owner+kind `u32`, domain `u32`) endpoints = 32 B/run. Reuse for sort/sweep. 56 B/run plus active-owner and incidence work. Reserve from a hard separate budget. | K measured runs |

**Metadata budget = 96 $N_{\text{complex}}$ + 272 D + 64 G + 64 MiB.**
* **Typical workstation ($N_{\text{complex}} = 0.2 N$, $D = N/20$, $G = 0.05 N$):** 36 B per total regular entry plus fixed costs — **~98.3 MiB at 1M** and **~407.3 MiB at 10M** (decimal entry counts, binary memory units).
* **Clone-heavy worst case ($N_{\text{complex}} = N$, $D = N/20$, $G = N/10$):** 116 B per regular entry plus fixed costs — **~174.6 MiB at 1M** and **~1.14 GiB at 10M**.
* **Adversarial all-pairs case ($N_{\text{complex}} = 10\text{M}$, $D = 0.5\text{M}$, $G = 5\text{M}$):** 1,416,000,000 bytes plus 64 MiB, **~1.38 GiB**.
* A directory-heavy tree with $D \approx N$ changes the dominant term to `272 D` (~2.5× lower than storing 32 simultaneous `i128` accumulators per directory). With 2M runs the deep base adds 112 MB before incidence. Meter all queues, actual names, re-open state, per-directory transactional batches, active sets and transient allocations against the cap. For very wide directories transfer each tentative chunk into the canonical slab with an attempt ID and rollback list, without a second full copy. Cap retained diagnostic samples and keep counts. At the cap, end deep work with metadata results, or give an explicit incomplete metadata result/error if essential storage is exhausted. Never silently drop owners or write spill files in MVP.

**Aggregation without one set per subtree.**

1. Build the directory forest and a sorted list of children per parent (bytewise names) after discovery. For LCA computation only, give disjoint component roots of a mount one virtual parent. A closed-group credit landing there contributes to no emitted row. Compute preorder, subtree ends, heavy-child and chain head with iterative DFS. Heavy-light LCA uses $O(D)$ space and $O(\log D)$ per pair. No recursion on adversarial depth. Ordering of emitted rows follows the directory tree. First traversal order has no accounting significance. Resolve competing canonical alias paths deterministically (root/physical spelling preferred, then shortest cycle-free path and raw lexical order). Defer display parenting or relabel after discovery.
2. Sort retained complex occurrence indexes ($N_{\text{complex}}$) by `(mount, file ID, parent preorder)`. For each identity verify all observations agree on required fields. Conflicting reports mark the affected group raced. Preserve number of distinct names before deduplicating parent directory IDs. For equal hard-link parents in one directory, the name multiplicity still matters for link closure.
3. For each referenced metric pass, zero the single reusable `std::vector<__int128>` scratch buffer, seed each directory with its local fast-path additive total, then fold complex items: for a unit/group weight $w$ referenced from distinct parent directories $p_1 \dots p_k$ sorted by preorder, add $+w$ at each $p_j$ and $-w$ at $\text{LCA}(p_{j-1}, p_j)$ for $j = 2 \dots k$. Fold signed differences from leaves to root and write the finalized `u64` result into each directory's output slot. In any subtree containing $m > 0$ parents the sorted parents form one contiguous subsequence, giving $m - (m - 1) = 1$ charge. A subtree with zero parents receives none. Apply the same recipe for per-inode $L, A, P$, absence/coverage counters and per-group shared stream contributions. A subtree maximum over candidate per-file values uses ordinary postorder max, never signed sums. For $C$ subtract $d$ once per admitted inode and add $d$ once for the represented group. Do not require cloning peers to all be inside $T$.
4. Separately compute `exclusive_live` and `reclaimable` credits/upper bounds via LCA folds:
   * **Hard-linked and non-stream charges:** For each certified closed inode (or potentially closed inode for the upper bound, excluding inodes with a confirmed external link), assign its non-stream charge — $A_i$ for ungrouped inodes, or $(A_i - d_g)$ for inodes admitted to a full-clone group $g$ — to `LCA(first, last)` of its sorted hard-link parents, then fold upward.
   * **Admitted full-clone streams:** For each admitted full-clone group $g$ with validated full refcount $c_g$ and common data size $d_g$, check scan-root closure: if $c_g > k_g(\text{root})$ (a live full peer exists outside the scan root), or if any member inode has a confirmed external hard link, credit **`0`** everywhere for $d_g$. Otherwise (all live full-clone peers and their hard links were observed inside the scan root, or closure is merely possible under missing counts), credit $d_g$ **once** at the **group-wide LCA** — `LCA(first, last)` over the union of all sorted parents of all member inodes in group $g$ — and fold upward. Thus a sibling directory holding only part of a full-clone group receives `0` upper-bound credit for $d_g$, while their lowest common ancestor receives $d_g$ once.
   * For missing link counts on otherwise completely observed inodes use the known-name LCA as the earliest possible closure, or an ordinary referenced sum as a looser upper. For an uncertain owner set inside a partial scan, no finite upper for an unobserved subtree without independent evidence. Flag propagation and aggregation of evidence counters use the same ancestor fold.
5. In deep mode, sort runs per comparable domain into endpoint events, sweep to maximal disjoint half-open spans with constant active owners. Dedup runs of one inode first. At equal offsets process all starts/ends as a batch. Active state applies to the next span. For each qualified span apply the referenced-union algorithm to the union of its owners' name parents. Reuse one owner incidence buffer. Bound **work as well as runs** (nested intervals can induce quadratic owner-span incidences). If the budget is exhausted, use only a proven complete prefix of physical spans and its matching per-inode $m_i$, or discard the deep contribution wholesale. Unmapped bytes re-enter §4.3. Choose the tighter of metadata-only and mapped bounds.
6. Postorder compute bounds/quality once per row, output incrementally. Complexity $O(N_{\text{total}} + N_{\text{complex}} \log N_{\text{complex}} + N_{\text{complex}} \log D + D \log D)$ for metadata sorting/grouping/LCA (constant number of metric passes). Deep adds $O(K \log K + J \log D)$ with $J$ the materialized owner/name incidences over spans, assuming preorder-merged incidence lists. Independent sorting adds up to $O(J \log N_{\text{complex}})$. The initial metadata memory cap is 2 GiB, including all retained structures. Deep has a separate 256 MiB allowance. Use a work cap to keep a highly fragmented clone family from monopolizing the scan.

## 7. Implementation language decision

Select **C++23 built with Meson and Apple Clang directly against the target macOS SDK**. Compiling directly against `<sys/attr.h>`, `<sys/stat.h>`, `<sys/snapshot.h>`, `<sys/resource.h>`, `<fcntl.h>` and `<unistd.h>` eliminates an FFI shim and constant-export pipeline, selects the SDK entry points (including inode-width variants) and variadic `fcntl` layouts natively, provides `static_assert` checks on `sizeof`/`offsetof` at compile time, and lets Phase 0 probes, fixture helpers and the main binary share one Meson build graph.

Enforce explicit safety guardrails in C++23:
- Compile all builds (including release) with `-mmacosx-version-min=15.0`, `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE`, `-Wall -Wextra -Werror`, and no unguarded pointer arithmetic on wire buffers.
- Isolate all packed-buffer decoding inside a small bounds-checked `ByteCursor` over `std::span<const std::byte>` using `std::memcpy` for unaligned scalar reads and checked overflow helpers (`__builtin_add_overflow` / `__int128` utilities + exact decimal formatting for `> 2^53`).
- Use RAII wrappers (`UniqueFd`) for descriptors, `std::variant`/`std::optional` (with no unchecked dereferences or `.value_or(0)` fallbacks for absent attributes) for the §4/§8 state machine, and a small blocking `std::thread` pool with a bounded queue (no async runtime).
- Keep runtime dependencies at zero (in-tree streaming JSON encoder and CLI parser), manage any unit-test harness via Meson, and run dedicated Meson sanitizer (`-Db_sanitize=address,undefined`, `-Db_sanitize=thread`) and libFuzzer targets against malformed `getattrlistbulk` buffers in CI.

| Candidate | ABI, parser and concurrency design | Build/distribution tradeoff |
|---|---|---|
| C++23 (selected) | [VERIFIED: Primary Source] Apple documents feature support by Clang, libc++ and deployment target. Compile against SDK headers directly, use `std::span` plus `memcpy`, checked offsets, RAII for FDs and a bounded thread pool. [Apple C++ language support](https://developer.apple.com/xcode/cpp/) | Direct SDK access with zero ABI glue, unified Meson build for probes/fixtures/CLI/sanitizers, and minimal arm64 Mach-O footprint. C++23 mode alone does not settle deployment of a library feature; validate used `libc++` features against macOS 15.0, enable extensive `libc++` hardening and fuzz lifetime/offset handling. |
| Rust | [VERIFIED: Primary Source] Rust supports Apple Darwin targets and the deployment-target environment setting. Requires a small C ABI layer and `build.rs` to track SDK constants/layout assertions, while slices, algebraic enums and checked arithmetic give strong compile-time invariants. [Rust Darwin targets](https://doc.rust-lang.org/rustc/platform-support/apple-darwin.html) | Strong alternative for the state machine and parser safety, at the cost of maintaining a Darwin C shim and split probe/production tooling for a project with almost no external runtime dependencies. |
| Swift | [VERIFIED: Primary Source] Swift imports Clang modules. Raw-buffer APIs include unaligned loads. Use Darwin types, byte buffers, explicit bounds checks and fixed I/O threads or queues. [Swift Clang interop](https://www.swift.org/documentation/cxx-interop/) · [Swift raw buffer](https://developer.apple.com/documentation/swift/unsaferawbufferpointer) | Direct SDK access and native packaging are attractive. Benchmark temporary allocation/ARC, Foundation URL bridging, deployment and runtime dependencies before choosing Swift for this hot loop. |
| C / Zig | C would use SDK structs, `memcpy` and pthreads with explicit ownership/error cleanup. [VERIFIED: Primary Source] Zig documents C header import/translation and ABI-compatible extern structures. In Zig, use a fixed set of native threads and keep alignment, checked bounds and allocator lifetimes explicit. [Zig language reference](https://ziglang.org/documentation/0.15.2/) | Plain C increases manual parser/RAII/state-machine review compared to C++23. Zig is a viable native binary but requires a separate SDK-import and toolchain qualification lane. |

No binary-size or throughput ranking is assumed. In Phase 0 build the ABI probe with Meson and Apple Clang targeting `15.0`, verify used C++23/`libc++` library features compile cleanly against the deployment floor, inspect Mach-O imports and load commands, then measure stripped size and launch time on actual target systems. Phase 6 measures the full program. Phase 9 signs and validates the release artifact.

## 8. Command line and output contract

The proposed executable is `apfsdu`. Use:

```text
apfsdu scan [--format human|json] [--depth N|all] [--all-metrics]
            [--cross-mounts] [--experimental-deep]
            [--sort apparent|allocated|footprint|reclaimable|name]
            [--top N] [--min-size BYTES] [--si|--bytes]
            [--] [ROOT]
```

Also support `apfsdu --help`, `apfsdu scan --help` and `apfsdu --version`. Help and version write to stdout and exit 0 without scanning. `[ROOT]` accepts at most one directory root and defaults to `.` when omitted. The defaults are human output, depth 1 (root at depth 0), no mount crossings, metadata-only acquisition, and binary units (`KiB`/`MiB`/`GiB`). Depth limits displayed directory rows and leaves scan scope and metric values intact. `N` is a nonnegative decimal integer, with `0` giving a summary and `all` giving the full directory tree. Each crossed segment starts at depth 0. `--all-metrics` includes every metric in human output; JSON always includes them. `--` protects a root beginning with a hyphen. All commands run as a standard user.

**Human-only display controls.** `--sort` orders displayed sibling children in human output (default `footprint` descending by upper bound then lower bound, with ties broken by bytewise name; `name` uses deterministic bytewise order). `--top N` limits displayed children per directory (summarizing omitted siblings in a footnote line) while leaving parent totals intact. `--min-size BYTES` hides human-mode rows below the threshold without altering parent totals. `--si` formats decimal SI units (`kB`/`MB`/`GB`) and `--bytes` formats raw byte integers (`--si` and `--bytes` are mutually exclusive). Passing `--sort`, `--top`, `--min-size`, `--si`, or `--bytes` together with `--format json` returns exit 2 to prevent silent ambiguity; JSON output is always strictly deterministic preorder with exact decimal byte strings.

```sh
apfsdu scan                                            # scans "." at depth 1, human output
apfsdu scan --depth 0 /System/Volumes/Data/Users
apfsdu scan --depth 2 --top 20 --sort reclaimable ./workspace
apfsdu scan --format json --experimental-deep ./cloned-builds
```

| Exit | Outcome |
|---|---|
| 0 | Complete traversal under the chosen boundary policy. Optional evidence and metrics may be unavailable. |
| 1 | Partial traversal with a usable report, or an explicitly requested deep pass that could not run or finish within its declared scope. Unmapped residuals inherent in an admitted selective pass are described by the metrics. |
| 2 | Invalid invocation (including conflicting options or human-only flags paired with `--format json`). Print usage diagnostics to stderr before any scan. |
| 3 | Scan refused or failed before producing usable rows, including an unsafe or invalid root or guard setup failure before root resolution. For a valid invocation emit the failure envelope when output is writable. |
| 130 | Interrupted by `SIGINT`. Emit an interrupted envelope with any usable results if finalization is possible. |

For non-APFS segments use the negotiated safe metadata backend and basis. Report unsupported APFS quantities as unavailable with `unsupported_fs`. Physical bounds require the validated domain and evidence in §4. When deep is requested but no segment is eligible, run the guarded metadata pass, report deep unavailable and return 1 if a usable report exists. Report mixed eligibility per segment. Any requested but unavailable/partial segment makes the deep request partial (exit 1). A qualified segment with zero candidates counts as complete and performs zero mapping calls. Guard verification failure prevents all lookups on the affected worker or branch. Refuse a root without verified protection and mark an unresolved in-scope branch partial. A failure to finish writing stdout is an output error (exit 3, stdout may be truncated).

For example, a bounded footprint can serialize as the following metric object inside a row. The lower endpoint uses two disjoint private 4 KiB portions and at least one 4 KiB residual. This deliberately leaves the amount shared outside the subtree unresolved.

```json
{"status":"bounded","basis":"darwin_all_forks","lower":"12288","upper":"16384","reasons":["partial_sharing"],"provenance":{"sources":["ATTR_FILE_ALLOCSIZE","ATTR_CMNEXT_PRIVATESIZE"],"conditions":["stable observations","validated common fork scope"]}}
```

Human output goes to stdout. Show segment filesystem/basis, safely escaped paths, apparent, reported allocated, footprint and reclaimable. Render ranges such as `4–12 KiB` or `≥ 4 KiB`, true zero as `0 B`, and unavailable as `—`. Label estimates and partial coverage. Mark report-only private bytes as such wherever surfaced. Summarize excluded boundaries, uncertainty and sampled failures with the total omitted. Show live consistency as best effort. JSON stdout contains one UTF-8 document followed by a newline, with progress and invocation diagnostics confined to stderr.

Directory output in JSON is deterministic preorder of bytewise-sorted children per segment. Canonical IDs and segment IDs are scan-local strings. Edges include the source directory, entry component, policy disposition and target when known. Record intentional boundary exclusions and canonical-directory aliases without duplicating charges or making coverage partial. Unresolved in-scope edges make coverage partial and carry a reason. An alias points to its canonical row ID. IDs use segment order and canonical directory preorder assigned after aggregation. Keep boundary endpoint directory rows as context even beyond the depth filter so edge references can always be resolved. Report edges independently of row depth, and never combine segment metrics into a synthetic total.

A path is an ordered array of raw name components relative to its segment root. The input root spelling is preserved separately (always serialized as raw bytes even on a failure envelope where `segments` is empty). Path objects contain RFC 4648 standard padded base64 over the original bytes and a safe display rendering. Escape backslash, control and non-ASCII bytes using visible ASCII escapes (hex for raw bytes). Never use display text for lookup or identity. Array membership preserves separator boundaries. An error includes raw components even if its directory falls outside the display depth.

Counters count durable observations before display filtering and after transaction rollback, including regular-file names before hard-link deduplication, directory identities once, and known skipped entries as namespace entries without imagining their descendants. Edge counts cover every discovered policy edge. Keep exact error totals and counts by reason, plus at most 128 sampled errors, ordered by segment and raw path then operation and reason. Cap diagnostic storage while selecting samples. For each error select one primary reason for the histogram. A contextual `tcc_possible` hint may additionally appear on the row. Use original POSIX errno where applicable and null otherwise. A path on the failure envelope can be null if no segment resolved. Unknown evidence is distinct from a returned zero.

The following JSON Schema defines version 1. The scope literal below refers to regular-file payload on the declared segment basis. Only qualified local domains support physical allocation claims. Cross-object invariants additionally require unique IDs, valid segment/basis references, exact totals for retained plus omitted errors, numeric lower ≤ upper, and an estimate inside supplied bounds. A metric basis, when set, matches its segment's byte-report basis. Keep any tighter interval for actual physical union on footprint. The `clone_adjusted` point can exceed that interval because the estimator only discounts recognized full streams. Provenance names the actual input fields or evidence and the assumptions that condition the value or bounds. For an exact metric, coverage and evidence must establish the quantity under the stated consistency. Use bounded for known nonnegative partial sums with a justified lower bound and null upper unless an independent finite upper exists. A detected incoherent epoch may preclude even a lower bound. Estimated endpoints are optional and individually nullable. Unavailable metrics have no value or endpoints. For unsupported quantities retain provenance and reasons. Observe the model's scope and closure rules independently of schema validation.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "scope", "root", "outcome", "consistency", "segments", "edges", "counters", "errors"],
  "properties": {
    "schema_version": {"const": 1},
    "scope": {"const": "regular_file_payload"},
    "root": {"$ref": "#/$defs/raw"},
    "outcome": {"enum": ["complete", "partial", "failed", "interrupted"]},
    "consistency": {"enum": ["best_effort", "immutable"]},
    "segments": {"type": "array", "items": {"$ref": "#/$defs/segment"}},
    "edges": {"type": "array", "items": {"$ref": "#/$defs/edge"}},
    "counters": {
      "type": "object", "additionalProperties": false,
      "required": ["entries", "regular_names", "directories", "edges", "errors", "errors_omitted", "errors_by_reason"],
      "properties": {
        "entries": {"$ref": "#/$defs/count"},
        "regular_names": {"$ref": "#/$defs/count"},
        "directories": {"$ref": "#/$defs/count"},
        "edges": {"$ref": "#/$defs/count"},
        "errors": {"$ref": "#/$defs/count"},
        "errors_omitted": {"$ref": "#/$defs/count"},
        "errors_by_reason": {
          "type": "object", "propertyNames": {"$ref": "#/$defs/reason"},
          "additionalProperties": {"$ref": "#/$defs/count"}
        }
      }
    },
    "errors": {"type": "array", "maxItems": 128, "items": {"$ref": "#/$defs/error"}}
  },
  "$defs": {
    "id": {"type": "string", "minLength": 1},
    "count": {"type": "string", "pattern": "^(0|[1-9][0-9]*)$"},
    "endpoint": {"anyOf": [{"$ref": "#/$defs/count"}, {"type": "null"}]},
    "basis": {"enum": ["darwin_all_forks", "posix_stat", null]},
    "coverage": {"enum": ["complete", "partial"]},
    "reason": {"enum": [
      "missing_attribute", "unsupported_fs", "scope_mismatch", "identity_unknown",
      "external_link", "external_clone", "partial_sharing", "snapshot_unknown",
      "snapshot_present", "open_holds_unknown", "dataless_skipped", "boundary",
      "alias", "access_denied", "operation_denied", "tcc_possible", "raced",
      "malformed", "budget", "guard_unavailable", "mapping_incomplete", "io_error", "interrupted"
    ]},
    "reasons": {"type": "array", "uniqueItems": true, "items": {"$ref": "#/$defs/reason"}},
    "raw": {
      "type": "object", "additionalProperties": false,
      "required": ["base64", "display"],
      "properties": {
        "base64": {"type": "string", "contentEncoding": "base64", "pattern": "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"},
        "display": {"type": "string", "pattern": "^[ -~]*$"}
      }
    },
    "path": {"type": "array", "items": {"$ref": "#/$defs/raw"}},
    "location": {
      "type": "object", "additionalProperties": false, "required": ["segment", "directory"],
      "properties": {"segment": {"$ref": "#/$defs/id"}, "directory": {"$ref": "#/$defs/id"}}
    },
    "metric": {
      "type": "object", "additionalProperties": false,
      "required": ["status", "basis", "provenance", "reasons"],
      "properties": {
        "status": {"enum": ["exact", "estimated", "bounded", "unavailable"]},
        "basis": {"$ref": "#/$defs/basis"},
        "value": {"$ref": "#/$defs/count"},
        "lower": {"$ref": "#/$defs/endpoint"},
        "upper": {"$ref": "#/$defs/endpoint"},
        "reasons": {"$ref": "#/$defs/reasons"},
        "provenance": {
          "type": "object", "additionalProperties": false,
          "required": ["sources", "conditions"],
          "properties": {
            "sources": {"type": "array", "items": {"type": "string"}},
            "conditions": {"type": "array", "items": {"type": "string"}}
          }
        }
      },
      "oneOf": [
        {"properties": {"status": {"const": "exact"}}, "required": ["value"],
          "not": {"anyOf": [{"required": ["lower"]}, {"required": ["upper"]}]}},
        {"properties": {"status": {"const": "estimated"}}, "required": ["value"]},
        {"properties": {"status": {"const": "bounded"}, "lower": {"$ref": "#/$defs/count"}},
          "required": ["lower", "upper"], "not": {"required": ["value"]}},
        {"properties": {"status": {"const": "unavailable"}, "reasons": {"minItems": 1}},
          "not": {"anyOf": [{"required": ["value"]}, {"required": ["lower"]}, {"required": ["upper"]}]}}
      ]
    },
    "metrics": {
      "type": "object", "additionalProperties": false,
      "required": ["apparent", "allocated", "private", "shared", "clone_adjusted", "footprint", "exclusive_live", "reclaimable"],
      "properties": {
        "apparent": {"$ref": "#/$defs/metric"}, "allocated": {"$ref": "#/$defs/metric"},
        "private": {"$ref": "#/$defs/metric"}, "shared": {"$ref": "#/$defs/metric"},
        "clone_adjusted": {"$ref": "#/$defs/metric"}, "footprint": {"$ref": "#/$defs/metric"},
        "exclusive_live": {"$ref": "#/$defs/metric"}, "reclaimable": {"$ref": "#/$defs/metric"}
      }
    },
    "row": {
      "type": "object", "additionalProperties": false,
      "required": ["id", "path", "coverage", "reasons", "metrics"],
      "properties": {
        "id": {"$ref": "#/$defs/id"}, "path": {"$ref": "#/$defs/path"},
        "coverage": {"$ref": "#/$defs/coverage"}, "reasons": {"$ref": "#/$defs/reasons"},
        "metrics": {"$ref": "#/$defs/metrics"}
      }
    },
    "segment": {
      "type": "object", "additionalProperties": false,
      "required": ["id", "filesystem", "basis", "backend", "snapshot_visibility", "deep", "rows"],
      "properties": {
        "id": {"$ref": "#/$defs/id"}, "filesystem": {"type": "string"}, "basis": {"$ref": "#/$defs/basis"},
        "backend": {"type": "string"},
        "snapshot_visibility": {"enum": ["unknown", "visible_empty", "visible_nonempty"]},
        "deep": {"enum": ["not_requested", "complete", "partial", "unavailable"]},
        "rows": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/row"}}
      }
    },
    "edge": {
      "type": "object", "additionalProperties": false,
      "required": ["from", "entry", "disposition", "to", "reasons"],
      "properties": {
        "from": {"$ref": "#/$defs/location"}, "entry": {"$ref": "#/$defs/raw"},
        "disposition": {"enum": ["crossed", "excluded", "alias", "unresolved"]},
        "to": {"anyOf": [{"$ref": "#/$defs/location"}, {"type": "null"}]},
        "reasons": {"$ref": "#/$defs/reasons"}
      },
      "if": {"properties": {"disposition": {"enum": ["crossed", "alias"]}}},
      "then": {"properties": {"to": {"$ref": "#/$defs/location"}}}
    },
    "error": {
      "type": "object", "additionalProperties": false,
      "required": ["operation", "segment", "path", "field", "scope", "errno", "reason"],
      "properties": {
        "operation": {"type": "string", "minLength": 1},
        "segment": {"anyOf": [{"$ref": "#/$defs/id"}, {"type": "null"}]},
        "path": {"anyOf": [{"$ref": "#/$defs/path"}, {"type": "null"}]},
        "field": {"type": ["string", "null"]},
        "scope": {"enum": ["scan", "segment", "subtree", "entry", "metric"]},
        "errno": {"type": ["integer", "null"], "minimum": 1},
        "reason": {"$ref": "#/$defs/reason"}
      }
    }
  }
}
```

## 9. Reproducible fixtures and acceptance tests

All commands here are recipes for Phase 0 and CI, with destructive actions restricted to disposable local sparse images. Run locally on the development Mac and in CI on hosted `macos-15` and `macos-latest` runners as a standard user. Host-system observations are read-only. Never pass a user-supplied path, existing disk, boot device, or Time Machine target to a mutation helper. Keep command logs, OS build, SDK, raw observations, and random seeds. Keep artifacts outside the measured volume. Every proposed platform behavior and setup in §§9.1–9.4 is [UNVERIFIED — PHASE 0 GATE] until its stated controls pass on the target build.

### 9.1 Allocation oracle and isolation

Each case × action starts with a new single-volume sparse APFS image in its own container. Keep the disk image, binary, stdout, stderr and generator sources outside the mount. For a test involving multiple mounts, create a fresh independent image per extra mount. Capture a generated manifest of exact paths, roles, bytes written, expected sharing relations, external names, and known holds. For repeatability, use a pinned seeded generator (e.g. SHA-256(seed || 64-bit big-endian counter), concatenated), record seeds and hashes, and use distinct seed ranges for unrelated data and overwrites. Close writers after `fsync`. Do not create data by copying an existing file unless deliberately cloning.

Illustrative setup in a dedicated shell. The harness must check every exit and validate the plist before running payload scripts.

```sh
case_dir="$(mktemp -d "${TMPDIR:-/tmp}/disk-scan-fixture.XXXXXXXX")"
mkdir "$case_dir/vol"
hdiutil create -size 4g -type SPARSE -layout GPTSPUD -fs APFS \
  -volname DiskScanFixture "$case_dir/case"
hdiutil attach -nobrowse -owners on -mountpoint "$case_dir/vol" \
  -plist "$case_dir/case.sparseimage" > "$case_dir/attach.plist"
diskutil info -plist "$case_dir/vol" > "$case_dir/info.plist"
diskutil apfs list -plist > "$case_dir/containers.plist"
```

[UNVERIFIED — PHASE 0 GATE] G3/G7 run the above, including the ownership setting, and verify the exact image path against `hdiutil info -plist`, confirming that the APFS volume at the generated mountpoint belongs to a new single-store, single-volume container backed only by that attachment. Require ownership enforcement via a permissions control. Before each mutation recheck mount/device identity and target finite manifest entries using held FDs and no-follow operations. Cleanup closes fixture handles, detaches the recorded image device and deletes only generated paths after confirming the mount is gone.

Use a tiny `fstatfs` sampler against a mount-root FD opened before measuring. Record raw `f_bsize`, `f_blocks`, `f_bfree`, `f_bavail`, mount identity and monotonic timestamp. Calculate signed Δ = post minus pre free bytes as `f_bfree * f_bsize` with checked wide arithmetic. Independently log `diskutil apfs list -plist` container free/capacity as a cross-check, never sum volume free counts. [VERIFIED: Primary Source] Apple's `statfs` specification provides the free-block and fundamental block-size fields. [Apple statfs](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/statfs.2.html)

Take a pre-action `fstatfs` sample, run a read-only scan and confirm Δ ≈ 0, then unlink the exact manifest names (or close the intended open-FD hold) and take a post-action `fstatfs` sample. Check each nonzero calibrated payload action (using ≥64 MiB for coarse release checks) against `|Δ − expected| ≤ ε` and each no-release transition against `|Δ| ≤ ε`, with `ε = 8 MiB` (expanding only if a matched no-op control shows higher background metadata variance). Small files/forks get exact metadata/representation tests, never a claim inferred from coarse Δ. Container Δ includes metadata, transaction timing and allocator behavior, so it corroborates modeled large payload differences and does not certify a per-file metric. Assert exact integer counters against independent known bytes or a single-entry observation. Assert bounded results contain the known model value for fully constructed domains, and require unavailable when the applicable scope gate fails.

Use this fixture-only clone helper (compile with `xcrun clang -Wall -Wextra -Werror clone.c -o clone` outside the image). [VERIFIED: Primary Source] `clonefile` creates a copy-on-write clone or returns an error. [Apple clonefile manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/clonefile.2)

```c
#include <stdio.h>
#include <sys/clonefile.h>

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    if (clonefile(argv[1], argv[2], 0) == 0) return 0;
    perror("clonefile");
    return 1;
}
```

The wrapper accepts relative manifest paths on the verified image, requires a regular resident source and absent destination, and aborts on nonzero exit. Never retry with a copying utility. Add a negative control with destination on a different image and require clone failure plus no admitted group. Validate object identities separately. For metadata, write a small C probe against the installed SDK for `lstat`, single and bulk attrlists, mount identities (`REALDEVID`/`REALFSID` unpacked values), and gated mapping. Record requested/returned masks, signed errno, and raw buffer hashes before decoding. Compare that probe and CLI outputs for each run. Attribute meanings and limitations are in §3.

### 9.2 Case construction and assertions

Paths below are relative to the verified fixture volume. Default scan root is `scan`, with outside peers under `external`. An action refers to unlinking only the named fixture entries, with fresh images per deletion permutation. Plain files used in coarse trials are 256 MiB and have independently generated incompressible payload unless specified. Where appropriate check byte equality and survivor hashes in the setup harness outside the measured scan window.

| §4.5 case | Setup and controls | Required assertions |
|---|---|---|
| Ordinary, empty, special, symlink | `mkdir -p scan/empty scan/ordinary external`. Generate `scan/ordinary/a`. `mkfifo scan/pipe`. Create `scan/socket` with a Python `AF_UNIX` bind and keep the socket process open during the scan. Add `ln -s ordinary/a scan/link`, `ln -s ../external scan/outside`, `ln -s . scan/cycle` and a dangling link. Device types are injected records in ordinary CI, and read-only existing nodes under `/dev` on dedicated host if allowed. | All nonregular types are enumerated once with no payload. The empty directory row is present. FIFO/socket/symlink are never opened as payload. Ancestor, descendant-root and dangling symlink queries produce the specified rejection diagnostics without traversing a target. |
| Sparse and identical independent content | `dd if=/dev/urandom of=scan/sparse bs=4096 count=1 seek=65536`. Use two independently created writes of the same fixed 256 MiB stream to `scan/a`, `scan/b`. Hash them and verify their different inodes. For coarse trials create a large hole and two separated seeded 64 MiB writes, log offsets, and independently delete files. | Logical sparse size includes hole. Observed allocation matches independent probe. Deep mapping never creates an allocation address for holes. Equal contents neither reduce charges nor group clones. Separate deletions release their independently measured plain payload within ε. |
| DECMPFS and inline | Generate repetitive fixtures of 512 B, 4 KiB and 64 MiB, plus plain small and incompressible large controls. Try `ditto --hfsCompression source/repeat scan/compressed`. Validate `UF_COMPRESSED`, guarded fixture-only xattr visibility, returned sizes and identical logical hashes. Log `man ditto` and probe both `com.apple.decmpfs`-carried data and fork-backed representations when present. | [UNVERIFIED — PHASE 0 GATE] G3 checks that the chosen utility actually creates each representation on APFS. Missing representations are a named coverage gap. Never manufacture a compression xattr or infer inline storage from size. Preserve observed reports and avoid physical deductions until representation coverage passes. |
| Named resource fork and generic xattrs | Create identical data forks for paired fixtures. Write 64 B or 64 MiB of seeded data via `scan/file/..namedfork/rsrc`. Create independent variants with a 64 B and 64 KiB `com.example.diskScanFixture` using a fixture C `setxattr` helper and verify size with `getxattr` length. Include an empty data fork with a populated resource fork and repeat with ACL-denied and allowed access. | [UNVERIFIED — PHASE 0 GATE] G3 verifies path syntax, write acceptance, readback and which reports account for each fork/xattr versus plain control. Match total/data/resource independently, preserve resource residuals in data-only mapping, and never add generic xattr length to fork totals. A real all-fork coverage failure narrows supported scopes. |
| Hard links | `mkdir -p scan/left scan/right external`. Create `scan/left/a`, then `ln scan/left/a scan/left/alias`, `ln scan/left/a scan/right/alias`, and in the external case `ln scan/left/a external/alias`. Include independent identically sized files as controls. | Each subtree counts an inode once. Removing one name or all internal names with external survivor releases ≈0 payload. Removing the last name releases one file. No positive exclusive credit for scanned subtrees when an outside link is known. In closed fixture the first ancestor containing every name gets credit only under the closure rules. |
| Full and chained clones | Generate `scan/left/a`, then `clone scan/left/a scan/right/b`, `clone scan/right/b scan/right/c`, optionally hard-link `b`. Separately overwrite a distinct aligned 64 MiB quarter of `c` using `dd if=patch of=scan/right/c bs=1m seek=64 conv=notrunc` and `fsync`. Also test a 4 KiB overwrite to measure allocation/CoW granularity. | Compare masks, full IDs, flags and refcount before/after overwrite. Dedup hard links before group admission. In full case delete either branch alone or all three. A full surviving peer holds payload, and deleting all releases one stream. Diverged object leaves prior group. Unchanged peers may remain full group while partly sharing with it. |
| Partial and external clones | Clone `scan/left/a` to `scan/right/b` and to `external/c`. Use distinct aligned 64 MiB overwrites of different quarters of `b` and `c`, in separate permutations. Another permutation leaves `c` full. Repeat by deleting only left, only right, all internal names, or all fixture names. Include a separate whole-volume probe for oracle setup. | The ≈64 MiB written quarter is distinguishable from ≈192 MiB retained in two-owner controls. Check that per-inode residuals are never summed as shared union. Selective mappings tighten bounds only when qualified, never manufacture ownership closure. Known external full-peer evidence reduces exclusivity possibilities. Unseen external partial sharing keeps relevant estimates/intervals conservative. |
| Non-APFS | Test fresh images with `hdiutil create -fs HFS+J ...` and `-fs ExFAT ...`, running compatible cases from above. Inject mocked `statfs`/`getattrlist` records in adapter CI for `smbfs` and `nfs` (including missing/zero/stale IDs and remote permission denials). | [UNVERIFIED — PHASE 0 GATE] G2/G5 verify actual mount types, fallback basis, unsupported attributes, enumeration errors, IDs across reopens, and symlink policy. Invalid identity prevents a complete deduplicated aggregate, and remote charges never inherit APFS physical precision. |
| Firmlink, synthetic, overlapping views | Read-only compare `/Users` and `/System/Volumes/Data/Users`, unpack `REALDEVID`/`REALFSID` for `/` vs `/System/Volumes/Data`, and root from each presentation. Nest an extra fixture image under a known directory in the outer image. Run crossing off/on and compare separately rooted scans. Use injected alias DAG and ID collision across mount instances in CI. | [UNVERIFIED — PHASE 0 GATE] G5 checks fixture paths and observed real IDs on each build. Require boundaries/aliases in output, one canonical traversal per actual mount and directory ID, no fabricated total across volumes, and no descent if identity is ambiguous. |
| Denied, race, malformed, budget | Use `chmod 000 scan/deny` with a seeded file inside and a readable sibling twin. Restore permissions only on disposable fixture. Inject a barrier immediately after parent read/before child open and replace the observed name using `renameat`. Test replacement by a directory and by a symlink to a sentinel. Trigger `SIGINT` during a controlled read and exercise entry/FD/memory/time caps with seeded wide and deep trees. Mutate captured adapter buffers in test memory. | Readable siblings survive. Original errno and affected path/field appear. Partial propagates to ancestors. Replacement identities never mix. Require stable repeated retry to succeed or marked race when changes persist. Test short/oversize records, returned-mask/length/alignment mismatches, negative/overflow offsets, invalid names, per-entry errors, EOF and interrupted calls. No guessed cursor advance or filled-in zero. Require deterministic rollback/restart results and coverage/exit behavior from §8. |

* **Snapshot visibility and open-hold control [UNVERIFIED — PHASE 0 GATE] G7:** Test standard-user `fs_snapshot_list` to EOF on `/` and `/System/Volumes/Data` (recording empty/nonempty/error visibility; never assign exact pins from snapshot names). On a local `hdiutil` sparse image, start a fixture helper with read-only `openat` on resident `scan/held`, send descriptor identity via pipe, and block on a second pipe. Scan with the held live name, unlink with the descriptor still open, confirm `fstat` and readable byte through the helper outside the measured scan window, then close on signal and take a post-close `fstatfs` sample. Run identical no-open and early-close controls. Expect ≈0 immediately on held unlink and ≈256 MiB on final close, with the opposite timing for no-open. After unlink the CLI must never count the now-unreachable object.
* **Permissions & TCC:** Automated tests verify `chmod 000` `EACCES`/`EPERM` handling; manually verify once by scanning `~` from a terminal without Full Disk Access to confirm denied folders are reported cleanly without crashing or requiring FDA.

### 9.3 Dataless nonmaterialization gate

Verify `setiopolicy_np` (`MATERIALIZE_DATALESS_FILES_OFF` and `ATIME_UPDATES_OFF`) readback on process startup and every worker thread before any path lookup, plus atime suppression against an unguarded control on a writable `hdiutil` sparse image with an old atime. Unit-test `SF_DATALESS`, `EDEADLK`, and guard-setup-failure fail-closed handling (requiring zero namespace calls when guard setup fails) using injected adapter responses. Optionally perform a one-time manual smoke test against a single dummy evicted file (`brctl evict`) in iCloud Drive to confirm it remains evicted after `apfsdu scan`. [VERIFIED: Primary Source] [Apple TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files)

### 9.4 Large-tree fixture, output and CI checks

Generate 100k→1M→10M regular names using a seeded ordinal (zero-padded base-36 component), 64-way directory fanout, 20 files per leaf on average, and a sparse-image size scaled to file count. Use zero-length files for the 10M metadata stress case and a separate, provisioned 4 KiB payload case. Choose every tenth pair for hard links or full clones in distinct fixture variants. Save the node/name and group counts before the walk. Add a single directory with 100k children and a 1,000-level chain using descriptor-relative creation. Reconcile exact counts and bounds with the manifest, rerun with a low FD cap and 1/4 workers, and require predictable incomplete results at the memory cap.

Record raw stdout/stderr and exit code separately for each case. Test empty known scope, complete walk, missing optional APFS attributes, skipped scoped mount, alias, malformed records, permissions, race, signal, unsupported backend, and budget exhaustion. Validate §8's schema and exit behavior mechanically. In JSON mode stdout contains exactly its declared serialization and no progress, prompts or shell diagnostics. Check the availability/zero distinction, eight metrics, quality, reasons, coverage propagation, real mount segmentation, decimal bytes above `2^53`, path bytes that are invalid UTF-8 or contain tabs/newlines, deterministic order across worker counts for a stable fixture, and no leaked physical addresses. Check human mode fields (`--sort`, `--top`, `--min-size`, `--si`, `--bytes`) and error routing independently. Verify exact apparent/allocated against the independent reports for full coverage on each declared basis and compare small synthetic graphs with brute-force inode/extent/hold set oracles. Inject conflicting IDs, unexpected returned fields, clone-chain transitions, stale holds and every error path without changing host state.

Run model/parser/output tests (`meson test --suite unit`, including ASan/UBSan, TSan and libFuzzer smoke runs) on ordinary CI on every change. Run `hdiutil` sparse-image integration suites (`meson test --suite hdiutil`) locally and in CI on GitHub Actions `macos-15` and `macos-latest` runners, archiving raw logs.

## 10. Performance benchmarking methodology

Use two scorecards. On manufactured, stable images report **accounting error and bound coverage** (§9). On real workstations report **observed traversal cost, coverage and interval width**. There is no independent physical-byte oracle for an arbitrary live home directory.

| Corpus | Controlled comparison |
|---|---|
| 100k, 1M, 10M entries | Seeded narrow/deep, wide/flat and mixed-depth trees. Declare N names ($N_{\text{total}}$ and $N_{\text{complex}}$), distinct inodes, D directories, G groups, average name length and K mapped runs. Add a directory-heavy stress case, 32+ hard links per inode and one huge full-stream group. Record cap-triggered partial results. |
| pnpm store, uv cache/virtual environments, Bun cache/node_modules | Install pinned lockfiles into two independent projects, warm caches first, retain exact tool versions/configuration and install logs. Compare default import with explicitly requested clone/hard-link/copy where supported. Repeat with cache on another volume. Verify resulting link/stream relationships on sampled files. Scan project A, A+B, then A+B+cache to test external-reference effects. Document dev dependencies, lifecycle scripts/patches and fallback copies. |
| VM images and cloned build trees | Create known full-clone fanouts and vary rewritten fraction (0, 1, 10, 50, 100%), locality, holes and fragmentation at fixed logical size. Split cache/source from working trees. Benchmark metadata, metadata plus extra fields and deep. |
| General home directory | Record OS/build, machine/RAM, storage type, capacity, actual mount layout, access/FDA state, snapshot visibility and exclusions. Use consented, locally resident subtrees or a safe representative copy for other tools. Do not direct comparison tools at evicted user data unless the guards have independently passed. Report time and coverage. Do not publish filenames. |

[VERIFIED: Primary Source] Benchmark pinned builds. macOS `du` supports `-s`/`-x`/`-k`, `dust` v1.2.8 supports depth and filesystem limits, and `dua` v3.0.3 has separate apparent, filesystem and full-clone options. Run summary/aggregate paths (for example `/usr/bin/du -skx ROOT`, `dust -x -d 0 ROOT`, `dua aggregate -x ROOT` and `dua aggregate -x --deduplicate-apfs-clones ROOT`). Confirm option placement against the archived help. Include first-visit hard-link treatment, directory/special charges, fork scope, output units and error coverage in the comparison. Archive executable hashes, help, options, config and source revisions. [du](https://github.com/apple-oss-distributions/file_cmds/blob/main/du/du.1) · [dust CLI](https://github.com/bootandy/dust/blob/v1.2.8/src/cli.rs) · [dua options](https://github.com/Byron/dua-cli/blob/v3.0.3/src/options.rs)

1. Prepare each corpus once, record its manifest outside the image, and quiesce. Use equal roots, symlink/mount scope, credentials, summary depth, stdout redirection and CPU power profile. Measure formatting/JSON in an additional run. Separate serial baselines from each tool's native parallel defaults.
2. Interleave tool order with a recorded seed. Separate first-pass-after-remount tests (unmount/remount the sparse image) from warm runs, noting remaining OS cache uncertainty. Use ≥10 warm runs after 2 warmups and ≥5 first-pass runs, increasing to ≥20 when publishing p95. Report median, dispersion, range and p95 only with enough samples.
3. Collect monotonic elapsed time, user/system CPU seconds, `(user+system)/wall × 100%`, max RSS bytes and visited names/sec (using manifest or scanner counts, distinguishing attempted from completed). Use `/usr/bin/time -l` and a harness, pin locale and parse documented platform units. Record per-event syscall counts per 1k entries, batch fill, per-field miss rate, FD high-water, map calls/runs and skipped bytes. Profile in separate runs with authorized Instruments System Trace/`fs_usage` or equivalent. If tracing is unavailable report that counter missing, never substitute app-internal call counters for kernel measurements. Split discovery, parsing, accounting and output times.
4. Compare private/clone masks one at a time to baseline bulk and safe stat-at traversal. Vary buffer sizes 16/64/256 KiB and local concurrency 1/2/4/8 (default remains conservative). Establish Pareto points for exact-reported metrics, justified bound width, throughput and RSS on identical coverage.
5. Report known logical/allocated report errors, independent image-delta residual with calibrated noise, fraction of independent truth intervals consistent with reported bounds, false-closure count, peak bytes per entry/group/run (tracking $N_{\text{total}}$ vs $N_{\text{complex}}$). Require zero proven false bounds, zero hydration, zero false ownership credits. Report median interval widths so a vacuous `[0,+∞)` cannot win on accuracy. Refuse performance rankings when roots or coverage differ.

## 11. Phased implementation roadmap and decision record

### Phase 0 — empirical API and accounting validation gate

**Deliverable before selecting branches.** A versioned evidence ledger with one row per OS build, SDK, architecture, mount type/configuration, object class, selector/mask, acquisition path, credentials and case. Record requested/returned masks, bytes/errno, native/valid flags, time, independent oracle, source revision and result (pass/fail/inconclusive). Save raw stdout and original buffers without real-user filenames. Require positive, negative and unsupported controls. A failed optional gate selects its fallback. An untested configuration never inherits an empirical conclusion by OS version alone. A fixture match can falsify or support an interpretation. Exact physical claims additionally need a contract or complete proof for the declared domain.

**Scope boundary.** Phase 0 gates establish empirical kernel/ABI behavior, wire-decoding safety, and algorithmic feasibility using isolated probes or independent manifest oracles. Production adapter, recovery/fallback, and traversal-engine invariants are verified against the production implementation in their designated phases (Phases 2–3) rather than via throwaway Phase 0 mocks.

Run locally on the arm64 macOS workstation using isolated `hdiutil` APFS, HFS+J and ExFAT sparse images plus read-only probes on `/` and `/System/Volumes/Data`, and in CI on GitHub Actions `macos-15` and `macos-latest` runners. For unknown future builds use safe baseline defaults, optional evidence per capability and an explicit unqualified state.

| Gate and current evidence | Required experiment and pass criterion | Branch if unavailable, contradictory or too expensive |
|---|---|---|
| **G1 — nonmaterialization and atime.** [UNVERIFIED — PHASE 0 GATE] E2 confirms setter/readback only. | Before resolving ROOT or spawning I/O, verify `setiopolicy_np` OFF readback at process scope and on each worker. Verify `ATIME_UPDATES_OFF` suppression against a positive `ATIME_UPDATES_DEFAULT` control (holding `MATERIALIZE_DATALESS_FILES_OFF` constant) on a writable sparse image, and zero namespace calls on simulated guard-setup failure in guard orchestration unit tests (with a passing control reaching namespace execution), plus optional manual `brctl evict` iCloud smoke check. Production adapter fail-closed `SF_DATALESS`/`EDEADLK` handling and production root-refusal checks are verified in Phase 2. | Hard safety gate. Disable unsafe operation/provider route. Where scope cannot be identified safely before lookup, refuse that scan. Never disable the guard to improve coverage. |
| **G2 — base ABI, enumeration and coverage.** [UNVERIFIED — PHASE 0 GATE] E2 supplies one System fixture. | Build diagnostic against public SDK with min target 15.0 (test on local macOS + `macos-15`/`macos-latest` CI). Compare individual and combined masks, explicit extended option and default/packed-invalid layouts, single/bulk/relative stat, fresh cursor to EOF, 16 B up to 1 MiB buffers, files/dirs/links, denied/vanished entries, and non-APFS (`hdiutil` HFS+/ExFAT + mocked `smbfs`/`nfs`). Compare exact expected names/IDs/report values on immutable manifest. Verify stable nonzero IDs. Deliberately omit each field and inject malformed records. Mocked `smbfs`/`nfs` in Phase 0 tests wire-decoder handling of omitted/zero `FILEID`, `ESTALE`/`EACCES`, and absent APFS fields; production segment-basis fallback (`posix_stat`, `unavailable` deduplication, and bulk → minimal bulk → `readdir`/`fstatat` recovery) is verified in Phase 2. Pass requires no misalignment, double count, omitted-name loss or unsafe retry. | Select minimal bulk then class-specific guarded lookup. Failing that use guarded `readdir` plus `fstatat` on that mount. Without safe IDs, mark deduplicated quantities unavailable. If only POSIX fields meet the contract, label the entire segment `posix_stat`. |
| **G3 — scope, allocation granularity and private-byte budget.** [UNVERIFIED — PHASE 0 GATE] | Cross all-fork/data/resource logical and allocated fields, `st_blocks`, private and Foundation on plain, sparse/hole-only, inline, compressed, xattr, dataless and fork-heavy cases. Test pairs identical except for fork/xattr. Specifically verify why E1's 4 KiB write yielded 16 KiB `PRIVATESIZE` and record the volume's true allocation/CoW granularity so no 4 KiB assumption is hardcoded. Record when native and generic paths substitute/round values. Reconcile with disjoint data/known writers and calibrated deltas. Validate `A_i=measure(E_i)`, private partition, `P≤A` and residuals **per class**, including open holds, before using physical inequalities. Record ms/1k files per mask from G9. | Keep exact reported quantities as labeled. A missing private field gives unknown. An unaligned byte scope disables physical bounds/stream deductions depending on that equality. A costly field can move to targeted second queries or remain unavailable. |
| **G4 — hard links, full and partial clones.** [UNVERIFIED — PHASE 0 GATE] E1 demonstrates one count convention. | On same-volume `hdiutil` fixtures, query ID, nlink, link ID, stream ID, refcnt, extended flags, P, fork sizes before/after linking, cloning twice, diverging, unlinking and adding an outside peer. Compare same-dir, sibling, source-outside and cache-outside roots. Sweep edit fraction/offset and a resource-only change with unchanged data stream. Record self inclusion and zero/unsupported/snapshot counts separately. Pass full-stream admission only if pure groups and independent-copy controls always classify correctly and retain non-covered fork charges. Compare LCA/union results (including group-LCA upper bounds) to graph oracle under permuted order. | If count convention fails, disable outside-full-clone inference. If stream admissibility fails, disable clone adjustment for the unsupported domain. Preserve independently supported metadata and bounds. No lineage reconstruction from IDs after divergence. |
| **G5 — boundaries, firmlinks, identity and races.** [UNVERIFIED — PHASE 0 GATE] E2 distinguishes source/target. | Explicitly unpack and print `ATTR_CMNEXT_REALDEVID`, `ATTR_CMNEXT_REALFSID` and `ATTR_CMNEXT_NOFIRMLINKPATH` values for `/`, `/System/Volumes/Data`, `/Applications`, `/Users` and `/System/Volumes/Data/Users` to verify real volume separation where `st_dev` collided. Confirm parent `getattrlistbulk` (`SF_FIRMLINK` + `ATTR_DIR_MOUNTSTATUS`) detects firmlinks reliably without relying on `getattrlist(..., FSOPT_NOFOLLOW)`. Run nested-mount (`DIR_MNTSTATUS_MNTPOINT`) and in-scope same-inode-number different-volume collision feasibility checks against an independent manifest oracle (default vs. crossing, forward vs. reverse traversal order). Test deterministic directory replacement distinguishing bulk→lookup and lookup→open windows, stale IDs, cursor restart (`reopen` vs. `lseek`), and `chmod 000` / ACL denial `errno` observation. Production multi-segment canonical traversal order-invariance, synthetic alias DAGs, transactional batch rollback and full-tree ancestor error propagation are verified in Phase 3. | Skip ambiguous boundary, retain edge reason. With unknown mount identity never merge keys or addresses. Degrade unstable volumes to unsupported dedup or partial coverage. No permission escalation or policy diagnosis based only on `EPERM`. |
| **G6 — selective extent mapping.** [UNVERIFIED — PHASE 0 GATE] E2 tests offset-zero success only. | Verify ABI `sizeof`/offsets on target. Compare plain current-position queries with EXT at aligned/unaligned offsets, holes, EOF, truncation, sparse tails, full and partial clones, unrelated copies, resource streams and compressed inputs. Verify fixed physical namespace for each admitted mount/storage layout, positive progress and independent known overlap/deltas. Recheck identities/generation and bound memory/time. Race replacement with FIFO, device sentinel and symlink, requiring zero unsafe opens. On benchmark partial corpus require ≥2× median interval-width reduction for eligible payload, ≤2× fast wall time on the agreed mixed corpus within cap, and zero incorrect bounds. | If physical coordinate identity or safely opening live candidates cannot be established, restrict qualification to proven safe single-store immutable fixtures or defer entirely. Unsupported offsets/classes fall back to metadata bounds. A measured overlap without contract for exactness is conditional evidence, not exact whole-tree allocation. |
| **G7 — pins/holds and snapshot visibility.** [UNVERIFIED — PHASE 0 GATE] E2 samples first batch. | Compare `fs_snapshot_list` to EOF on mount root, nonroot FD and denied ordinary users. Test open-hold unlink until close on isolated fresh `hdiutil` images. Pass visibility only on complete successful listing. Errors mean unknown. | No snapshot inspection required for baseline. Use unknown pins/holds and zero reclaimable lower bound wherever positive proof is absent. An empty visible list alone cannot prove release. |
| **G8 — directory stats, Foundation, optional SPI and invalidation.** [UNVERIFIED — PHASE 0 GATE] | Inspect installed headers, export stubs and manuals on SDK. Archive private/public classification and symbol availability. As standard user compare `dirstat` default/fast-only/forced fallback with independent walk for unmarked arbitrary dirs, and maintained directories when available. Modify data, names and metadata at several depths in fixtures, including resources, ordinary xattrs, hard links, clones and denied subtrees. Compare `GENCOUNT`, total coverage and time. Mutate an outside clone without touching inner names. | Unavailable maintained fixture or ambiguous `GENCOUNT` leaves cache deferred. Do not dispatch guessed selectors. Foundation and `dirstat` remain comparisons even if fast. Revisit only with complete matching semantics and a supported ABI. |
| **G9 — quantitative acquisition and distribution baseline.** [UNVERIFIED — PHASE 0 GATE] | Collect §10 trajectories with baseline bulk, rich bulk and single probes, cold/warm on 100k+, and compare pure metadata with candidate mapping. Record mask hit rate, per-entry cost, syscalls, compiler target, import list/size. Start rich mask by default only if it yields usable metadata and median time is ≤1.25× minimal bulk on agreed local representative corpora. Otherwise isolate expensive attributes and remeasure. Require output provenance to indicate any skipped measurement. | Keep base traversal, use selective enrichment or CLI-requested slower path within existing mode budget. Reject private imports from shipped binary. Missing performance hardware is an open measurement, not a demonstrated speedup. |

Sign off G1/G2/G5 before Phase 1–3 and publish G3/G4/G6/G7 admission tables before Phase 4–5. Blacklist fixture/OS combinations with a counterexample until requalified. All gates above remain open beyond the limited observations in §13.

### Phases 1–9

| Phase and dependency | Deliverable | Acceptance and verification |
|---|---|---|
| **1. Model and data structures** · Phase 0 decisions | Executable reference set model, compact observation/quality types, checked `u64`/`__int128` arithmetic + decimal formatting helpers, unshared fast-path fold, single reusable `std::vector<__int128>` scratch fold, storage layouts, LCA (including group-LCA upper bounds) and postorder implementation. | Exhaustively enumerate small graphs (≤4 inodes, ≤4 extents, multiple names, full-clone sibling groups, pin/hold bits) and compare every row, bound and external-closure result to brute force. Check order invariance, partial coverage and arithmetic overflow. Layout assertions support §6. |
| **2. Baseline traversal** · 1 + G1/G2 | Meson + Apple Clang build (`-mmacosx-version-min=15.0`, hardened `libc++`, sanitizer/fuzz targets), Darwin SDK adapter with `static_assert` layout checks, process/worker guards, safe `ByteCursor` parser, one-volume tree, POSIX backend, structured errors. | Match seeded immutable name/type/size manifest. Replay malformed/short buffers and forced fallback/restarts under ASan/UBSan with no crash, UB, duplicate or silent loss. Guard-failure tests precede first root lookup; include fail-closed `SF_DATALESS`/`EDEADLK` adapter unit tests and mocked `smbfs`/`nfs` segment-basis fallback (`posix_stat`, `unavailable` deduplication). Run on one APFS and one non-APFS fixture. |
| **3. Hard links and firmlinks** · 2 + G5 | Volume identity (`REALDEVID`/`REALFSID`), parent-bulk firmlink detection, deduplicated subtree reports, boundary and alias edges, race-aware worker queue. | Compare hard-link permutations, cross-directory LCA, same numeric inode on two mounts and System/Data alias pairs with model. Verify multi-segment canonical traversal order-invariance, synthetic alias DAGs, transactional cursor-restart rollback and full-tree ancestor errno propagation. Refuse unresolved crossing. Repeat scans with 1 and 4 workers. Stable fixture gives identical metrics and order. |
| **4. APFS metadata accounting** · 3 + G3/G4/G7 | Private reports, admission-filtered stream groups, group-LCA exclusivity bounds, footprint/sharing/ownership intervals and optional read-only snapshot visibility. | Run all clone/fork/open-hold cells in §9. No contradicted interval or positive false reclaim credit; sibling full clones report `0` stream upper bound while their LCA reports `d_g`. Removing any optional field must downgrade quality predictably. Branch with limited evidence is releasable with unsupported metrics shown. |
| **5. Selective deep pass or deferral** · 4 + G6 | Budgeted experimental mapper with extent-domain checks, or a published deferral with evidence and a clean “unavailable” result for an explicit request. | Oracle invariants and G6 safety/utility thresholds pass on each admitted domain. Force map errors, timeouts, exhaustion and races. Fast reports remain available. This milestone may close by deferral without blocking MVP. |
| **6. Performance/memory tuning** · 3/4, optionally 5 | Profiled buffer size, queue/FD/thread limits, verified fast-path fold ratio and compact arenas. Publish §10 benchmark sheet with coverage and actual vs budget. | Finish 1M and 10M representative regular-name cases on target hardware. Aim ≤150 MiB typical / ≤220 MiB worst-case peak RSS at 1M, and ≤600 MiB typical / ≤1.5 GiB worst-case peak RSS at 10M (hard cap 2 GiB) for §6 baseline distributions. Document deviations, hot spots and cap behavior. On warm 1M resident baseline aim ≤1.25× fastest comparable allocated-report baseline with matching coverage. Document mismatched semantics separately. No speed target may override G1 or change a metric. |
| **7. CLI and schema** · 1–4 + policy for 5 | §8 command (default `.` root + human display controls), stable schema v1, summary/depth/tree formatting, errors and provenance. | Validate exact, estimate, bounded, null upper, unsupported, zero and `>2^53` fixtures. Test every switch/exit code (including exit 2 on human-only flags with `--format json`), invalid names, interrupted writes, root failure and multiple mount segments. Machine stdout parses cleanly. |
| **8. Correctness, safety and regression** · 2–7 | Automated image harness, release test matrix, mutation/race replay and low-memory runs. | Every §4.5 row has a passing positive/negative control (via `hdiutil` or adapter mocks) or an explicit disabled product capability. Require zero unauthorized metadata mutations, verified `setiopolicy_np` / `SF_DATALESS` safety guards, and bounds that enclose every independently known truth. Verify stable observations with warmed and remounted images and standard-user credentials. |
| **9. Compatibility and distribution** · 6–8 | Signed, notarized arm64 CLI in a supported distribution container, checksums, man/help, schema and compatibility matrix. Optional Intel or universal build after separate qualification. | Inspect dependencies, Mach-O minimum OS, SDK, signature/entitlements and notarization ticket. Exercise installed artifact on `macos-15` and `macos-latest` CI runners against G1/G2 smoke tests incl non-APFS. Confirm no private SPI, required root helper, background service or TUI dependency. [Apple distribution guidance](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) |

## 12. Risks, unresolved questions and deferred capabilities

| Risk | Engineering disposition |
|---|---|
| Misleadingly precise deletion claims | Separate live ownership from snapshot/open holds. Use bounds in the scoped byte domain. Never present actual change in container capacity as a per-directory metric. Keep purgeable and “available for important usage” contextual. |
| Public metadata varies across OS, mount and object | Require per-record masks, eligibility rules and correctness counterexamples in the ledger. A recognized selector with a sentinel value can still be unusable (G2–G4). |
| [VERIFIED: Primary Source] Directory/metadata access can cause materialization and I/O policy governs access-time suppression (`setiopolicy_np(3)`). [TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files) | Gate root resolution and all workers (G1). Unknown policy coverage on remote mounts means fail closed or explicitly exclude the mount. Server-side behavior outside a qualified mount is not a supported “never hydrate” claim. |
| Live mutation, snapshots or inode reuse between phases | Best-effort label on live walks, one bounded recheck, resource-aware rollback and unknown ownership after contradictions. A stable timestamp is insufficient proof of a global point in time. |
| Fragmented runs, many hard links, millions of directory names | Fast-path unshared folding and single-buffer sequential folds keep base RAM low; charge bytes and work incidences explicitly for complex objects. Surface budget termination and preserve valid base data. Benchmark outlier populations separately from average estimates. |
| Private interfaces, raw media, encrypted/multi-store media | Keep SPI and on-disk parsing in research. Raw media would change privilege, consistency, versioning and review requirements. The public metadata design has no requirement for either. |
| General-purpose exact physical union or reclaimability | Requires scope-aligned extents/charges and, for deletion, all names/owners/pins/holds. These premises are only provable for restricted cases here. No planned optimization removes the missing information. |
| Optional later work | Persistent incrementals with conservative invalidation, privilege-separated snapshot diagnostics, expanded fork/inline support, exclusion globs (`--exclude`), Intel packaging and an interactive TUI. Each needs its own acceptance gate. No live cleanup or automatic eviction operation belongs to this design. |

## 13. References and supporting evidence

### Primary-source index

- **Public wire format and implementation comparison.** [Darwin getattrlist(2)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) · [getattrlistbulk(2)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlistbulk.2) · [attr.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/attr.h) · [XNU VFS packing/dispatch](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c)
- **APFS data model.** [VERIFIED: Primary Source] The APFS reference describes `j_dir_stats_val_t` (descendant totals including hard links in each directory where they appear), `INODE_MAINTAIN_DIR_STATS`, `j_phys_ext_val_t` (physical-extent references) and `j_dstream_id_val_t` (stream references). The last two are distinct records. The format is evidence about on-disk accounting. It offers no callable user ABI. See printed pp. 81, 89–90, 102–105. [Apple File System Reference, 2020-06-22](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)
- **Directory and snapshot APIs.** [Apple Libc dirstat.c](https://github.com/apple-oss-distributions/Libc/blob/main/libdarwin/dirstat.c) · [Darwin fs_snapshot wrapper](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/fs_snapshot.c) · macOS SDK manual `fs_snapshot_create(2)` (inspected on Command Line Tools SDK 15.4+)
- **Safety, access and scope.** [Apple TN3150](https://developer.apple.com/documentation/technotes/tn3150-getting-ready-for-data-less-files) · macOS SDK manuals `setiopolicy_np(3)`, `synthetic.conf(5)` and headers `<unistd.h>`, `<sys/attr.h>`, `<sys/stat.h>`, `<Foundation/NSURL.h>` (inspected on Command Line Tools SDK 15.4+) · [Apple file access errors](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox) · [Apple volume roles](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web)
- **Product comparisons, workload settings and tooling.** See the pinned source/release links in §2, benchmark CLI references in §10 and language references in §7. For reproducibility preserve the upstream SHA and SDK/build in each future ledger row. A link to an upstream main branch describes published source and does not identify the source of the running kernel.
- **Output standard.** [JSON Schema Draft 2020-12](https://json-schema.org/draft/2020-12)

### E1. Writable-volume full/partial-clone observation

[EMPIRICALLY TESTED] `sw_vers` returned macOS 26.5, build 25F71. `uname -m` returned arm64. `xcrun --show-sdk-path` returned `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`. The following was executed as `/usr/bin/python3 /tmp/apfs-plan-clones.py`. All mutations were in a newly created temporary directory, removed on exit. This diagnostic uses fixed single-attribute masks for the known fixture. The acceptance harness must use the fail-on-error clone helper in §9.

```python
import ctypes as c, os, struct, subprocess, tempfile
lib = c.CDLL(None, use_errno=True)
with tempfile.TemporaryDirectory(dir="/private/tmp") as d:
    def path(n): return os.path.join(d, n)
    with open(path("a"), "wb") as f: f.write(os.urandom(1048576))
    subprocess.run(["/bin/cp", "-c", path("a"), path("b")], check=True)
    subprocess.run(["/bin/cp", "-c", path("b"), path("c")], check=True)
    os.link(path("a"), path("h"))
    def attr(n, bit, fmt):
        req = struct.pack("=HH5I", 5, 0, 1<<31, 0, 0, 0, bit)
        buf = c.create_string_buffer(256)
        rc = lib.getattrlist(os.fsencode(path(n)), req, buf, len(buf), 0x20)
        if rc: return "errno"+str(c.get_errno())
        if not struct.unpack_from("=I", buf, 20)[0] & bit: return "absent"
        return struct.unpack_from("="+fmt, buf, 24)[0]
    for stage in ("full", "partial"):
        if stage == "partial":
            with open(path("c"), "r+b") as f: f.write(os.urandom(4096))
        for n in ("a","h","b","c"):
            s=os.stat(path(n))
            print(stage,n,s.st_nlink,s.st_blocks*512,
                  *(attr(n,b,t) for b,t in ((8,"q"),(256,"Q"),(512,"Q"),(4096,"I"))))
```

[EMPIRICALLY TESTED] Output columns are stage, name, hard-link count, `st_blocks × 512`, reported private bytes, stream ID, extended flags and full-stream count. Numeric IDs can differ on replay. Note that the 4 KiB overwrite yielded `16384` B (16 KiB) of `PRIVATESIZE`, motivating G3's allocation-granularity verification.

```text
full a 2 1048576 0 232959173 65 3
full h 2 1048576 0 232959173 65 3
full b 1 1048576 0 232959173 65 3
full c 1 1048576 0 232959173 65 3
partial a 2 1048576 0 232959173 65 2
partial h 2 1048576 0 232959173 65 2
partial b 1 1048576 0 232959173 65 2
partial c 1 1048576 16384 232959178 1 1
```

### E2. Public metadata and SPI observations on the research host

[EMPIRICALLY TESTED] Exact command `/usr/bin/python3 /tmp/apfs-plan-host.py`, same host as E1. The one-off diagnostic uses fixed masks and trusted system paths. It samples one snapshot batch (`zero`/`nonzero` applies to that call). It does not enumerate all snapshots, unpack `REALDEVID`/`REALFSID` values (deferred to G5), test real cloud eviction, or certify an arbitrary-input bulk parser. The final two queries operate on the temporary diagnostic file itself.

<details>
<summary>Exact probe source</summary>

```python
import ctypes as c, errno, fcntl, os, struct as s
lib = c.CDLL(None, use_errno=True)
for typ in (3, 2):  # materialization, atime; PROCESS and THREAD
    for scope in (0, 1):
        assert lib.setiopolicy_np(typ, scope, 1) == 0
        assert lib.getiopolicy_np(typ, scope) == 1
print("OFF readback OK", os.getuid())
def req(cm, ff=0, ext=0):
    return s.pack("=HH5I", 5, 0, cm, 0, 0, ff, ext)
buf = c.create_string_buffer(65536)
for path in ("/bin/ls", "/Applications", "/System/Volumes/Data/Applications"):
    name = os.fsencode(os.path.basename(path))
    cm = 0x82040008
    ff, ext = 0x3607, 0x1778
    for bulk in (False, True):
        if bulk:
            fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            found = False
            while not found:
                if bulk:
                    n = lib.getattrlistbulk(fd, req(cm|1,ff,ext), buf, len(buf), 32)
                    assert n>0, (n,c.get_errno())
                else:
                    assert lib.getattrlist(os.fsencode(path),req(cm,ff,ext),buf,len(buf),33)==0
                    n=1
                p=0
                for _ in range(n):
                    length,common,_,_,files,extended=s.unpack_from("=6I",buf,p)
                    q=p+24
                    if bulk:
                        offset,size=s.unpack_from("=iI",buf,q)
                        if buf[q+offset:q+offset+size-1]!=name:
                            p+=length
                            continue
                        q+=8
                    obj,flags,ino=s.unpack_from("=IIQ",buf,q)
                    print(path, "bulk" if bulk else "single", hex(files),hex(extended),hex(flags),ino)
                    found=True
                    break
        finally:
            if bulk: os.close(fd)
for path in ("/","/System/Volumes/Data","/usr/lib"):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    c.set_errno(0)
    count=lib.fs_snapshot_list(fd,req((1<<31)|1),buf,len(buf),0)
    print("snapshot first batch",path,count,c.get_errno())
    os.close(fd)
for flags in (0,1,2):
    data=c.create_string_buffer(16)
    c.set_errno(0)
    ret=lib.dirstat_np(b"/usr/share/man/man1",flags,data,len(data))
    print("dirstat",flags,ret,c.get_errno(),s.unpack("=qQ",data.raw))
lib.fcntl.argtypes = (c.c_int, c.c_int)
with open(__file__,"rb") as f:
    for cmd in (49,65):
        arg=c.create_string_buffer(s.pack("=Iqq",0,16384,0))
        assert lib.fcntl(f.fileno(),cmd,c.byref(arg))==0, c.get_errno()
        flags,length,physical=s.unpack_from("=Iqq",arg)
        print("map",cmd,"contig",length,"has address",physical>=0)
```

</details>

[EMPIRICALLY TESTED] Exact stdout (bulk/single rows show returned file mask, extended mask, flags and file ID; note `/Applications` single vs bulk demonstrating that `getattrlist(..., FSOPT_NOFOLLOW)` still follows the firmlink whereas parent `getattrlistbulk` exposes `SF_FIRMLINK` `0x800000`):

```text
OFF readback OK 501
/bin/ls single 0x3607 0x1778 0x80020 1152921500312571415
/bin/ls bulk 0x3607 0x1778 0x80020 1152921500312571415
/Applications single 0x0 0x1778 0x100000 191033251
/Applications bulk 0x0 0x1778 0x900000 1152921500311879701
/System/Volumes/Data/Applications single 0x0 0x1778 0x100000 191033251
/System/Volumes/Data/Applications bulk 0x0 0x1778 0x100000 191033251
snapshot first batch / 3 0
snapshot first batch /System/Volumes/Data 0 0
snapshot first batch /usr/lib -1 22
dirstat 0 0 0 (10186752, 1171)
dirstat 1 -1 45 (0, 0)
dirstat 2 0 0 (10186752, 1171)
map 49 contig 0 has address True
map 65 contig 4096 has address True
```

[EMPIRICALLY TESTED] `stat -f '%d %i %N' / /System/Volumes/Data /Users /System/Volumes/Data/Users` returned the following. Device number alone did not distinguish the two roots. The matched alias pair motivates G5's verification of unpacked `REALDEVID`/`REALFSID` values on real boot volume groups.

```text
16777233 2 /
16777233 1152921500311879682 /System/Volumes/Data
16777233 23248 /Users
16777233 23248 /System/Volumes/Data/Users
```

[EMPIRICALLY TESTED] `rg -n 'dirstat_np' /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib/system/libsystem_darwin.tbd` found the export on line 11. `rg -n 'dirstat_np' /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include` found no declaration. These observations support keeping the symbol in a diagnostic only.

Phase 0 host, CI, and `hdiutil` image gates remain open until executed and logged in the evidence ledger.
