# apfs-du

`apfsdu` is an unprivileged, read-only macOS CLI that reports disk usage with hard-link-, clone- and snapshot-aware accounting. Where evidence runs out, it reports a bounded interval or `unavailable` instead of a guessed total. Status: Phase 0 build foundation (`meson.build` and `tests/abi_smoke.cpp` exist); Phase 0 gates G1–G9 and the main `apfsdu` source tree are pending.

## The design doc is the spec

[docs/APFS-DISK-USAGE-DESIGN.md](docs/APFS-DISK-USAGE-DESIGN.md) is the single source of truth. It is ~135 KB, so read the section you need rather than the whole file:

- **Darwin API semantics**, selectors, packed-buffer layout → §3
- **Metrics**, bounds and edge cases → §4 (edge-case contract §4.5)
- **Traversal**: guards, mount and firmlink boundaries, parser, recovery, concurrency → §5
- **Memory layout** and LCA folds → §6
- **Toolchain** and C++ guardrails → §7
- **CLI**, JSON schema, quality and reason codes, exit codes → §8
- **Fixtures** and acceptance tests → §9; **benchmarks** → §10
- **Phase 0 gates** G1–G9 and phase acceptance criteria → §11
- **Raw evidence** transcripts E1/E2 → §13

If code needs to depart from the doc, update the doc in the same commit so the two stay in agreement.

## Invariants

- **Fail closed** on materialization: set and read back `MATERIALIZE_DATALESS_FILES_OFF` and `ATIME_UPDATES_OFF` for the process and for every I/O thread before its first path lookup. If the guard can't be established, refuse the scan. Retries keep the guard as strict as it was.
- **Disposable images only** for mutation: create, clone, unlink and chmod only on a freshly created `hdiutil` sparse image whose identity you have verified. Probes of host volumes stay read-only, and a mutation helper never takes a user-supplied path.
- **Unknown is not zero**: a missing attribute becomes `unavailable` or a bound with a reason code. A returned zero and an absent value stay distinguishable all the way to output.
- **Gate-qualified**: an APFS field contributes to a metric only on mount and object classes whose gate has passed. An untested configuration is unqualified, whatever the OS version.

## Evidence tags

Every platform claim in the doc and the evidence ledger carries one of three tags, defined in §1 ("How to read the evidence"):

- `[VERIFIED: Primary Source]` with a link
- `[EMPIRICALLY TESTED]` with the exact command and host recorded in §13
- `[UNVERIFIED — PHASE 0 GATE]` naming the gate and its fallback

Upgrade a tag only once you have the evidence that tag requires.

## Code

C++23 with Meson and Apple Clang, compiled directly against the macOS SDK headers, with zero runtime dependencies. Decode all wire buffers through the bounds-checked `ByteCursor` and hold descriptors in `UniqueFd` (§7). [meson.build](meson.build) is the source of truth for build and test commands (`meson setup build && meson compile -C build && meson test -C build`).
