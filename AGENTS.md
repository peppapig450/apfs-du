# apfs-du

`apfsdu` is an unprivileged, read-only macOS CLI that reports disk usage with hard-link-, clone- and snapshot-aware accounting. Where evidence runs out, it reports a bounded interval or `unavailable` instead of a guessed total. Status: Phase 0 foundation implemented, including core primitives, ABI verification, investigative utilities, and deterministic verification tooling. Preliminary host evidence for G1, G2, and G5 is recorded in the Phase 0 evidence ledger. All gates G1–G9 remain open. Production application implementation has not begun.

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

## Engineering judgment & phase boundaries

Apply the design according to the current implementation phase. Sections
describing production architecture establish requirements for the eventual
application. References to Phase 0 gates identify empirical dependencies
and do not automatically make the surrounding production architecture a
Phase 0 deliverable.

Use §11 to determine the acceptance criteria for the current phase.
Consult other sections for the contracts, assumptions and experimental
requirements relevant to those criteria.

Prefer the smallest implementation that satisfies the applicable
requirements. Avoid speculative hardening, premature abstractions and
infrastructure for hypothetical future requirements.

When identifying a defect, distinguish between:

- A demonstrated correctness issue in an existing execution path.
- A violation of an applicable documented contract.
- An unverified assumption requiring investigation.
- A limitation of the current implementation phase.
- An optional improvement.

Establish the relevant failure mechanism and consequences before
recommending changes. Do not classify absent future functionality or
hypothetical misuse as an existing defect.

### Phase 0 investigative utilities

Utilities under `tools/phase0/` exist to collect empirical evidence and
have no intended reuse in the production application unless explicitly
documented otherwise.

Evaluate proposed changes according to whether they:

- Prevent incorrect observations or misleading evidence.
- Correctly process legitimate kernel responses.
- Preserve memory safety and applicable project invariants.
- Satisfy an explicit Phase 0 acceptance criterion.

Distinguish malformed synthetic inputs from realistic kernel behavior.
Synthetic tests establish the properties exercised by those tests.
They do not establish that the kernel produces the corresponding input.

Prefer recording unexpected observations over rejecting them based on
unverified assumptions. If an unexpected response prevents safe or
unambiguous decoding, preserve the available evidence and report the
limitation without guessing.

Production-specific validation, recovery policies and architectural
abstractions may be deferred to their designated implementation phase
unless necessary to establish Phase 0 evidence.

These distinctions do not relax the safety invariants below.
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

C++23 with Meson and Apple Clang, compiled directly against the macOS SDK headers, with zero additional runtime dependencies. Decode all wire buffers through the bounds-checked `ByteCursor` and hold descriptors in `UniqueFd` (§7).

Always establish that a `std::expected` contains a value (`has_value()` or contextual Boolean conversion) before dereferencing it (`*exp` / `exp->`), or use monadic operations (`.and_then` / `.transform`). The configured `clang-tidy` version detects unchecked `std::optional` access but not unchecked `std::expected` access. Invalid dereferences therefore escape this static analysis check and trap at runtime under `_LIBCPP_HARDENING_MODE_EXTENSIVE`.

## Build & Toolchain

[meson.build](meson.build) is the source of truth for project build requirements, compiler flags, deployment target, and tests. Machine-specific toolchain configuration is provided through Meson native files.

- **Use the Command Line Tools (CLT) toolchain:** Configure builds with `--native-file apple-clt.ini`, installed under `~/.local/share/meson/native/`. This explicitly selects the CLT Apple Clang binaries and macOS SDK.
- **Do not rely on implicit toolchain discovery:** `/usr/bin/clang++` and `xcrun --sdk macosx` may resolve to Xcode's independently versioned compiler and SDK. Do not mix Xcode and CLT components or override the native file's toolchain selection.
- **Preserve the deployment floor:** The selected SDK version is independent of the macOS 15.0 minimum deployment target.
- **Keep machine-specific configuration out of the repository:** Do not hardcode local compiler, SDK, or linker paths in `meson.build`.

Canonical build and test commands:

```sh
meson setup build --native-file apple-clt.ini
meson compile -C build
meson test -C build
```

Reuse the existing configured build directory for subsequent builds. Compiler selection is established during initial setup; use a fresh build directory when changing toolchains. If meson setup fails, the native file is unavailable, the configured compiler or SDK is incorrect, or you encounter other build or toolchain issues unrelated to your code changes, stop and ask rather than falling back to another toolchain or working around the build configuration.

## Formatting & Linting

Before finishing C++ changes, format and lint using `.clang-format` and `.clang-tidy` (with `build/compile_commands.json` from the canonical Meson build):

1. **Format:** `clang-format -i <changed_files>`
2. **Lint:**
   - Only `.cpp` files changed: `run-clang-tidy -p build <changed_files>`
   - Headers or `.clang-tidy` changed: `run-clang-tidy -p build`
3. **Verify:** Re-run `meson compile -C build` (and `meson test -C build --suite unit` if applicable) to confirm zero warnings under `-Wall -Wextra -Werror`.

### Handling `clang-tidy` Diagnostics

- **Fix the code by default:** Treat diagnostics as real issues.
- **Suppressions are a last resort:** Use only at narrow, unavoidable boundaries (e.g., variadic C syscalls like `fcntl`/`openat`, Apple SDK macros, or low-level primitives in `src/core/`).
  - Never use bare `// NOLINT`. Always use `// NOLINTNEXTLINE(exact-check-name) -- <concise justification>` (or tightly scoped `NOLINTBEGIN`/`NOLINTEND`).
  - Never suppress `bugprone-*`, narrowing, overflow, or unchecked-access warnings without stating the invariant in the comment.
  - Mention any `.clang-tidy` changes or added `NOLINT*` comments in your final summary.
