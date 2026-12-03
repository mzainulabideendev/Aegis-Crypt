# Reproducible Builds

- **Status:** Same-host two-build check passed; **independent reproducibility is
  not verified**.
- **Related:** [`SBOM.md`](SBOM.md),
  [`DEPENDENCY_INVENTORY.md`](DEPENDENCY_INVENTORY.md),
  [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md),
  [`../../docs/DEPENDENCY_POLICY.md`](../../docs/DEPENDENCY_POLICY.md)

> A successful build is not a reproducible build. Do not claim reproducibility
> until two clean builds in controlled, recorded environments produce identical
> artifacts and an independent party confirms the comparison.

## 1. What "reproducible" must mean here

For a release artifact, the following must be recorded and identical:

- source commit and tree hash;
- exact toolchain (`rustc -vV`, `cargo -V`), target triple, and enabled features;
- `Cargo.lock` hash;
- environment variables that affect code generation (`RUSTFLAGS`,
  `SOURCE_DATE_EPOCH`, `CARGO_INCREMENTAL`, target CPU features);
- linker and system libraries;
- the artifact SHA-256; and
- a second independent build environment producing the same artifact hash.

## 2. Current build profile

From `Cargo.toml`:

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
panic = "unwind"
```

The C ABI catches unwinding panics and converts them to error statuses.

## 3. Baseline commands

```sh
rustc -vV
cargo -V
cargo build --workspace --release --locked
cargo test --workspace --all-features --locked
python scripts/audit/generate_sbom.py --check
```

The current preparation host used `rustc 1.100.1` on
`x86_64-pc-windows-gnu`. The declared MSRV is 1.75; a release should build on the
declared toolchain and record both.

## 4. Helper

[`../../scripts/audit/verify_reproducible_build.py`](../../scripts/audit/verify_reproducible_build.py)
builds the workspace twice into separate target directories with a normalized
environment and compares the resulting executables.

```sh
python scripts/audit/verify_reproducible_build.py
```

It sets:

- `SOURCE_DATE_EPOCH=0`
- `CARGO_INCREMENTAL=0`
- `RUSTFLAGS` includes `--remap-path-prefix=<repo>=/aegis` and `-C debuginfo=0`
- `CARGO_TARGET_DIR` to two temporary directories

If the hashes differ, the script exits non-zero and prints both hashes. That is a
reproducibility failure to investigate, not a reason to relax the check.

## 5. Known sources of non-determinism to test

- PE/COFF or linker timestamps on Windows;
- absolute paths embedded in debug info or panic strings;
- build-script output that includes time, host name, or paths;
- `HashMap` iteration order in generated code or test data;
- target CPU feature autodetection;
- dependency build scripts that download or generate code;
- incremental compilation artifacts; and
- different linker versions or system libraries.

## 6. Current verification status

| Check | Status |
|---|---|
| Lockfile committed and used with `--locked` | Yes |
| SBOM generated deterministically from the locked graph | Yes |
| Same-host two-build comparison | **Passed 2026-12-03** |
| Independent-host comparison | **Not performed** |
| Signed artifact / provenance attestation | **Not produced** |
| Windows PE timestamp normalization | **Passed in the same-host check** |

Same-host result (Rust 1.100.1, Windows x86_64 GNU):

```text
build A sha256=1d12756fa20ad86ad2a52c01d9b9d541ef7ae7b3159b30b511ee14e82f4342d2
build B sha256=1d12756fa20ad86ad2a52c01d9b9d541ef7ae7b3159b30b511ee14e82f4342d2
```

This result is necessary but **not sufficient**. The build is still **not
independently verified as reproducible**, and no release artifact may be described
as reproducible until an independent environment confirms the hash and provenance
is published.

## 7. Release procedure (target)

1. Freeze source at a signed tag.
2. Record `rustc -vV`, `cargo -V`, target, features, `Cargo.lock` hash, and
   environment.
3. Build in environment A with the helper; record artifact hashes.
4. Build in environment B controlled by a different person or CI runner; record
   hashes.
5. Compare. Any difference blocks release.
6. Sign the artifact and publish the hash, SBOM, and build recipe.
7. Have an independent verifier confirm the comparison and signature.

## 8. Audit request

The reviewer is asked to:

- inspect the build and dependency graph for non-determinism;
- run the helper in a clean environment;
- attempt an independent rebuild on a different OS/toolchain where feasible; and
- report any difference as a finding, including the exact artifacts and commands.
