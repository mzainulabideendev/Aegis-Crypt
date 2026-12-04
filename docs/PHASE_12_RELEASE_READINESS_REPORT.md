# Phase 12 — Controlled Public Production Release Readiness

- **Assessment date:** 2026-12-03
- **Decision:** **NO-GO** for a production release, SDK publication, or
  downloadable release artifact.
- **Prepared version:** `1.0.0-rc.1`, published as a public pre-release for
  evaluation only (not tagged as a GA release).
- **Public repository:** <https://github.com/mzainulabideendev/Aegis-Crypt>
- **Audit/certification:** no independent audit or certification is claimed.

> This report records a readiness assessment, not an assurance statement.
> AegisCrypt is not production-ready; do not use it to protect important or
> irreplaceable data. No production cryptographic provider is approved.

## What Phase 12 prepared

- Release gates, a stage/rollback process, verification instructions, and a
  machine-readable evidence record in [`../release/`](../release/README.md).
- Specification lifecycle policy and a provider policy that distinguishes code
  present from code approved for production.
- Platform/support, limitation, installation, CLI, user, and migration
  documentation.
- A fail-closed evidence completeness checker,
  [`../scripts/release/check_release_readiness.py`](../scripts/release/check_release_readiness.py).
- GitHub issue forms, private vulnerability-reporting contact, dependency
  update configuration, and a manual source-validation workflow with no
  publishing permissions.
- Changelog and source version preparation for `1.0.0-rc.1`.

The source repository was verified as public using `gh repo view`. This does not
mean a release, binary package, or SDK has been published.

## Release status by requirement

| Requirement | Status and evidence |
|---|---|
| Stable versioned specifications | **Blocked.** File v1, messaging, key-management, and provider profiles remain drafts pending independent review. The versioning policy is documented; no specification was promoted to Stable. |
| Production-only provider | **Blocked.** The current repository has no production-approved provider profile. Optional ML-DSA remains disabled in default builds; SLH-DSA has no provider; the hybrid recipient construction and Noise profile are not approved. |
| Public source repository | **Satisfied.** `mzainulabideendev/Aegis-Crypt` reports `PUBLIC`; source remains labeled development/unreleased. |
| Open-source licensing | **Partially prepared.** MIT OR Apache-2.0 texts and project declaration exist. Copyright-holder/legal authority confirmation and shipped dependency review remain release gates. |
| Signed release artifacts | **Not produced.** No signing identity, artifact signature, or provenance attestation is configured or recorded. |
| Reproducible builds | **Blocked.** Existing same-host evidence is not an independent reproduction. No release artifact/provenance exists. |
| Windows/Linux/macOS packages | **Not produced.** Source builds and some CI/local evidence do not establish supported installers. Current public CI is not green. |
| Android/iOS packages | **Not produced.** Hosts compile, but native Rust library packaging and safe scoped-storage support are missing; mobile crypto actions are disabled. |
| Public SDK packages | **Not published.** Source wrappers are development drafts and have not passed package/platform release gates. |
| CLI distribution | **Not published.** CLI is a development-only source target; no downloadable release package is approved. |
| Documentation and migration | **Prepared as drafts.** User/CLI/install/migration/support documentation explicitly states unavailable and unsupported features. |
| Vulnerability disclosure | **Prepared.** `SECURITY.md` documents private GitHub Security Advisories, scope, response targets, and safe harbor; issue-form contact links direct security reports privately. |
| SBOM | **Generated.** CycloneDX and dependency inventory are regenerated from the current lockfile; freshness check passes locally. |
| Release verification | **Procedure prepared only.** No signatures or hashes for distributable artifacts exist. |
| Real encryption/decryption/interoperability | **Internal behavior tests pass locally** (see checks below), but this is not independent review or release-artifact validation. Upgrade, package install, cross-platform runtime, and recovery evidence is incomplete. |

## Current validation evidence

Local checks run against the current worktree:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | Passed |
| `cargo test --workspace --all-features --locked` | Passed on Windows x86_64 |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Passed on Windows x86_64 after removing a redundant `must_use` attribute |
| `cargo +1.75.0 test --workspace --locked` | Passed on Windows x86_64 after pinning a transitive `proc-macro-crate` version; Linux MSRV CI rerun is still required |
| `python scripts/ci/check_docs.py` | Passed; 96 required files present, Markdown links resolved, and repository policy checks passed |
| `python scripts/audit/generate_sbom.py --check` | Passed after regenerating the SBOM and dependency inventory |
| `python scripts/release/check_release_readiness.py` | Exited 1 with all 13 release gates incomplete, as intended |
| `cargo build --release --locked -p aegis-cli` | Passed on Windows x86_64; source build only, no artifact was published |
| Release CLI local smoke | Passed: version, binary round-trip, no-clobber, wrong-password rejection, and ciphertext-tamper rejection; failed decryptions left no destination plaintext |
| `cargo build --locked -p aegis-ffi` | Passed on Windows x86_64 |
| Python SDK native compatibility test | Passed 1 test against the locally built C ABI; shared password vectors and tamper rejection checked |
| .NET shared-vector compatibility probe | Passed against the locally built C ABI with `DOTNET_ROLL_FORWARD=Major`; only .NET 10 runtime is installed, so this is not validation on the targeted .NET 8 runtime |

Public CI evidence: run
[47070154411](https://github.com/mzainulabideendev/Aegis-Crypt/actions/runs/47070154411)
on commit `d56cff6e357bcaf8aa4fa2866abe8982c80a1464` completed with failures:

- Clippy denied `clippy::double_must_use` at
  `crates/aegis-keymanager/src/platform/keyring_backend.rs:29`; the redundant
  attribute has since been removed locally.
- The Rust 1.75 Linux job failed parsing `toml_datetime 1.1.3` because its
  manifest requires Cargo's `edition2024` feature; the lockfile now pins
  `proc-macro-crate 3.2.0` and compatible TOML dependencies. A public Linux MSRV
  rerun has not occurred.
- `cargo-audit 0.21.1` and `cargo-deny 0.16.2` failed to parse CVSS 4.0 entries
  in the fetched RustSec advisory database. CI tool versions were updated to
  `cargo-audit 0.23.0` and `cargo-deny 0.22.3`. Local installation of
  `cargo-audit 0.23.0` failed because the Windows build environment lacks
  `dlltool.exe`; `cargo-deny 0.22.3` was not attempted. A clean CI rerun with
  the updated tools is required.
- Security validation, bounded fuzz smoke tests, and docs/SBOM jobs passed on
  that commit. These do not replace full fuzzing, dynamic memory-safety runs, or
  independent review.

The commands above are local evidence only. They do not clear the blockers in
[`../audits/phase-11/RELEASE_BLOCKERS.md`](../audits/phase-11/RELEASE_BLOCKERS.md).

## Production profile and support statement

- **Supported production platforms:** none.
- **Approved production algorithms/provider profile:** none.
- **Available signed binaries or installable packages:** none.
- **Published SDK packages:** none.
- **Supported operations:** none for production use. Local file/folder actions
  are development features only.
- **Research and draft features:** never advertise as production encryption.

The implementation inventory and reasons for deferral are in
[`../specifications/PRODUCTION_PROVIDER_POLICY.md`](../specifications/PRODUCTION_PROVIDER_POLICY.md)
and [`LIMITATIONS.md`](LIMITATIONS.md).

## Decision and next steps

Do not tag or publish `1.0.0-rc.1`. Before an RC or GA decision, maintainers
must close the relevant evidence items in
[`../release/EVIDENCE.json`](../release/EVIDENCE.json), complete external
cryptographic and application-security reviews, independently verify fixes,
complete the required fuzz/memory-safety and dependency gates, validate exact
target packages end to end, establish release signing/provenance, and obtain
all signatures in [`../audits/phase-11/SIGNOFF.md`](../audits/phase-11/SIGNOFF.md).

The release checker verifies only that evidence fields are complete; human
reviewers must verify the evidence itself. A future release must use a new
decision record tied to exact source, lockfile, SBOM, and artifact hashes.
