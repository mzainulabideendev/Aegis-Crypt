# Dependency Policy

- **Status:** Phase 0, version 1.0
- **Date:** 2026-12-01
- **Enforced by:** review, `cargo-deny`, `cargo-audit`, and CI

Dependencies are part of AegisCrypt's attack surface. A compromised or careless
dependency can defeat every cryptographic guarantee in this repository. This policy
defines what may be used, how it is reviewed, and how it is kept current.

## 1. Principles

1. **Minimize.** Every dependency must justify its existence. Prefer the standard
   library or an existing dependency over a new one.
2. **Trust but verify.** Popularity is not a security argument; review matters.
3. **Pin cryptography.** Cryptographic dependencies use exact versions; the
   lockfile is committed.
4. **Audit continuously.** Known-vulnerability and license checks run in CI.
5. **No surprises.** Build scripts, native code, and network access are reviewed
   explicitly.

## 2. Scope

Applies to:

- Rust crates (direct and transitive)
- Build tooling used by CI
- Python, JavaScript, and other tooling added later
- Native libraries linked through FFI
- GitHub Actions

## 3. Approval criteria

A new dependency is acceptable only if all of the following hold:

- **Necessary.** The functionality cannot reasonably be implemented in-repo or
  obtained from an existing dependency.
- **Maintained.** Active maintenance within the last 12 months, responsive
  maintainers, and a published security contact or advisory history.
- **Reviewed.** Source is available and has been read at least at a high level by a
  reviewer, including any `build.rs` and `unsafe` usage.
- **Licensed.** License is on the allowlist and compatible with MIT OR Apache-2.0
  distribution. Apache-2.0, MIT, BSD-2/3, ISC, and Zlib are pre-approved; others
  require review.
- **Small surface.** The transitive tree is proportionate to the benefit; no
  unnecessary feature flags or default features that pull in heavy code.
- **No red flags.** No obfuscated code, no unexpected network access, no
  post-install scripts that fetch code, no unexplained binaries.
- **Versioned.** A stable release is preferred over a git dependency. Git
  dependencies require explicit approval and a pinned commit.

## 4. Prohibited without explicit security review

- Crates with no source repository or anonymous authorship
- Unmaintained crates with known unpatched advisories
- Crates that execute arbitrary code at build time for unclear reasons
- Dependencies that phone home, collect telemetry, or download additional code
- Duplicated cryptographic implementations (use the approved wrapper instead)
- Any crate whose license is unknown or incompatible

## 5. Cryptographic dependencies

- Must come from a recognized, reviewed implementation family (for example
  RustCrypto or PQClean-derived code).
- Must be pinned to an exact version in the crate manifest.
- Must be wrapped in `aegis-primitives`; other crates must not import the upstream
  crate directly.
- **Protocol frameworks are not primitives.** A mature protocol implementation
  (for example `snow` for Noise) may be imported directly by the crate that owns
  the protocol profile, provided it is pinned exactly, delegates primitives to
  approved backends, and an ADR records the choice. The Phase 7 exception is
  [`ADR-0012`](adr/ADR-0012-secure-messaging.md), used only by `aegis-message`.
- Must have known-answer tests in `tests/vectors/`.
- Upgrades require re-running KATs, reviewing the changelog, and checking
  advisories.
- The project does not vendor cryptographic code unless required for
  reproducibility, and vendored code is reviewed like first-party code.

## 6. The lockfile

- `Cargo.lock` is committed.
- CI builds with the lockfile (`--locked` where practical).
- Lockfile changes are reviewed like code; an unexplained change is a red flag.
- Dependabot-style automated updates may open pull requests but must pass the full
  gate before merge.

## 7. Update cadence

| Category | Cadence | Notes |
|---|---|---|
| Security advisories | Immediately | Patch or mitigate within the disclosure timeline |
| Cryptographic crates | On release, after review | Re-run vectors and interop tests |
| Non-cryptographic crates | Monthly or quarterly | Batch updates where safe |
| GitHub Actions | Monthly | Pin to commit SHAs where feasible |
| Toolchains | Track stable; MSRV reviewed | MSRV changes require an ADR |

## 8. CI enforcement

| Check | Tool | Failure means |
|---|---|---|
| Known vulnerabilities | `cargo audit` | Blocks merge |
| Licenses, bans, sources | `cargo deny check` | Blocks merge |
| Duplicate/unexpected sources | `cargo deny` | Blocks merge |
| MSRV build | `cargo build` on 1.75 | Blocks merge |
| Lockfile consistency | `--locked` | Blocks merge |

`deny.toml` is the machine-readable form of this policy. If the two disagree, the
policy wins and `deny.toml` is corrected.

## 9. Supply-chain hardening

- GitHub Actions are pinned to specific versions or commit SHAs and use
  least-privilege permissions.
- Release artifacts are built from tagged commits and signed; provenance is
  published where possible.
- Secrets are never available to pull requests from forks.
- Builds should be reproducible; deviations are investigated.
- Maintainer accounts use multi-factor authentication.

## 10. Responding to a dependency vulnerability

1. Confirm the affected version range and whether the vulnerable code path is used.
2. Assess impact against the threat model.
3. Patch, upgrade, or pin away from the vulnerable version.
4. If no fix exists, document a mitigation and consider removing the dependency.
5. Publish an advisory if users are affected, per `SECURITY.md`.
6. Record the incident and update this policy if a gap is found.

## 11. Removal

Dependencies that become unmaintained, compromised, or unnecessary must be removed
or replaced. Removal is preferred over carrying risk. The pull request must update
`deny.toml`, tests, and documentation.

## 12. Exceptions

Any exception to this policy requires an ADR describing the risk, the mitigation,
and an expiry or review date. Exceptions are reviewed at each phase gate.
