# Changelog

All notable public changes to AegisCrypt are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the code release,
with independent versions for the file format and SDK API.

The release classification in each entry is normative. A **release candidate**
is not a general-availability (GA) release or a production-readiness claim. See
[`release/RELEASE_GATES.md`](release/RELEASE_GATES.md) and
[`audits/phase-11/RELEASE_BLOCKERS.md`](audits/phase-11/RELEASE_BLOCKERS.md).

## 1.0.0-rc.2 — distribution update (2026-12-08)

**Classification:** public pre-release candidate; not GA and not approved for
production. **Audit status:** no independent audit has occurred.

### Added

- A macOS Flutter runner and `osascript`-based file/folder pickers, so the
  desktop host has Windows, Linux, and macOS platform targets.
- Universal (arm64 + x86_64) `libaegis_ffi.dylib` build and bundling scripts
  (`tool/build_native_macos.sh`, `tool/build_macos.sh`).
- The `desktop-release` workflow now also builds a macOS universal bundle and
  attaches Rust and SDK source tarballs, with SHA-256 checksums for every
  archive.

### Changed

- The README GitHub Releases section documents every published distribution
  (Windows, Linux, macOS, and source bundles).

## 1.0.0-rc.1 — first public pre-release candidate (2026-12-04)

**Classification:** public pre-release candidate; not GA and not approved for
production. **Audit status:** no independent audit has occurred. **Production
approval:** not granted. The release gate is still blocked; this pre-release is
for evaluation only and is not a supported production release.

### Added

- Phase 12 release controls and documentation: release gates, platform matrix,
  release verification guidance, staged rollout/rollback procedure, user,
  installation, CLI, migration, and limitations guides.
- A production-provider policy explicitly stating that no provider profile is
  approved for production use.
- Fail-closed release-evidence completeness checker, manual cross-platform CLI
  build/test workflow (no artifact publication), issue forms, and dependency
  update configuration.
- `aegis --version` and `aegis --help`.
- AegisCrypt logo (`assets/aegiscrypt-logo.svg`) and README branding.

### Fixed

- Resolved the Clippy findings that failed the `-D warnings` lint gate:
  `aegis-format` now uses `u32::is_multiple_of` for chunk-size validation, and
  `aegis-ffi` uses C-string literals and `Option::is_none_or` for progress
  callbacks. Both APIs are available on the declared Rust 1.87 MSRV.

### Changed

- Workspace draft version changed to `1.0.0-rc.1`; this is not a stable API,
  file-format, or production-support declaration.
- Locked transitive dependency versions now preserve the declared Rust 1.75
  MSRV for the checked host; Linux MSRV CI validation remains required.
- Updated release gate tool versions and corrected an unnecessary `must_use`
  lint in key-manager platform setup.

### Validation status

- The CI workflow on the release commit is green across build/lint, MSRV,
  security validation, fuzzing smoke, documentation, audit, and license checks.
- See [`docs/PHASE_12_RELEASE_READINESS_REPORT.md`](docs/PHASE_12_RELEASE_READINESS_REPORT.md)
  for exact local commands and public CI evidence.

### Not claimed

- No independent cryptographic or application-security review.
- No completed coverage-guided fuzzing campaign or dynamic memory-safety run.
- No independent reproduction or independent signing-identity attestation.
- No FIPS 140, Common Criteria, ISO, or other certification.
- No published production release, signed package, CLI distribution, or SDK
  package.
- No validated production platform package.
- No production approval for the custom X25519 + ML-KEM-768 combiner.
- No post-quantum guarantee for the Noise messaging profile.
- No absolute security guarantee of any kind.

### Known limitations

See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) and
[`audits/phase-11/KNOWN_LIMITATIONS.md`](audits/phase-11/KNOWN_LIMITATIONS.md).
Do not use this pre-release for important data.

## [0.1.0] - Unreleased development draft

Initial workspace implementation drafts: core identifiers and secret handling,
reviewed AEAD/hash/KDF/KEM wrappers, file and folder encryption, key management,
streaming and Noise messaging drafts, the Rust SDK facade, the C ABI, and source
bindings for .NET, Python, Kotlin, Swift, and C++. This version was never
published as a package or binary release.

