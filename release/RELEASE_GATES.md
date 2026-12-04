# Release gates

- **Current decision:** no public production release, SDK publication, or
  downloadable release artifact is approved.
- **Version published:** `1.0.0-rc.1` (public pre-release; not a supported
  production release).
- **Decision authority:** the completed sign-off process in
  [`../audits/phase-11/SIGNOFF.md`](../audits/phase-11/SIGNOFF.md).

## Stage model

1. **Development:** main branch; no stability promise.
2. **Release candidate:** only after independent reviews and the release blocker
   decision permit a candidate. It must be conspicuously labeled not GA, time
   bounded, and limited to named evaluation platforms/features.
3. **General availability:** only after all hard gates below pass and maintainers
   approve a signed, immutable tag.
4. **Controlled rollout:** release to a small, explicit channel first; monitor
   crashes, corruption reports, and advisories; expand only after the observation
   window and rollback checks.

A pre-release tag and GitHub pre-release may be published for evaluation. They
must be conspicuously labeled as not GA, not production-approved, and not
supported. Do not create a GA release, production package, or installation
command while the hard gates below remain blocked.

## Hard gates

| Gate | Current state | Evidence required |
|---|---|---|
| Stable, independently reviewed specifications | **Blocked** | Signed reviews and immutable revisions listed in release record |
| Production-only provider profile | **Blocked** | Exact allowlist; unreviewed hybrid, messaging, and optional signatures excluded |
| Independent cryptographic and application-security reviews | **Blocked** | External reports; findings remediated and independently verified |
| Findings and risk acceptance | **Blocked** | No open Critical/High; Medium dispositions approved per sign-off |
| Fuzzing and dynamic memory-safety | **Blocked** | Recorded campaigns/tool versions/results; no release-blocking failures |
| CI, lints, MSRV, advisory and license checks | **Blocked** | Green checks on the frozen release commit; latest public CI has failures |
| Real install/encrypt/decrypt/upgrade/recovery/interoperability tests | **Blocked** | Per-platform end-to-end evidence against release artifacts and fixed vectors |
| Supported platform packages | **Blocked** | Each target builds, installs, runs, and passes tests; unsupported targets omitted |
| SDK package quality | **Blocked** | Package, API stability, docs, compatibility suite, and publishing permissions reviewed |
| SBOM and dependency provenance | **Preparation exists** | Regenerate from release lockfile and bind to exact artifacts |
| Reproducible builds | **Blocked** | Independent environment reproduces identical outputs and records provenance |
| Artifact signing and verification | **Blocked** | Configured release identity, signed artifacts, and independent verification |
| License authority and notices | **Blocked** | Copyright holder/license authority confirms terms and shipped dependency notices |
| Release sign-off | **Blocked** | Every required role signs the exact commit, lockfile, SBOM, and hashes |

The detailed existing blockers are in
[`../audits/phase-11/RELEASE_BLOCKERS.md`](../audits/phase-11/RELEASE_BLOCKERS.md).
No internal test suite or automated script can waive independent review.

## Candidate publication decision

Publish only the features whose release-specific gates have passed. At present
there is no feature eligible for a production package: the file format and
cryptographic composition are drafts, no production provider is approved, and
the latest public CI is not green. Do not publish a binary, crate, NuGet, PyPI,
Maven, Swift package, mobile app, or a "production" container image.

The only currently established public deliverable is the source repository and
its documentation, labeled development/unreleased. This is not a supported
encryption product.
