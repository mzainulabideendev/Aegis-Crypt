# Secure Development Policy

- **Status:** Phase 0, version 1.0
- **Date:** 2026-12-01
- **Related:** [`THREAT_MODEL`](../specifications/THREAT_MODEL.md), [`SECURITY_OBJECTIVES`](../specifications/SECURITY_OBJECTIVES.md), [`DEPENDENCY_POLICY`](DEPENDENCY_POLICY.md)

This policy defines how AegisCrypt is designed, written, reviewed, tested, and
released. It applies to everyone with commit access and to all first-party code,
formats, SDKs, applications, and CI configuration.

## 1. Security is a gate, not a feature

A change that weakens a documented guarantee is a defect, even if it passes tests.
When security and convenience conflict, security wins unless an ADR records an
explicit, reviewed trade-off.

## 2. Roles and responsibilities

| Role | Responsibility |
|---|---|
| Maintainers | Protect branches, enforce review, approve releases, triage reports |
| Security reviewers | Review cryptographic and format changes; may block a merge |
| Contributors | Follow this policy; disclose mistakes promptly |
| Release manager | Verify the release checklist and signing |

No single person may both author and approve a cryptographic change. Two reviewers
are required, at least one with cryptography review experience.

## 3. Design requirements

- Every feature states the threats it addresses and the assets it touches.
- Threat model updated before implementing a new trust boundary.
- New formats and algorithms are versioned (ADR-0004).
- No original construction enters production without the promotion gate
  (`PRODUCTION_VS_EXPERIMENTAL.md`).
- Defaults must be safe: no weak algorithm chosen silently, no plaintext fallback.
- Errors fail closed; no partial plaintext on failure.

## 4. Coding standards

### Rust

- `#![forbid(unsafe_code)]` where possible; `unsafe` requires a safety comment and
  a second reviewer.
- No `unwrap`, `expect`, or panicking indexing in library code except where an
  invariant makes it impossible, documented at the call site.
- Secrets use `SecretBytes` or equivalent; never `String`/`Vec<u8>` for key
  material.
- Constant-time comparison for secrets and tags; never `==` on secret bytes.
- No secret in `Debug`, `Display`, logs, panics, or error strings.
- Bounds-check all parsed lengths before allocating.
- Prefer explicit numeric types and checked arithmetic for sizes and counters.

### Format and parsing

- Parsers are total: every input yields a value or a typed error.
- Canonical encoding enforced where specified.
- Unknown fields and versions rejected unless explicitly allowed.
- Fuzzing required for every parser and decoder.

### FFI

- No panic may cross the boundary; catch and convert to error codes.
- Validate every pointer, length, and null argument.
- Document ownership and lifetime for every exported function.
- Zeroize temporary buffers holding secrets.

### Documentation

- Distinguish implemented behavior from plans.
- No absolute security claims; state assumptions and limitations.
- Keep links valid; CI checks them.

## 5. Testing requirements

| Layer | Required |
|---|---|
| Unit tests | Every non-trivial function; error paths included |
| Known-answer tests | Every primitive and format version |
| Negative tests | Tampering, truncation, downgrade, wrong keys, malformed input |
| Property tests | Parsers, round-trips, length invariants |
| Fuzzing | Parsers, decoders, FFI boundary |
| Interoperability | Independent implementations, where available |
| Differential | Against reference implementations, where available |
| Performance | Documented limits and DoS resistance |

Tests must be deterministic. Randomized tests use an injectable RNG so failures are
reproducible. A test that can pass without exercising the intended path is a
defect.

## 6. Review requirements

| Change | Reviewers |
|---|---|
| Documentation | 1 |
| Non-cryptographic code | 1 |
| Cryptographic code, format, key handling | 2, at least 1 crypto-experienced |
| Dependency addition | 1 + dependency checklist |
| CI, release, signing | 2 maintainers |

Reviewers must:

- read the diff, not just the description,
- check tests actually cover the change and its failure modes,
- look for secret leakage, panic paths, and misuse resistance,
- verify documentation does not overclaim,
- request an ADR for decisions that change guarantees.

## 7. Branch and commit hygiene

- `main` is protected; changes arrive via pull requests.
- CI must pass before merge.
- Commit history should be understandable; do not rewrite shared history.
- Signed commits are encouraged and may become required for releases.
- Force pushes to `main` are forbidden.

## 8. CI and automation

CI runs on every push and pull request:

- formatting and lint checks (`-D warnings`)
- workspace build and tests
- documentation build and documentation checks
- dependency audit (`cargo audit`)
- license and ban checks (`cargo deny`)
- MSRV build
- research/production separation check

CI configuration is security-sensitive: changes require two maintainer reviews.
Actions are pinned and use least-privilege tokens. Fork pull requests never receive
secrets.

## 9. Release process

Before a release:

1. All phase exit criteria for shipped features are met.
2. Full test suite, audits, and documentation checks pass.
3. No open critical or high severity issues.
4. Changelog and migration notes are written.
5. Threat model and specifications match shipped behavior.
6. Artifacts are built from the tagged commit, reproducibly where possible, and
   signed.
7. Provenance and checksums are published.
8. Release notes state clearly what is and is not protected.

A release that would require an unverified security claim is not made.

## 10. Incident response

1. Triage privately per `SECURITY.md`.
2. Contain: stop the bleeding, revoke affected keys or artifacts if needed.
3. Fix and test, including a regression test that fails without the fix.
4. Notify affected users and publish an advisory.
5. Post-incident review: update threat model, policy, or tests to prevent
   recurrence.
6. Preserve evidence; do not destroy logs that may be needed.

## 11. Key and secret hygiene for maintainers

- MFA is required on accounts with repository or release access.
- Signing keys are stored in hardware or an OS key store, never in the repository.
- CI secrets are scoped, rotated, and never echoed.
- No real user data in issues, tests, or logs.
- Access is removed promptly when a maintainer leaves.

## 12. Training and culture

- Contributors are expected to ask when unsure; guessing about cryptography is
  dangerous.
- Mistakes reported honestly are handled as process failures, not punished.
- Security review findings are shared as lessons where appropriate.
- New reviewers shadow an experienced reviewer before approving crypto changes.

## 13. Exceptions

Exceptions require an ADR, a security review, and a review date. They are revisited
at each phase gate. No exception may permit a prohibited practice such as key
escrow, secret logging, or shipping an unproven construction as production.
