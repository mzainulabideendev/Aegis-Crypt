# Request for Independent Cryptographic Review

- **Status:** Draft request; **not sent to any reviewer**.
- **Date prepared:** 2026-12-03
- **Requested of:** an independent cryptographer or cryptographic review team with
  no authorship relationship to AegisCrypt.
- **Related:** [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md),
  [`ENGAGEMENT_PACKAGE.md`](ENGAGEMENT_PACKAGE.md),
  [`REQUEST_LOG.md`](REQUEST_LOG.md)

> This document is a request template, not a review. No reviewer has accepted it,
> no analysis has been performed, and no finding or approval exists. Internal
> tests and Phase 10 adversarial validation are **not** a substitute for this
> review.

## 1. Request

AegisCrypt requests an independent cryptographic review of the original
constructions that could be considered for a production profile. The review should
determine whether each construction meets its stated security objective under the
documented threat model and assumptions, and should identify flaws, unsafe
compositions, and misleading claims.

The workspace is unreleased, unaudited, and not production-ready. The review is a
prerequisite to any release decision; it does not itself authorize a release.

## 2. Constructions in scope

### R1 — Hybrid X25519 + ML-KEM-768 combiner

- **Code:** `crates/aegis-kem`, `crates/aegis-keymanager`
- **Specification:** [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) §5.2
- **Construction:** ML-KEM-768 encapsulation plus ephemeral X25519; concatenated
  shared secrets as HKDF input; transcript hash and versioned `info` binding.
- **Questions:** Does secrecy hold if either component is secure? Is the
  transcript binding sufficient? Are implicit rejection and downstream AEAD
  authentication handled safely? Is context domain separation adequate?

### R2 — Managed AEAD context and nonce construction

- **Code:** `crates/aegis-primitives`
- **Specification:** [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) §6
- **Questions:** Is the AAD encoding unambiguous across purpose, version,
  algorithm, object ID, and metadata length? Is the counter nonce sound under the
  documented atomic-reservation and rollback assumptions? Can two contexts
  collide?

### R3 — File container format v1

- **Code:** `crates/aegis-format`, `crates/aegis-file`
- **Specification:** [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md)
- **Questions:** Are header authentication and key commitment sound? Can records
  be reordered, truncated, duplicated, or spliced? Is the final manifest binding
  sufficient? Are password and recipient wrapping domain-separated? Are the
  parsing and failure semantics fail-closed?

### R4 — Noise `XX`/`XXpsk0` application profile

- **Code:** `crates/aegis-message`, `crates/aegis-stream`
- **Specification:** [`SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md)
- **Questions:** Does the prologue bind the intended context? Is the outer/inner
  framing free of ambiguity? Are replay, ordering, expiry, rotation, and close
  semantics safe? Does the stream chunk format detect truncation and splicing?
  Is the profile's lack of post-quantum security acceptable for its stated use?

### R5 — Key-management envelopes, backups, exports, and recovery

- **Code:** `crates/aegis-keymanager`
- **Specification:** [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md)
- **Questions:** Are envelope layouts canonical and bounded? Are backup and export
  bindings sufficient? Are rollback, identifier conflict, and recovery semantics
  fail-closed? Are platform protector assumptions correct?

### R6 — C ABI and application-security boundary

- **Code:** `crates/aegis-ffi`, `crates/aegis-sdk`, `applications/cli`
- **Specification:** [`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md)
- **Questions:** Are pointer, length, ownership, and error contracts safe? Can a
  panic cross the boundary? Can a caller obtain partial plaintext or leak secrets?
  Are status codes consistent with file-engine behavior?

## 3. Required review properties

The reviewer should explicitly assess:

1. **Confidentiality:** key recovery, ciphertext ambiguity, nonce reuse, key
   separation, and hybrid fallback.
2. **Integrity/authenticity:** header, record, manifest, transcript, and key
   commitment binding.
3. **Availability/robustness:** parser panics, unbounded allocation, denial of
   service, and fail-closed behavior.
4. **Key lifecycle:** rotation, revocation, expiry, compromise, backup, restore,
   and nonce-state recovery.
5. **Protocol state:** replay, reorder, downgrade, truncation, cross-session
   confusion, expiry, and rotation.
6. **Implementation:** Rust safety, FFI boundary, constant-time concerns,
   zeroization, and compiler/hardware assumptions.
7. **Process:** whether the threat model, assumptions, documentation, tests, and
   release blockers are accurate and sufficient.

## 4. Materials supplied

- Full source at the tagged review commit.
- Canonical specifications and ADRs.
- Phase 10 security-validation report and vulnerability register.
- Deterministic vectors in `tests/vectors/`.
- Generated SBOM and dependency inventory.
- Fuzz harnesses and reproduction scripts; **no completed campaign results**.
- CI configuration and `deny.toml`.

## 5. Deliverables

As specified in [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) §5 and
[`ENGAGEMENT_PACKAGE.md`](ENGAGEMENT_PACKAGE.md) §7:

- written report with coverage and limitations;
- findings with severity, evidence, impact, and remediation;
- reproducible tests or proof-of-concept where safe;
- retest statement for each fixed finding; and
- an explicit statement that the review is not a certification.

## 6. Explicit non-claims

This request does **not** assert that:

- any construction is secure, reviewed, or approved;
- internal tests or Phase 10 validation constitute an audit;
- a review will result in certification; or
- a positive report authorizes production use without the remaining release
  blockers and sign-offs.

## 7. How to respond

Use the private channel in [`../../SECURITY.md`](../../SECURITY.md) for security
matters. For engagement logistics, contact the maintainers through the repository
owner account. Do not send production secrets or third-party data.
