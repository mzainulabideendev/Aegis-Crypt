# Audit Scope

- **Package:** Phase 11 independent review
- **Snapshot:** `b96930b` plus the uncommitted Phase 11 preparation artifacts; a
  review must be pinned to a tagged commit after they are committed
- **Status:** Scope defined; **no reviewer engaged, no review performed**
- **Related:** [`README.md`](README.md),
  [`ENGAGEMENT_PACKAGE.md`](ENGAGEMENT_PACKAGE.md),
  [`../../specifications/THREAT_MODEL.md`](../../specifications/THREAT_MODEL.md),
  [`../../specifications/SECURITY_OBJECTIVES.md`](../../specifications/SECURITY_OBJECTIVES.md)

> Defining scope is not performing an audit. No part of this package is an audit
> result, certification, or approval.

## 1. Review objectives

The reviewer is asked to determine whether the implementation and specifications
support the security objectives and threat model, and specifically to:

1. find soundness, composition, and misuse flaws in the cryptographic
   constructions;
2. find confidentiality, integrity, authentication, downgrade, replay,
   truncation, and key-management flaws;
3. find memory-safety, FFI, parser, resource-exhaustion, and platform-integration
   defects;
4. assess whether the documentation is accurate enough for independent
   implementation and safe use;
5. assess whether the release blockers are sufficient and honestly evaluated; and
6. provide reproducible findings with severity, impact, and remediation guidance.

## 2. In-scope components

| Component | Code | Canonical specification | Review focus |
|---|---|---|---|
| Core identifiers, versions, secret types | `crates/aegis-core` | [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) | Domain separation, version handling, secret exposure |
| Primitive wrappers | `crates/aegis-primitives` | [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md) | AEAD context/AAD, counter nonces, key wrap, KEM/signature wrappers |
| KDFs | `crates/aegis-kdf` | [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) | HKDF labels, Argon2id bounds |
| Hybrid KEM | `crates/aegis-kem` | [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) §5.2 | Combiner, transcript binding, implicit rejection |
| Key management | `crates/aegis-keymanager` | [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) | Lifecycle, envelopes, backups, export, OS protection |
| Container format | `crates/aegis-format` | [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md) | Parsing, canonical encoding, key commitment, limits |
| File/folder engine | `crates/aegis-file` | [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md) | Atomic publication, path safety, truncation, no partial plaintext |
| Messaging | `crates/aegis-message` | [`SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md) | Noise profile, framing, replay/order, expiry, rotation |
| Streaming | `crates/aegis-stream` | [`SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md) §6 | Chunk binding, truncation, resume semantics |
| C ABI | `crates/aegis-ffi` | [`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) | Pointer/length ownership, unwinding, status mapping |
| SDK facade | `crates/aegis-sdk`, `applications/cli` | [`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) | Safe facade, error handling, no secret leakage |
| Build and supply chain | `Cargo.toml`, `Cargo.lock`, `deny.toml`, `.github/workflows` | [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md), [`SBOM.md`](SBOM.md) | Pinning, provenance, CI integrity |

Language wrappers in `sdk/` are in scope for **source-level review of delegation
and error handling** only. Their native toolchains were not all available on the
preparation host; runtime support on each platform is not established.

## 3. Explicitly out of scope

- Attacks requiring a compromised OS, kernel, hypervisor, firmware, or hardware
  implant, except as assumptions to be criticized.
- Physical side-channel and fault-injection attacks against hardware, unless the
  reviewer identifies a software design that makes them materially easier.
- Traffic analysis beyond the documented metadata leakage.
- Security of third-party applications that embed the C ABI.
- Correctness of users' backups, password choices, or operational procedures.
- FIPS 140, Common Criteria, ISO 27001, or any other certification. **No
  certification exists or is sought by this package.**
- `research/` prototypes and rejected original ciphers, except to confirm that no
  production crate depends on them and no production decoder accepts them.
- The 30-day fuzz campaign and dynamic-tool results that have not been produced;
  the reviewer may run them, but the package does not pretend they exist.

## 4. Review questions

Reviewers are asked to answer, with evidence:

### Cryptographic constructions

1. Does the hybrid X25519 + ML-KEM-768 combiner preserve secrecy if either
   component is secure? Are the transcript, salt, and `info` bindings sufficient?
2. Can the managed AEAD context encoding be confused across purpose, version,
   object, algorithm, or metadata length?
3. Is the counter-nonce construction sound under the documented storage and
   rollback assumptions? What happens on counter reuse, restore, or concurrent
   reservation?
4. Is the v1 key-commitment construction sufficient to prevent ciphertext/key
   ambiguity? Does it interact safely with the AEAD?
5. Are password wrapping, recipient wrapping, and backup wrapping domain-separated
   and bound to the right identifiers?
6. Does the Noise profile bind the prologue, identities, version, and session
   context as claimed? Are rotation and expiry semantics safe?
7. Does the stream format detect truncation, reordering, duplication, and
   cross-stream splicing?

### Implementation and boundaries

8. Can any parser panic, allocate unboundedly, or accept noncanonical input?
9. Can decryption release partial plaintext before full authentication and
   manifest verification?
10. Are FFI lengths, pointers, ownership, and error codes handled without
    undefined behavior or unwinding across the boundary?
11. Are secrets zeroized and absent from logs, errors, panics, and `Debug`?
12. Are platform key stores used with correct binding and fail-closed behavior?
13. Are there concurrency or rollback hazards in nonce reservation and key
    lifecycle?

### Process and assurance

14. Are the threat model and security objectives complete and consistent with the
    code?
15. Are the release blockers sufficient? Is anything marked complete without
    evidence?
16. Are the test vectors and SBOM sufficient for independent reproduction?

## 5. Expected deliverables

The reviewer should provide:

- an executive summary that clearly states the assurance level achieved;
- a findings list with stable IDs, severity (CVSS v3.1 plus threat-model
  adjustment), affected component/commit, preconditions, impact, and evidence;
- reproducible proof-of-concept or test code where safe;
- remediation guidance and any suggested regression tests;
- a statement of coverage, methods, tools, and limitations;
- a list of assumptions that, if violated, invalidate the review; and
- a final retest statement for each finding after fixes.

The reviewer must **not** state that AegisCrypt is certified, approved, or
production-ready unless a separate certification process actually grants that
status. A review report is not a certificate.

## 6. Evidence available to the reviewer

- Full source, specifications, ADRs, and Phase 10 adversarial tests.
- Deterministic file-container and primitive vectors in `tests/vectors/`.
- Generated SBOM and dependency inventory.
- Phase 10 findings register and reproducible test commands.
- CI configuration, `deny.toml`, lockfile, and MSRV declaration.
- Fuzz harnesses; campaign results are **not** provided because none were run on
  the preparation host.

## 7. Evidence not available

- External audit reports (none exist).
- Completed fuzz campaign coverage.
- Miri/ASan/TSan results.
- Local `cargo-audit`/`cargo-deny` results.
- Cross-platform runtime tests for Apple, Linux, Android, Kotlin, Swift, and C++.
- Reproducible-build attestations.
- Signed release artifacts.

Absence of evidence must be reported as absence, not as a pass.
