# Security Objectives

- **Status:** Phase 0 baseline, version 1.0
- **Date:** 2026-12-01
- **Related:** [`THREAT_MODEL.md`](THREAT_MODEL.md), [`CRYPTOGRAPHIC_ARCHITECTURE.md`](CRYPTOGRAPHIC_ARCHITECTURE.md)

This document turns the threat model into concrete, testable objectives. It states
what must be true, for which operations, and what is explicitly not promised.
Nothing in this document is a claim that the current code already satisfies it —
the project is pre-release and unaudited.

## 1. Objective format

Each objective has an identifier, a requirement using MUST/SHOULD/MAY, the threats
it addresses, and how it will be verified. "Verified" means a planned test, review,
or analysis; it does not mean the test exists yet unless stated.

## 2. Confidentiality objectives

| ID | Requirement | Threats | Verification |
|---|---|---|---|
| C1 | Plaintext of a container MUST NOT be recoverable from ciphertext without the correct key material, except by breaking the stated assumptions. | T1, T2, T6 | Design review; cryptanalysis; future audit |
| C2 | Every encryption operation MUST use a unique nonce for its key, with a documented strategy that makes reuse infeasible or detectable. | T2, TH5 | Analysis; nonce-uniqueness tests; review |
| C3 | Password-based encryption MUST derive keys with Argon2id using reviewed parameters and a per-container random salt. | T1, T2, TH7 | KATs; benchmark; parameter review |
| C4 | Recipient-based encryption MUST NOT reveal the DEK to anyone who is not an intended recipient, and MUST use hybrid post-quantum key establishment by default. | T2, T3, T6, TH14 | Interop tests; review |
| C5 | Secrets MUST NOT be written to logs, error messages, telemetry, crash reports, or `Debug` output. | T4, T5, TH8 | Unit tests; static review; CI checks |
| C6 | Secret material MUST be zeroized on drop where the language and platform allow, and copies MUST be minimized. | T4, TH9 | Code review; tests; residual risk documented |
| C7 | Metadata that is sensitive (file names, recipient identities) MUST be either encrypted or explicitly documented as exposed. | T1, T2, T3, TH17 | Specification review; format tests |
| C8 | Randomness MUST come from the OS CSPRNG, and RNG failure MUST abort the operation rather than fall back to weak randomness. | T2, T6 | Tests with a failing RNG; review |
| C9 | Original research constructions MUST NOT be available in production builds or formats. | all | CI separation check; review |

## 3. Integrity and authenticity objectives

| ID | Requirement | Threats | Verification |
|---|---|---|---|
| I1 | Every byte of plaintext MUST be covered by authenticated encryption; no unauthenticated plaintext may be released. | T2, TH2, TH16 | Tamper tests; fault injection |
| I2 | The container header (version, algorithm IDs, parameters, nonce, KDF salt) MUST be authenticated as associated data. | T2, TH2, TH4 | Negative tests; format review |
| I3 | Decryption MUST detect truncation, chunk reordering, duplication, and splicing across containers. | T2, TH3 | Negative tests; fuzzing |
| I4 | Unknown algorithm identifiers, format versions, or parameter combinations MUST be rejected; there MUST be no silent fallback. | T2, TH4 | Downgrade tests |
| I5 | Signature verification MUST occur before signed data is trusted; signatures MUST be hybrid (classical + post-quantum) by default. | T2, T3, T6, TH13 | KATs; negative tests |
| I6 | Key commitment MUST prevent a ciphertext from authenticating under two different keys where the format allows multiple keys. | T2 | Design review; tests |
| I7 | Authentication failure MUST return a distinct error and MUST NOT return partial plaintext. | T2, TH16 | Unit tests; API review |
| I8 | Write operations MUST be atomic with respect to the destination: a failed encryption MUST NOT leave a file that looks valid. | T7, TH11 | Integration tests |

## 4. Key-management objectives

| ID | Requirement | Threats | Verification |
|---|---|---|---|
| K1 | Long-lived keys MUST be stored in the OS key store where available, never in plaintext configuration files. | T1, T4 | Platform integration tests |
| K2 | Keys MUST be domain-separated by purpose (encryption, MAC, wrapping, signing) via distinct KDF labels. | T2, TH6 | Vector tests |
| K3 | Key rotation MUST be supported without re-encrypting all data where the format permits wrapped-key rotation. | T7 | Design review; tests |
| K4 | Key deletion and backup MUST have explicit, documented semantics, including what happens to data when keys are lost. | T7, A10 | Documentation; UX review |
| K5 | Private keys MUST never leave the key store in plaintext unless the user explicitly exports them with a warning. | T1, T4 | API review; tests |
| K6 | Compromise of one file's DEK MUST NOT compromise other files. | T1, T2 | Per-file key design; tests |

## 5. Availability and correctness objectives

| ID | Requirement | Threats | Verification |
|---|---|---|---|
| A1 | Malformed, truncated, or adversarial input MUST produce a typed error, not a panic or undefined behavior. | T2, TH10 | Fuzzing; Miri; tests |
| A2 | The C ABI MUST NOT unwind across the boundary; all panics MUST be caught and converted to error codes. | T4, T5 | FFI tests |
| A3 | Libraries MUST fail closed: no output is produced when any required check fails. | T2 | Review; fault injection |
| A4 | Successful decryption MUST return the exact original plaintext byte-for-byte. | T7 | Round-trip and property tests |
| A5 | Large-file operations MUST work within documented memory limits without silent data loss. | T7 | Large-file tests; benchmarks |
| A6 | Concurrent operations MUST NOT corrupt shared state or reuse nonces. | T2 | Concurrency tests; review |

## 6. Supply-chain and process objectives

| ID | Requirement | Threats | Verification |
|---|---|---|---|
| S1 | Production code MUST NOT depend on `research/` code. | T5 | CI check; review |
| S2 | Every dependency MUST satisfy `docs/DEPENDENCY_POLICY.md`, and `cargo deny`/`cargo audit` MUST pass. | T5, TH15 | CI |
| S3 | Cryptographic and format changes MUST receive two reviews, including one reviewer with cryptography experience. | T5 | Branch protection; review records |
| S4 | Release artifacts MUST be built from tagged, reviewed source and signed; provenance SHOULD be published. | T5, TH15 | Release checklist |
| S5 | CI MUST run formatting, lints, tests, documentation checks, and dependency audits on every change. | T5 | CI configuration |
| S6 | Vulnerabilities MUST be handled per `SECURITY.md`, with coordinated disclosure. | all | Process audit |

## 7. Verification objectives

| ID | Requirement | Verification |
|---|---|---|
| V1 | Known-answer tests MUST cover every production primitive and format version. | Test vectors in `tests/vectors/` |
| V2 | Negative tests MUST cover tampering, truncation, downgrade, wrong keys, and malformed input. | `tests/adversarial/` |
| V3 | Fuzzing MUST cover parsers, decoders, and the FFI boundary. | `tests/fuzzing/` |
| V4 | Interoperability tests MUST verify that independent implementations agree. | `tests/interoperability/` |
| V5 | Differential tests MUST compare behavior against reference implementations where available. | `tests/differential/` |
| V6 | An independent security audit MUST be completed before any production release. | `audits/` |

## 8. Non-goals

AegisCrypt does **not** aim to:

- Guarantee security on a compromised endpoint (see T4).
- Provide anonymity or hide the existence of encrypted data.
- Replace full-disk encryption, a password manager, or backups.
- Resist coercion or legal compulsion.
- Provide certified (FIPS/Common Criteria) cryptographic modules in the current
  roadmap.
- Make weak passwords safe.
- Protect data after keys are lost; recovery is a separate, explicit feature.
- Prove the security of original research constructions; research is exploratory.

## 9. Security levels (design targets)

These are design targets for the production profile, not measured guarantees.

| Property | Target |
|---|---|
| Symmetric confidentiality/integrity | 256-bit keys; ~128-bit classical security or higher |
| Password KDF | Argon2id, ≥64 MiB memory, ≥3 iterations, ≥1 lane (tunable upward) |
| Classical public key | X25519 for hybrid KEM; Ed25519 for hybrid signatures (if used) |
| Post-quantum KEM | ML-KEM-768 (FIPS 203), NIST category 3 |
| Post-quantum signature | ML-DSA-65 (FIPS 204), NIST category 3; SLH-DSA as a hash-based alternative |
| Hash | SHA-256 minimum; SHA-512/SHA-3 where specified |
| Nonce size | ≥192 bits for random nonces (XChaCha20); 96-bit only with a proven unique derivation for AES-GCM |

## 10. Traceability and review

- Every objective maps to at least one threat in `THREAT_MODEL.md`.
- Every release review MUST check that objectives still match the implemented
  behavior.
- Objectives may only be weakened through an ADR that explains why, with security
  review.
- Absence of a test does not mean an objective does not apply.
