# Comparison Matrix — Research Directions

- **Date:** 2026-12-01
- **Purpose:** compare candidate primitives and research directions so that later
  choices are explicit rather than accidental.
- **Status:** research input only. A row marked "recommended" is a recommendation for
  review, not an approval.

## Legend

| Symbol | Meaning |
|---|---|
| **A** | Strong: standardized, widely deployed, well understood |
| **B** | Good: usable with care, some maturity or operational caveats |
| **C** | Conditional: viable for a specific niche, not a default |
| **D** | Research only: insufficient maturity or fit for production here |
| — | Not applicable |

"PQ" = post-quantum resistance. "Assurance" = availability of verified or heavily
reviewed implementations. "Fit" = fit for a general-purpose file-encryption product
that must run on desktop and mobile.

## Symmetric encryption and hashing

| Direction | Standard | PQ | Assurance | Perf. | Oper. risk | Fit | Verdict |
|---|---|---|---|---|---|---|---|
| AES-256-GCM | FIPS 197 / SP 800-38D | A (256-bit key) | A | A with AES-NI; C in software | Nonce reuse; GHASH bugs | A | **Recommended** default AEAD where hardware AES exists |
| XChaCha20-Poly1305 | RFC 8439 + extended-nonce construction | A (256-bit key) | A | A in software | Nonce reuse; composition must match spec | A | **Recommended** software-first AEAD |
| AES-256-SIV | RFC 5297 (not reviewed in depth) | A | B | B | SIV key management; less common | B | Consider only if nonce-misuse resistance is a hard requirement |
| AES-CBC + HMAC | SP 800-38A / RFC 2104 | A | A | B | Padding oracles; composition errors | C | Do not expose; legacy interop only |
| SHA-256 / SHA-512 | FIPS 180-4 | A | A | A | Length extension if misused | A | **Recommended** |
| SHA-3 / SHAKE | FIPS 202 / SP 800-185 | A | A | A | Domain separation | A | **Recommended** where XOF or diversity is useful |
| BLAKE2 / BLAKE3 | RFC 7693 / spec | A | A | A | Less NIST alignment | B | Optional; not needed for v1 |
| SHA-1 / MD5 | FIPS 180-4 (legacy) | D | A | A | Collisions | D | **Forbidden** for new security functionality |
| Ascon | SP 800-232 | A | B | A on constrained devices | Newer deployment | C | Research for embedded; not desktop v1 |

## Key derivation and passwords

| Direction | Standard | PQ | Assurance | Perf. | Oper. risk | Fit | Verdict |
|---|---|---|---|---|---|---|---|
| HKDF-SHA-256/512 | RFC 5869 / SP 800-56C | A | A | A | Missing domain separation | A | **Recommended** key schedule |
| HMAC-SHA-256/512 | RFC 2104 | A | A | A | Key management | A | **Recommended** |
| Argon2id | RFC 9106 | A | A | B (intentionally slow) | Parameter calibration; DoS | A | **Recommended** password KDF |
| scrypt | RFC 7914 (not reviewed in depth) | A | A | B | Memory limits | B | Acceptable alternative |
| PBKDF2 | RFC 8018 | A | A | C (GPU-friendly) | Weak against GPUs | C | Only for compatibility |
| bcrypt | — | A | A | B | 72-byte limit; not memory-hard | C | Legacy only |
| Raw hash as KDF | — | D | — | A | Trivially wrong | D | **Forbidden** |

## Public-key encryption and key establishment

| Direction | Standard | PQ | Assurance | Key/ct size | Oper. risk | Fit | Verdict |
|---|---|---|---|---|---|---|---|
| X25519 | RFC 7748 | D (quantum) | A | A | Low-order points; all-zero output | A | **Required** classical component of hybrid |
| ECDH P-256 | SP 800-56A | D (quantum) | A | A | Validation; side channels | B | Acceptable classical alternative |
| RSA-OAEP | RFC 8017 | D (quantum) | A | C | Padding oracles; large keys | C | Legacy only |
| ML-KEM-768 | FIPS 203 | A | B | B (larger than ECC) | Decapsulation timing; implementation bugs | A | **Recommended** PQ KEM |
| ML-KEM-1024 | FIPS 203 | A | B | C | As above; larger | B | Higher-margin option |
| Hybrid X25519 + ML-KEM-768 | SP 800-227 / X-Wing / RFC 9954 | A | B | B | Combiner specification; transcript binding | A | **Recommended** target |
| Classic McEliece | NIST submission | A | B | D (very large public key) | Key storage; constant-time decoding | C | Research / long-term archive niche |
| HQC | NIST selection 2025 | A | C | B | Newer analysis; standard not final | C | Research; monitor standardization |

## Signatures and authentication

| Direction | Standard | PQ | Assurance | Sig size | Oper. risk | Fit | Verdict |
|---|---|---|---|---|---|---|---|
| Ed25519 | RFC 8032 | D (quantum) | A | A | Implementation pitfalls | A | **Recommended** classical signature |
| ECDSA P-256 | FIPS 186-5 | D (quantum) | A | A | Nonce reuse is catastrophic | B | Only with RFC 6979-style deterministic nonces |
| RSA-PSS | RFC 8017 | D (quantum) | A | C | Key size; padding | C | Legacy |
| ML-DSA-65 | FIPS 204 | A | B | B | Newer deployment; implementation care | A | **Recommended** PQ signature |
| SLH-DSA | FIPS 205 | A | A (hash-only) | D (large) | Slow signing; large signatures | B | Good for firmware/release signing |
| LMS / XMSS | SP 800-208 | A | B | B | **State reuse is catastrophic** | C | Only with solved state management |
| FN-DSA (Falcon) | FIPS 206 (draft) | A | C | A | Not final; floating-point implementation risk | C | Wait for the standard |

## Research directions

| Direction | Maturity | PQ | Research value | Production fit now | Verdict |
|---|---|---|---|---|---|
| Lattice KEM/signatures (ML-KEM, ML-DSA) | A | A | High | A | **Adopt via standards** |
| Code-based (Classic McEliece, HQC) | B | A | High | C | Research diversification |
| Hash-based signatures (SLH-DSA) | A | A | Medium | B (niche) | Adopt for niche signing |
| Stateful hash-based (LMS/XMSS) | A | A | Medium | C | Avoid without state discipline |
| Hybrid combiners | B | A | High | A | **Adopt with a written argument** |
| Formal verification (HACL*, Jasmin, F*) | B | — | High | B | Use verified components; verify the combiner and parser |
| Nonlinear/AO hashes (Poseidon, MiMC) | C | — | Medium | D | **Do not use** in the file path |
| Custom cipher / novel mode | — | — | Low (for this project) | D | **Forbidden** |

## What the matrix does not capture

- **Implementation quality.** A "A" algorithm can be broken by a "D" implementation.
  The matrix rates the direction, not a specific crate.
- **Certification.** No row implies FIPS 140-3 validation, Common Criteria, or any
  other certification.
- **Performance numbers.** Ratings are qualitative; benchmark on target hardware
  before committing to parameters.
- **Quantum timeline.** PQ ratings describe resistance, not urgency.
- **Protocol composition.** A row can be sound and still be misused in a protocol.
  See Section 18 of [`REPORT.md`](REPORT.md).

## Reading the verdicts

"Recommended" means: this is the direction AegisCrypt should take into Phase 2/3
review, with the caveats in the report. It does not mean the code exists, has been
audited, or is safe to ship. Every adoption still needs an ADR, test vectors, and a
security review.
