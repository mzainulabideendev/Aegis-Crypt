# Security Assumptions

- **Status:** Consolidated for audit. Assumptions are **not** verified guarantees.
- **Related:** [`../../specifications/THREAT_MODEL.md`](../../specifications/THREAT_MODEL.md) §6,
  [`../../specifications/SECURITY_OBJECTIVES.md`](../../specifications/SECURITY_OBJECTIVES.md),
  [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md)

> If an assumption below fails, the associated security objective is void. This
> document records what must be true; it does not prove that it is true.

## 1. Cryptographic assumptions

| ID | Assumption | Consequence if false | Current evidence |
|---|---|---|---|
| A-CRYPTO-1 | XChaCha20-Poly1305 and AES-256-GCM are IND-CCA2 secure with unique nonces and independent keys | Confidentiality/integrity of files, streams, messages, and wraps fail | Relies on RustCrypto; no independent review in this project |
| A-CRYPTO-2 | HKDF-SHA-256/512 is a secure PRF/KDF under standard assumptions | Domain separation and key derivation may fail | RFC 5869 vector passes; no proof |
| A-CRYPTO-3 | Argon2id is memory-hard and the selected bounds are appropriate | Offline password guessing becomes cheaper | Parameter bounds tested; no cost benchmarking review |
| A-CRYPTO-4 | SHA-2/SHA-3 and HMAC meet standard collision/preimage/PRF security | Transcript, commitment, and fingerprint binding weaken | Public vectors pass; no independent analysis |
| A-CRYPTO-5 | ML-KEM-768 meets FIPS 203 security claims under its model | Hybrid post-quantum confidentiality fails | NIST ACVP vector passes; provider is pre-1.0 and unreviewed |
| A-CRYPTO-6 | X25519 meets RFC 7748 security claims | Hybrid classical component fails | RFC 7748 vector passes; no independent analysis |
| A-CRYPTO-7 | The X25519 + ML-KEM-768 HKDF combiner is at least as strong as its strongest component and its transcript binding is sound | The hybrid claim is false; a component compromise may break the KEK | **No independent analysis; not established** |
| A-CRYPTO-8 | Managed AEAD AAD encoding is unambiguous across version, purpose, algorithm, object, and metadata | Cross-context substitution or confusion | Tests cover many substitutions; no formal proof |
| A-CRYPTO-9 | Counter nonces are never reused under a key, including after restore, rollback, or concurrent reservation | Catastrophic AEAD failure | Tests cover monotonicity and concurrency; storage atomicity is a deployment obligation |
| A-CRYPTO-10 | The v1 key-commitment construction prevents ciphertext/key ambiguity | A ciphertext could authenticate under two keys | Implemented and tested; no independent analysis |
| A-CRYPTO-11 | ML-DSA-65, if enabled, meets FIPS 204 and its provider is correct | Signature forgery or impersonation | Optional, default off; no external KAT; **not production-approved** |
| A-CRYPTO-12 | SLH-DSA is not available rather than silently substituted | Callers might believe a hash-based signature exists | Identifier recognized, provider unavailable; no fallback |

## 2. Randomness and secret-handling assumptions

| ID | Assumption | Consequence if false | Current evidence |
|---|---|---|---|
| A-RNG-1 | The OS CSPRNG is indistinguishable from random and does not fail silently | Keys, salts, nonces, and IDs may be predictable | `getrandom` used; failure propagates; no RNG fault-injection test |
| A-SEC-1 | Secrets are zeroized on drop and not copied unnecessarily | Memory disclosure window grows | `zeroize` used; no dynamic memory inspection |
| A-SEC-2 | Secrets do not appear in logs, errors, panics, or `Debug` | Credential/key leakage | Source review and targeted tests; no exhaustive audit |
| A-SEC-3 | Compiler optimizations do not introduce secret-dependent branches or remove zeroization | Side-channel or memory residue | **Not verified**; timing harness is coarse and debug-only |
| A-SEC-4 | Hardware/backend dispatch (AES-NI, SIMD, fallback) is constant-time for secrets | Cache/timing leakage | **Not verified**; no per-path analysis |
| A-SEC-5 | Temporary plaintext files are protected by OS permissions and directory ACLs | Local disclosure | Design documented; platform behavior not fully tested |

## 3. Platform and storage assumptions

| ID | Assumption | Consequence if false | Current evidence |
|---|---|---|---|
| A-PLAT-1 | Windows DPAPI current-user scope protects sealed records from other users/machines | Private keys exposed at rest | Implemented and tested on Windows |
| A-PLAT-2 | Apple Keychain / Linux Secret Service / Android Keystore provide the claimed protection | Private keys exposed or unavailable | Implemented to contracts; not exercised on this host |
| A-PLAT-3 | No plaintext fallback is used when a protector is unavailable | Keys silently stored unprotected | Fail-closed code path; tested for missing protector |
| A-PLAT-4 | The caller uses a directory not writable by hostile principals | Path replacement, symlink, or output tampering | Documented; not enforced by the library |
| A-PLAT-5 | The caller supplies trustworthy time for expiry/rotation | Expired sessions/keys accepted or valid ones rejected | Injected `Clock`; caller responsibility |
| A-PLAT-6 | Counter reservation is atomic and rollback-resistant in the backing store | Nonce reuse after restore/rollback | **Deployment obligation; no production store included** |
| A-PLAT-7 | Filesystems used for atomic publication support the required link/rename semantics | Partial output or publication failure | Explicit failure if unsupported; not tested on all filesystems |

## 4. Protocol and operational assumptions

| ID | Assumption | Consequence if false | Current evidence |
|---|---|---|---|
| A-PROTO-1 | Handshake peers share the correct out-of-band identity or PSK | Impersonation or unauthenticated session | Pinned/PSK tests pass; caller responsibility |
| A-PROTO-2 | The transport is reliable and ordered | Lost/reordered frames cause failure or require a new handshake | Explicit design; not a lossy-media protocol |
| A-PROTO-3 | Callers configure compatible session and rekey limits | Premature close or policy mismatch | Limits are local; documented |
| A-PROTO-4 | A relay/server is trusted for availability and metadata handling | Denial of service or metadata exposure | Out of protocol scope |
| A-PROTO-5 | Stream resume state is trustworthy application state | Resumed prefix may be inconsistent | Documented as not a delivery proof |
| A-PROTO-6 | Wall-clock skew is bounded where age checks are enabled | Stale messages accepted or fresh ones rejected | Configurable; depends on caller time |

## 5. Build and supply-chain assumptions

| ID | Assumption | Consequence if false | Current evidence |
|---|---|---|---|
| A-BUILD-1 | The lockfile and exact pins identify the reviewed dependency versions | Unreviewed code ships | `Cargo.lock` committed; SBOM generated |
| A-BUILD-2 | CI builds from the tagged commit with the declared toolchain | Artifact differs from reviewed source | CI defined; no signed provenance yet |
| A-BUILD-3 | Reproducible builds can be independently verified | Review of source may not match binary | **Not yet verified** |
| A-BUILD-4 | Dependencies are free of known critical vulnerabilities at release time | Known compromise ships | `cargo-audit`/`cargo-deny` configured; not run on preparation host |
| A-BUILD-5 | Reviewers and maintainers act with integrity and least privilege | Backdoor or unreviewed change ships | Process only; protected branches/signing not fully evidenced |

## 6. Threats explicitly not assumed away

The model does **not** assume:

- that the endpoint is uncompromised (T4 is partially out of scope);
- that users choose strong passwords;
- that metadata is hidden beyond what the format states;
- that secure deletion is physical;
- that a relay is honest beyond availability;
- that experimental research is safe because it compiles or passes tests;
- that any internal test pass is an audit.

## 7. Assumptions requiring independent review

The following are the highest-priority assumptions for reviewers:

1. A-CRYPTO-7 — hybrid combiner soundness.
2. A-CRYPTO-8 / A-CRYPTO-9 — AAD and counter-nonce soundness.
3. A-CRYPTO-10 — key commitment.
4. A-SEC-3 / A-SEC-4 — constant-time behavior across compiler and hardware paths.
5. A-PLAT-6 — atomic, rollback-resistant nonce reservation.
6. A-BUILD-3 — reproducible builds.

None of these is established by the current package.
