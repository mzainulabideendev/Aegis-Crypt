# Threat Model

- **Status:** Phase 0 baseline, version 1.0
- **Date:** 2026-12-01
- **Applies to:** the AegisCrypt platform as described in `docs/ROADMAP.md`
- **Review cadence:** every phase gate and at least every 6 months

This document defines what AegisCrypt protects, from whom, under which
assumptions, and what it explicitly does not protect. It is a design constraint,
not a marketing document. If an implementation claim conflicts with this threat
model, the threat model wins and the claim must be corrected.

## 1. Method

The model follows a lightweight asset–adversary–boundary approach informed by
STRIDE and attack-tree thinking:

1. Enumerate protected assets.
2. Enumerate adversaries and their capabilities.
3. Draw trust boundaries and the data flows that cross them.
4. State assumptions that must hold for the guarantees.
5. List out-of-scope threats and residual limitations.
6. Map threats to mitigations and to the tests that will verify them.

## 2. Protected assets

| ID | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Plaintext file and folder contents | The primary secret users entrust to the product | User device, memory |
| A2 | Plaintext message and stream contents | Confidential communication | Device, transport |
| A3 | Data-encryption keys (DEKs) | Compromise breaks A1/A2 confidentiality | Memory; wrapped in container; OS key store |
| A4 | Key-encryption keys and master keys | Compromise breaks all wrapped DEKs | OS key store, memory |
| A5 | Passwords and passphrases | Derive keys; often reused elsewhere | User input, memory |
| A6 | Private keys (signature, KEM) | Identity and decryption capability | OS key store, memory |
| A7 | Recovered plaintext during decryption | Exposure equals a confidentiality breach | Memory, temp files |
| A8 | Metadata (file name, size, timestamps, recipients) | Can reveal sensitive facts even without content | Container header, filesystem, logs |
| A9 | Integrity and authenticity of ciphertext | Prevents silent modification and forgery | Container |
| A10 | Availability of user data | Lost keys or corrupted containers mean data loss | Container, backups |
| A11 | Build and release integrity | A compromised build defeats all crypto | Source, CI, artifacts |
| A12 | User trust and accurate documentation | Overclaiming causes unsafe use | Docs, releases |

## 3. Adversaries

Capabilities are cumulative unless stated. "Computational" means bounded by the
assumptions in §6.

### T1 — Opportunistic attacker

- **Capabilities:** obtains a lost or stolen device, a copied container, a backup,
  or a file from cloud storage; may be a thief, a snooping cloud provider, or
  malware with limited access.
- **Goals:** read plaintext, recover keys, tamper with data.
- **Assumed:** does not control the running OS at the time of decryption and does
  not know the password.
- **Relevant assets:** A1, A2, A3, A5, A8, A9.

### T2 — Targeted external attacker

- **Capabilities:** can observe and modify ciphertext in transit or at rest; can
  supply crafted containers, malformed headers, truncated files, or chosen inputs;
  can run offline guessing at scale; may exploit implementation bugs.
- **Goals:** decrypt, forge, downgrade, cause undetected corruption, or extract
  keys through implementation flaws.
- **Assumed:** no endpoint compromise beyond the specific attack.
- **Relevant assets:** A1–A9.

### T3 — Malicious or curious recipient

- **Capabilities:** is an intended recipient of one message or file; knows their
  own key; may try to read other recipients' data, forge sender identity, or replay
  content.
- **Goals:** broaden access, impersonate, repudiate, or leak metadata.
- **Relevant assets:** A2, A3, A6, A8, A9.

### T4 — Compromised endpoint or supply chain

- **Capabilities:** malware, keylogger, debugger, or a tampered dependency/build
  runs with the user's privileges.
- **Goals:** steal plaintext or keys at use time.
- **Reality:** **cannot be fully defended against.** AegisCrypt reduces exposure
  (zeroization, minimal secret copies, no logging) but cannot guarantee secrecy on
  a compromised machine. T4 is partially out of scope; see §7.
- **Relevant assets:** all.

### T5 — Malicious or careless insider / contributor

- **Capabilities:** can submit code, change CI, approve pull requests, or add a
  dependency.
- **Goals:** insert a backdoor, weaken parameters, exfiltrate keys, or ship a
  vulnerable build.
- **Mitigations:** review requirements, protected branches, reproducible builds,
  dependency policy, signed releases, least-privilege CI.

### T6 — Future quantum adversary

- **Capabilities:** a cryptographically relevant quantum computer running Shor's
  algorithm against classical public-key cryptography.
- **Goals:** decrypt harvested traffic, forge signatures.
- **Assumed:** not available today; timeline unknown.
- **Mitigations:** hybrid post-quantum KEM and signatures using standardized
  (FIPS 203/204/205) algorithms, with classical algorithms retained in the hybrid
  combiner so security holds if either component holds.

### T7 — User error and operational failure

- **Capabilities:** weak passwords, lost keys, accidental deletion, misconfiguration,
  restoring the wrong backup.
- **Goals:** none; this is a failure mode rather than an attacker.
- **Mitigations:** clear UX warnings, Argon2id, documented recovery semantics,
  integrity checks, no silent success on partial data.

## 4. Trust boundaries

```
┌───────────────────────────── User device (trusted-ish) ─────────────────────────────┐
│                                                                                     │
│  ┌──────────────┐    plaintext    ┌──────────────────────────────┐                  │
│  │ Application  │ ──────────────► │  AegisCrypt core (Rust)      │                  │
│  │ / CLI / SDK  │ ◄────────────── │  format · crypto · keys      │                  │
│  └──────┬───────┘   ciphertext    └───────┬──────────────┬───────┘                  │
│         │                                 │              │                          │
│         │ OS key store (B2) ◄─────────────┘              │ CSPRNG (B3)              │
│         │                                                │                          │
└─────────┼────────────────────────────────────────────────┼──────────────────────────┘
          │                                                │
   ┌──────▼───────┐                                  ┌─────▼──────┐
   │  OS secure   │                                  │  OS random │
   │  storage     │                                  │  source    │
   └──────────────┘                                  └────────────┘

   Ciphertext leaves the device across B1: filesystem, cloud, network, removable media.
```

| Boundary | Crossing | Trust rule |
|---|---|---|
| B1 — untrusted channel | Container bytes at rest or in transit | Assume attacker can read, modify, replay, truncate, and reorder |
| B2 — OS key store | Key material persisted or retrieved | Trusted only as far as the OS protects it; per-platform guarantees differ |
| B3 — randomness | CSPRNG output | Trusted if the OS CSPRNG is sound; failure must be detected and fail closed |
| B4 — FFI | Native library ↔ SDK | Untrusted lengths/pointers; validate everything; no panic across ABI |
| B5 — process memory | Secrets in RAM | Partially trusted; zeroize, minimize copies, accept T4 limits |
| B6 — build/release | Source → artifact | Must be reviewable and reproducible; signed artifacts |

## 5. Threats and mitigations

| ID | Threat | Affected assets | Mitigation | Verification |
|---|---|---|---|---|
| TH1 | Ciphertext confidentiality broken | A1, A2 | AEAD with 256-bit keys; unique nonces; reviewed libraries | KATs, misuse tests, review |
| TH2 | Ciphertext modified undetected | A9 | Authenticate header and every chunk; verify before releasing plaintext | Tamper tests, fuzzing |
| TH3 | Truncation / chunk reordering / splicing | A9, A1 | Per-chunk indices, final-chunk marker, total-length binding, AAD over header | Negative tests, format review |
| TH4 | Downgrade to weaker algorithm | A1, A9 | Explicit versioned IDs; reject unknown; no silent fallback | Downgrade tests |
| TH5 | Nonce reuse under one key | A1 | Random 192-bit XChaCha nonces, or counter-based derivation with uniqueness proof; rekey limits | Analysis, tests, review |
| TH6 | Key confusion / cross-protocol reuse | A3, A9 | Domain-separated KDF labels per purpose and format | Vector tests |
| TH7 | Offline password guessing | A5, A1 | Argon2id with reviewed parameters; per-file salt; high cost | Benchmarks, parameter review |
| TH8 | Key or plaintext leak via logs/errors | A3, A5, A7 | `SecretBytes`, no-secret `Debug`, typed errors, log tests | Unit tests, review |
| TH9 | Memory disclosure of secrets | A3, A5, A7 | Zeroize on drop, minimize copies, no swapping guarantees | Review; acknowledged T4 limit |
| TH10 | Malformed input crashes or panics | availability, A7 | Bounds checks, no `unwrap` in libraries, fuzzing | Fuzz targets, Miri where feasible |
| TH11 | Path traversal / unsafe file overwrite | user files | Canonicalize, refuse to overwrite by default, atomic writes | Integration tests |
| TH12 | Recipient reads others' data | A2, A8 | Per-recipient wrapping; recipient list authenticated but optionally hidden | Tests, format review |
| TH13 | Signature forgery / impersonation | A9, A6 | ML-DSA-65 + classical hybrid; verify before trust | KATs, negative tests |
| TH14 | Harvest-now-decrypt-later | A1, A2 | Hybrid PQ KEM (ML-KEM-768 + X25519) | Interop and review |
| TH15 | Compromised dependency or build | all | Dependency policy, audits, lockfile, review, signed releases | CI, provenance |
| TH16 | Partial plaintext released on failure | A7 | Fail closed; verify chunk before writing; authenticate before use | Fault-injection tests |
| TH17 | Metadata leakage beyond stated design | A8 | Document exactly what is exposed; optional size padding in a later version | Spec review |
| TH18 | Private key theft from ordinary storage | A3, A6 | OS-native sealed storage only; no plaintext fallback; in-memory store is test-only | Platform tests, review |
| TH19 | Recovery of keys from a copied or stolen backup | A3, A6 | Backup data key wrapped by Argon2id password or hybrid recipient; AEAD payload | Negative tests, review |
| TH20 | Offline guessing of a backup password | A5, A3 | Argon2id with bounded, recorded parameters; per-backup salt | Benchmarks, parameter review |
| TH21 | Reuse of a revoked, expired, or superseded key | A3, A9 | Effective status checked at every use; fail closed; terminal states | Lifecycle tests |
| TH22 | Key substitution or rollback through import/restore | A3, A6, A9 | Identifier binding; refuse conflicting records; no silent overwrite | Restore tests, review |
| TH23 | Weak or absent platform key protection | A3, A4, A6 | Fail closed when no protector exists; document per-platform guarantees | Platform review |

### 5.1 Key management and backup threat model

Phase 6 adds a keyset to the assets already listed. Its specific threats:

- **At-rest theft of the key store.** An attacker who copies the sealed files
  without the user's OS profile or provider item cannot unseal them. On Windows
  this relies on DPAPI current-user scope; on Apple and Linux it relies on the
  Keychain or Secret Service. An attacker running as the live user, or with the
  live user token, can call the protector and is out of scope here.
- **Backup theft.** A backup without the password or a recipient private key
  reveals only its identifier and approximate size. A weak password remains
  guessable offline despite Argon2id.
- **Backup tampering.** The payload AEAD, the identifier binding, and canonical
  parsing make modified, truncated, reordered, or spliced backups fail before
  plaintext is released.
- **Backup rollback.** A backup preserves identifiers, versions, and statuses,
  and recovery refuses to overwrite a different record with the same identifier.
  It does **not** prove freshness: a store that can be rolled back can present
  an older file. Rollback-resistant storage is the caller's responsibility.
- **Cross-device restore.** Password and recipient backups are portable by
  design; anyone holding the secret can restore them onto another device.
  Device-sealed private exports are bound to the originating device and are not
  a cross-device recovery mechanism.
- **Recovered-key nonce state.** Recovery restores key material but not live
  nonce counters. A store that derives nonces from a counter must re-provision a
  recovered key before encrypting with it.
- **Secure deletion.** Deletion is best effort. Flash wear levelling, snapshots,
  copy-on-write filesystems, and backups can retain old bytes; physical erasure
  is not claimed.

See [`KEY_MANAGEMENT.md`](KEY_MANAGEMENT.md) for the container layouts and the
full recovery semantics.

## 6. Cryptographic assumptions

The guarantees hold only if all of the following are true:

1. **AEAD security.** AES-256-GCM and XChaCha20-Poly1305 are IND-CCA2 secure when
   used with unique nonces and independent keys.
2. **KDF security.** HKDF-SHA-256/512 behaves as a pseudorandom function under
   standard assumptions; Argon2id provides memory-hard password stretching.
3. **Post-quantum assumptions.** ML-KEM-768, ML-DSA-65, and SLH-DSA-SHA2-128s meet
   the security levels claimed by FIPS 203/204/205 under their stated models.
4. **Randomness.** The OS CSPRNG is indistinguishable from random and does not
   fail silently; failures are detected.
5. **Hash and MAC security.** SHA-2/SHA-3 family collision and preimage resistance
   at their standard levels.
6. **Hybrid combiner.** The hybrid KEM/shared-secret combiner is at least as strong
   as its strongest component when at least one component is secure.
7. **Implementation correctness.** The reviewed libraries are correct, and
   AegisCrypt's composition does not undermine them.
8. **Endpoint integrity.** The device is not compromised at the moment secrets are
   used, except as explicitly modeled in T4's residual risk.
9. **User behavior.** Users choose passwords with sufficient entropy where the
   threat requires it, and protect their devices and keys.
10. **Build integrity.** Released binaries correspond to reviewed source.

If any assumption fails, the associated guarantee is void. This is normal for
cryptography and is why the assumptions are listed rather than implied.

## 7. Out-of-scope threats

AegisCrypt does **not** claim to protect against:

- A compromised OS, kernel, hypervisor, firmware, or hardware implant (T4), beyond
  reducing secret lifetime and copies.
- Keyloggers, screen capture, memory scraping by privileged malware, or cold-boot
  attacks.
- A user who discloses keys or plaintext, or who is coerced.
- Traffic analysis and metadata leakage beyond what the format specification
  explicitly says is hidden.
- Denial of service through resource exhaustion when no confidentiality or
  integrity boundary is crossed.
- Physical attacks on hardware (power analysis, fault injection) against the
  device running the software.
- Supply-chain compromise that also compromises the build environment and signing
  keys; mitigations reduce but do not eliminate this.
- Legal or regulatory compulsion to disclose keys.
- Data remanence on storage media after deletion; secure erasure is delegated to
  the OS and is not guaranteed on SSDs.
- Security of third-party applications and SDKs not maintained here.
- Correctness of the user's backups. Encryption is not a backup strategy.

## 8. Residual limitations

Even with every mitigation implemented:

- **Metadata is partly visible.** Container size, approximate plaintext size,
  creation time if stored, and the fact that a file is an AegisCrypt container are
  observable unless padding and metadata hiding are used.
- **Password strength is the user's responsibility.** Argon2id raises the cost of
  guessing; it cannot create entropy.
- **Compromise at use time is fatal.** If malware reads plaintext from memory, no
  file-format design can prevent disclosure.
- **Zeroization is best effort.** Compilers, swapping, and copy-on-write can leave
  traces; a compromised OS can observe memory.
- **Key loss means data loss.** Recovery mechanisms, when added, must be explicit
  and are not a substitute for backups.
- **New cryptography is not trusted.** Research constructions have no guarantees
  until independently reviewed and promoted.
- **No audit yet.** Until an independent audit occurs, all guarantees are design
  intentions, not verified facts.
- **Key-manager protection is platform-dependent.** DPAPI, Keychain, Secret
  Service, and Android Keystore differ in strength and availability. The crate
  fails closed when no protector exists, but it cannot improve the platform's
  guarantees.
- **The hybrid combiner is custom.** The X25519 + ML-KEM-768 composition in
  `aegis-kem` is AegisCrypt-specific and has not been independently analyzed.

### 8.1 Messaging and streaming

The Phase 7 messaging profile reuses the reviewed Noise `XX` handshake but adds
AegisCrypt-specific framing, metadata, rotation, and streaming semantics. The
following limitations are explicit:

- **Traffic analysis is out of scope.** Message sizes, timing, session lifetime,
  and the fact that two identities communicate remain observable to a network
  observer even though message content and metadata fields are encrypted.
- **Identity verification is caller-driven.** A pinned key must come from an
  out-of-band channel. Unverified mode performs no authentication, and
  fingerprints are comparison aids, not certificates.
- **Relay and server trust.** A relay can deny service and observe connection
  metadata. It cannot decrypt message content without the session keys, but it is
  trusted for availability and metadata handling.
- **No post-quantum messaging.** The handshake is X25519 only and does not use
  the unproven hybrid combiner.
- **Reliable delivery is assumed.** A lost or reordered frame fails
  authentication and requires a new handshake; streaming resume re-establishes
  trust separately and does not attest to bytes received earlier.
- **Endpoint compromise is fatal.** Malware that reads process memory or the OS
  obtains plaintext and session keys.
- **The application profile is unreviewed.** The Noise handshake is established,
  but the framing, rotation schedule, and stream chunk format are AegisCrypt
  designs awaiting independent review.


## 9. Threat-model maintenance

- Update this document at every phase gate and whenever a format, algorithm, or
  trust boundary changes.
- Each new feature must state which threats it addresses and which it does not.
- A vulnerability report that identifies an unmodeled threat requires a threat-model
  update as part of the fix.
- The security objectives in `specifications/SECURITY_OBJECTIVES.md` must remain
  traceable to threats listed here.
