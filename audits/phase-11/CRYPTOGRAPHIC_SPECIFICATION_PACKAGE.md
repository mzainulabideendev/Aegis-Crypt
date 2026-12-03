# Cryptographic Specification Package

- **Status:** Package index and audit summary. Canonical specifications remain
  authoritative; nothing here is independently reviewed or approved.
- **Snapshot:** `b96930b` plus uncommitted Phase 11 artifacts
- **Related:** [`../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md),
  [`../../docs/PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md`](../../docs/PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md),
  [`../../specifications/KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md),
  [`../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md)

> This package describes what the code intends to do. It does not assert that the
> construction is sound. Every original construction below requires independent
> cryptographic review before production use.

## 1. Canonical documents

| Topic | Document |
|---|---|
| Layered architecture and selected algorithms | [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) |
| Security objectives and non-goals | [`SECURITY_OBJECTIVES.md`](../../specifications/SECURITY_OBJECTIVES.md) |
| Assets, adversaries, assumptions, boundaries | [`THREAT_MODEL.md`](../../specifications/THREAT_MODEL.md) |
| Production vs experimental separation | [`PRODUCTION_VS_EXPERIMENTAL.md`](../../specifications/PRODUCTION_VS_EXPERIMENTAL.md) |
| Key management and hybrid combiner | [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) |
| File container v1 | [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md) |
| Messaging and streaming | [`SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md) |
| Primitive backend decisions | [`ADR-0010`](../../docs/adr/ADR-0010-primitive-backends.md) |
| Messaging decision | [`ADR-0012`](../../docs/adr/ADR-0012-secure-messaging.md) |

## 2. Primitive inventory

| Purpose | Algorithm | Parameters | Provider | Standard | Status |
|---|---|---|---|---|---|
| AEAD (default) | XChaCha20-Poly1305 | 256-bit key, 192-bit nonce, 128-bit tag | `chacha20poly1305 = 0.10.1` | CFRG draft | Implemented; managed nonces are counter-based |
| AEAD (alternative) | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag | `aes-gcm = 0.10.3` | NIST SP 800-38D | Implemented; counter nonce; 2^32 messages/key cap |
| Password KDF | Argon2id v=19 | Default m=64 MiB, t=3, p=1, 16-byte salt, 32-byte output | `argon2 = 0.5.0` | RFC 9106 | Implemented; bounded parameters |
| Key derivation | HKDF-SHA-256 / SHA-512 | Versioned, purpose-separated labels | `hkdf = 0.12.4` | RFC 5869 | Implemented |
| Hash | SHA-256 / SHA-512 / SHA-3 | Standard | `sha2 = 0.10.8`, `sha3 = 0.10.8` | FIPS 180-4 / 202 | Implemented |
| MAC | HMAC-SHA-256/512 | Standard | `hmac = 0.12.1` | RFC 2104 | Implemented; key commitment uses HMAC |
| Classical KEM | X25519 | Ephemeral/static as specified | `x25519-dalek = 2.0.1` | RFC 7748 | Implemented |
| Post-quantum KEM | ML-KEM-768 | FIPS 203 parameter set | `ml-kem = 0.2.3` | FIPS 203 | Implemented; pre-1.0 provider |
| Hybrid KEM | X25519 + ML-KEM-768 + HKDF-SHA-256 | AegisCrypt combiner | Local composition | Components standardized; **composition is not** | Implemented; **unreviewed** |
| Optional signature | ML-DSA-65 | FIPS 204, opt-in feature | `ml-dsa = 0.1.2` | FIPS 204 | Optional, default off; **not production-approved** |
| Hash-based signature | SLH-DSA-SHA2-128s | FIPS 205 | No provider | FIPS 205 | Unavailable; no fallback |
| CSPRNG | OS random | `getrandom = 0.2.12` | OS | OS contract | Implemented; failure aborts |

Dependency pins are exact. Pinning is not an audit, and the ML-KEM/ML-DSA crates
are pre-1.0.

## 3. Original constructions requiring review

### C1 — Hybrid shared-secret combiner

For recipient keys `(pk_mlkem, pk_x25519)`:

```
(ct_mlkem, ss_mlkem) = ML-KEM-768.Encaps(pk_mlkem)
(eph_sk, eph_pk)     = X25519.Generate()
ss_x25519            = X25519(eph_sk, pk_x25519)
ciphertext           = ct_mlkem || eph_pk_x25519
ikm                  = ss_mlkem || ss_x25519
transcript_hash      = SHA-256(ciphertext)
info                 = "aegis/v1/kem/" || algorithm_id || len_be32(context) || context
shared_secret        = HKDF-SHA-256(salt=transcript_hash, ikm=ikm, info=info, len=32)
```

- Canonical: [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) §5.2.
- Review questions: component-wise security, transcript binding, implicit
  rejection, context separation, and whether the composition is a sound KEM
  combiner.
- Status: **not standardized, not independently analyzed, not production-approved.**

### C2 — Managed AEAD context and nonce

- AAD binds format version, purpose, canonical algorithm ID, object ID, and
  length-prefixed metadata.
- Nonce is a per-key monotonic big-endian counter in the final eight nonce bytes;
  encryption refuses to exceed `MAX_MESSAGES_PER_KEY` (2^32).
- Review questions: AAD ambiguity, counter rollback/reuse under storage restore,
  concurrent reservation, and cross-algorithm confusion.
- Canonical: [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) §6.

### C3 — File container v1

- Header authentication, AEAD key wrap, key commitment, record indexing, final
  manifest, and authenticated path/metadata.
- Review questions: commitment soundness, splicing, truncation, manifest binding,
  and wrap context separation.
- Canonical: [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md).

### C4 — Noise application profile

- `Noise_XX_25519_ChaChaPoly_SHA256` / `XXpsk0`, AegisCrypt prologue, outer and
  inner framing, sequence/order checks, expiry, per-direction rotation, and stream
  chunks.
- Review questions: transcript binding, framing ambiguity, replay/reorder,
  rotation and epoch handling, and stream truncation.
- Canonical: [`SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md).

### C5 — Key-management envelopes and recovery

- Password envelope, recipient envelope, backup container, device-sealed export,
  and lifecycle status.
- Review questions: canonical parsing, binding to identifiers, rollback, restore
  and nonce-state handling, and platform protector assumptions.
- Canonical: [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md).

## 4. Key hierarchy

```
Password ──Argon2id(salt)──► KEK_password ─┐
                                            ├─► unwrap DEK / backup data key
Recipient keys ──hybrid KEM──► KEK_recipient ┘

DEK (per container)
  ├─ HKDF("aegis/v1/...") ─► AEAD key
  ├─ HKDF(...)            ─► metadata/auth key
  └─ nonce = counter in final 8 bytes
```

Rules: one fresh DEK per container; KEKs only wrap; every label is versioned and
purpose-separated; no escrow or recovery backdoor; rotation rewraps without
re-encrypting bulk data when the DEK is unchanged.

## 5. Threat-model and assumption dependencies

The guarantees depend on the assumptions in
[`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md): AEAD and KDF security,
ML-KEM security, OS CSPRNG, hash/MAC security, hybrid-combiner soundness,
implementation correctness, endpoint integrity, user password strength, and build
integrity. If any assumption fails, the corresponding guarantee is void.

## 6. Known gaps in this package

- No independent analysis of C1–C5.
- No cross-implementation interoperability for the hybrid combiner or v1 format.
- No ML-DSA external KAT in this workspace.
- No proof of constant-time behavior across compilers/CPUs.
- No completed fuzzing campaign or dynamic memory-safety run.
- No reviewer has confirmed that these descriptions match the code.
