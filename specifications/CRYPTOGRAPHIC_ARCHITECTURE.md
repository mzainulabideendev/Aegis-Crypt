# Cryptographic Architecture

- **Status:** Phase 0 design baseline, version 1.0
- **Date:** 2026-12-01
- **Implementation status:** design only; primitives are not implemented
- **Related:** [`THREAT_MODEL.md`](THREAT_MODEL.md), [`SECURITY_OBJECTIVES.md`](SECURITY_OBJECTIVES.md), [`FILE_FORMAT_REQUIREMENTS.md`](FILE_FORMAT_REQUIREMENTS.md)

This document describes the intended architecture of the AegisCrypt production
platform. It is a design contract, not a description of working cryptography.
Where an algorithm is named, it is a choice to be wired in from a reviewed library
in a later phase, not an implementation that exists today.

## 1. Principles

1. **Composition, not invention.** AegisCrypt composes standardized primitives; it
   does not design primitives.
2. **One core, many surfaces.** All cryptography lives in the Rust workspace; SDKs
   and applications are thin adapters.
3. **Fail closed.** Any failed check aborts the operation without output.
4. **Explicit versioning.** Algorithms, parameters, and formats are identified and
   versioned on the wire.
5. **Least secret exposure.** Secrets have one representation, are zeroized, and
   never cross into logs or error strings.
6. **Defense in depth.** Unique nonces, key separation, authenticated metadata,
   key commitment, and hybrid post-quantum algorithms are layered rather than
   relied on individually.
7. **Auditability.** Every production primitive maps to a reviewed library and a
   test vector.

## 2. Layered design

```
┌────────────────────────────────────────────────────────────────────┐
│ Applications: desktop, mobile, CLI                                 │
├────────────────────────────────────────────────────────────────────┤
│ SDKs: .NET, Python, Kotlin, Swift, C++  ── via C ABI ──┐            │
├───────────────────────────────────────────────────────┼────────────┤
│ aegis-ffi: stable C ABI, ownership, error codes       │            │
├───────────────────────────────────────────────────────┴────────────┤
│ High-level operations                                              │
│   aegis-file · aegis-stream · aegis-message                        │
├────────────────────────────────────────────────────────────────────┤
│ Format & key lifecycle                                             │
│   aegis-format (containers) · aegis-keymanager (OS stores)         │
├────────────────────────────────────────────────────────────────────┤
│ Key establishment & derivation                                     │
│   aegis-kem (hybrid KEM) · aegis-kdf (HKDF, Argon2id)              │
├────────────────────────────────────────────────────────────────────┤
│ aegis-primitives: AEAD, hash, KEM, signature (reviewed libraries)  │
├────────────────────────────────────────────────────────────────────┤
│ aegis-core: identifiers, versions, errors, secret types            │
└────────────────────────────────────────────────────────────────────┘
```

Dependencies point downward only. A lower layer never calls a higher one, and no
production layer imports from `research/`.

### Crate responsibilities

| Crate | Responsibility | Must not do |
|---|---|---|
| `aegis-core` | IDs, versions, errors, secret buffers, metadata | Implement primitives |
| `aegis-primitives` | Wrap reviewed AEAD, hash, KEM, signature libraries behind narrow APIs | Invent algorithms |
| `aegis-kdf` | HKDF domain separation; Argon2id password stretching | Store keys |
| `aegis-kem` | Hybrid KEM combiner; encapsulation/decapsulation policy | Bulk encryption |
| `aegis-keymanager` | OS key store, key lifecycle, rotation, backup | Expose raw keys unnecessarily |
| `aegis-format` | Container encode/decode, header authentication, versioning | Decide policy for callers |
| `aegis-file` | File/folder encryption, atomic writes, path safety | Reimplement format |
| `aegis-stream` | Chunked streaming encryption and random access | Buffer entire files by default |
| `aegis-message` | Message framing and recipient handling | Define a new transport protocol |
| `aegis-ffi` | C ABI, error mapping, panic containment | Contain crypto logic |

## 3. Approved production algorithms

All are subject to dependency review before use. None is implemented in Phase 0.

| Purpose | Algorithm | Parameters | Backing library (intended) | Standard |
|---|---|---|---|---|
| AEAD (primary) | XChaCha20-Poly1305 | 256-bit key, 192-bit nonce, 128-bit tag | `chacha20poly1305` (RustCrypto) | RFC draft-irtf-cfrg-xchacha |
| AEAD (alternative) | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag, unique derivation | `aes-gcm` (RustCrypto) | NIST SP 800-38D |
| Password KDF | Argon2id | m=64 MiB, t=3, p=1 (tunable upward), 16+ byte salt | `argon2` (RustCrypto) | RFC 9106 |
| Key derivation | HKDF-SHA-256 / SHA-512 | Domain-separated labels, 32/64-byte outputs | `hkdf` (RustCrypto) | RFC 5869 |
| Hash | SHA-256 / SHA-512 / SHA-3 | Standard | `sha2`, `sha3` (RustCrypto) | FIPS 180-4 / 202 |
| Classical KEM | X25519 | Ephemeral, hashed into hybrid combiner | `x25519-dalek` (reviewed) | RFC 7748 |
| Post-quantum KEM | ML-KEM-768 | FIPS 203 parameters | `ml-kem` / PQClean-derived | FIPS 203 |
| Classical signature | Ed25519 | Where a classical component is required | `ed25519-dalek` | RFC 8032 |
| Post-quantum signature | ML-DSA-65 | FIPS 204 parameters | `ml-dsa` / PQClean-derived | FIPS 204 |
| Hash-based signature | SLH-DSA-SHA2-128s | Stateless, conservative option | `slh-dsa` | FIPS 205 |
| CSPRNG | OS CSPRNG | `getrandom` | `getrandom` | OS |

### Why XChaCha20-Poly1305 is the default AEAD

- 192-bit nonces make random nonce generation safe without per-key counters.
- Constant-time software implementations are widely available.
- AES-GCM remains supported for platforms with hardware AES and for
  interoperability, using a nonce construction that cannot collide.

### Why hybrid post-quantum

Harvest-now-decrypt-later means today's ciphertext may be attacked later. A hybrid
combiner (X25519 + ML-KEM-768) keeps confidentiality if **either** component
remains secure. Classical-only and PQ-only modes may exist for testing or specific
compatibility needs, but hybrid is the default for recipient encryption.

## 4. Key hierarchy

```
User password ──Argon2id(salt)──► KEK_password ─┐
                                                 ├─► unwraps DEK (wrapped in header)
Recipient key pair ──hybrid KEM──► KEK_recipient ┘
                                                 │
DEK (per file or per stream) ◄───────────────────┘
   │
   ├─► HKDF("aegis/v1/enc") ─► AEAD key
   ├─► HKDF("aegis/v1/mac") ─► metadata MAC key (if separate)
   └─► HKDF("aegis/v1/nonce") ─► nonce derivation (AES-GCM mode)
```

Rules:

- **DEK per container.** A random 256-bit DEK is generated for each file or stream.
  Reusing a DEK across files is forbidden.
- **KEK wraps DEK.** Password-derived and recipient-derived keys only wrap the DEK;
  they never encrypt bulk data directly.
- **Domain separation.** Every derived key uses a distinct, versioned HKDF label
  including the format version and purpose.
- **No key = no data.** There is no escrow or recovery backdoor. Recovery features,
  if added, are explicit and documented.
- **Rotation.** Wrapped keys can be re-wrapped without re-encrypting bulk data when
  the DEK is unchanged.

## 5. Encryption pipeline (recipient mode, v1 target)

1. Generate a random 256-bit DEK from the OS CSPRNG.
2. Generate an ephemeral X25519 key pair and an ML-KEM-768 encapsulation.
3. Combine the two shared secrets with a domain-separated HKDF combiner to obtain
   the recipient KEK.
4. Wrap the DEK for each recipient with an AEAD (or a KEM-based key wrap) using a
   unique wrapping nonce, binding recipient identity and format version as AAD.
5. Derive per-container AEAD and nonce keys from the DEK with HKDF labels.
6. Build the header: magic, version, algorithm IDs, KDF parameters, salts, nonces,
   recipient records.
7. Encrypt chunks with the AEAD, using per-chunk sequence numbers and the
   authenticated header as associated data.
8. Append an authenticated final record binding chunk count and total length.
9. Write atomically to the destination; never leave a partially valid container.

Password mode replaces steps 2–4 with Argon2id-derived KEK and a single wrapping
record.

## 6. Nonces and replay resistance

- **XChaCha20-Poly1305:** 192-bit random nonce per key; collision probability is
  negligible for the documented per-key message limits.
- **AES-256-GCM:** 96-bit nonce derived as a keyed function of a 64-bit counter
  under a per-container key, or a random 96-bit nonce only within a hard,
  documented message limit. The choice must be specified and tested; ad hoc random
  96-bit nonces are not acceptable at scale.
- **Chunk uniqueness:** every chunk's nonce or counter MUST be unique under its
  key, and the chunk index MUST be bound as AAD.
- **Replay:** containers are single-use objects; replay protection is the
  application's responsibility, documented explicitly.
- **Rekey limits:** documented message and byte limits per key; the implementation
  MUST refuse to exceed them rather than degrade security.

## 7. Failure behavior

- All errors are typed (`AegisError`) and contain no secrets.
- Authentication failure is terminal: no plaintext is released.
- Missing or unsupported algorithm/version is an error, never a fallback.
- RNG failure aborts encryption.
- Partial writes are cleaned up or marked invalid.
- FFI catches panics and returns error codes; no unwinding across the boundary.

## 8. Side channels

- Secret comparisons use constant-time equality.
- Authentication tag verification is delegated to the reviewed AEAD library.
- Key material is zeroized on drop with `zeroize`.
- Table-based implementations that are not constant-time MUST NOT be used for
  secrets without review.
- Timing leaks in file-name handling and error paths SHOULD be minimized where
  practical; the threat model records residual risk.

## 9. Dependencies and trust

- Every primitive is wrapped in `aegis-primitives`; callers never import upstream
  crates directly. This allows swapping backends and auditing a narrow surface.
- Cryptographic dependencies are pinned exactly and reviewed under
  `docs/DEPENDENCY_POLICY.md`.
- Post-quantum crates receive extra scrutiny because the ecosystem is younger.
- No `build.rs` in cryptographic crates without explicit review.

## 10. What exists today

| Component | State |
|---|---|
| `aegis-core` identifiers, errors, `SecretBytes` | Implemented, tested; no primitives |
| `aegis-primitives` | Placeholder |
| `aegis-kdf`, `aegis-kem` | Placeholder |
| `aegis-format`, `aegis-file`, `aegis-stream`, `aegis-message` | Placeholder |
| `aegis-keymanager`, `aegis-ffi` | Placeholder |
| Container format v1 | Requirements only; not specified byte-for-byte |
| Test vectors | None yet |

The presence of a design in this document does not imply the design is implemented,
reviewed, or safe.

## 11. Open design questions

- Exact hybrid combiner construction and transcript binding.
- Whether metadata (file names) is encrypted by default or opt-in.
- Key commitment mechanism compatible with the chosen AEADs.
- Random-access layout and its interaction with truncation resistance.
- Whether AES-GCM nonce derivation uses a counter under a derived key or a
  synthetic-IV construction.
- Streaming rekey strategy for very large files.
- Format for key backup and multi-device recovery.

These must be resolved in later specifications and ADRs, with security review
before implementation.
