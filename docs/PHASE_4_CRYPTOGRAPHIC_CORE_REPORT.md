# Requested Phase 4 — Production Cryptographic Core

- **Status:** Implementation present; validation and independent review pending
- **Scope:** primitive wrappers, derivation, key establishment, signatures,
  randomness, key wrapping, algorithm identifiers, and key-management contracts
- **Related:** [`ROADMAP.md`](ROADMAP.md),
  [`CRYPTOGRAPHIC_ARCHITECTURE.md`](../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md),
  [`ADR-0010`](adr/ADR-0010-primitive-backends.md)

> This is an engineering status report, not a security audit or production
> readiness statement. The core has not received independent cryptographic
> review. Do not use it to protect real data.

The requested milestone name differs from the repository's numbered roadmap:
roadmap Phase 4 is container/file encryption and remains unstarted. This work
stops at the cryptographic core; no container, file, stream, message, or FFI
format was implemented.

## Algorithm and provider assessment

| Use | Algorithm and standard | Provider / parameters | Status and assessment |
|---|---|---|---|
| Authenticated encryption | AES-256-GCM, NIST SP 800-38D | `aes-gcm` 0.10.3; 32-byte key, 12-byte nonce, 16-byte tag | Enabled. Managed nonces use a per-key counter; NIST GCM security depends on uniqueness and strict usage bounds. |
| Authenticated encryption | XChaCha20-Poly1305, CFRG Internet-Draft `draft-irtf-cfrg-xchacha-03` | `chacha20poly1305` 0.10.1; 32-byte key, 24-byte nonce, 16-byte tag | Enabled. Widely used RustCrypto implementation and large nonce space, but the XChaCha specification is an Internet-Draft, not an RFC. Managed API also uses counters. |
| Key derivation | HKDF-SHA-256 / HKDF-SHA-512, RFC 5869 | `hkdf` 0.12.4, `sha2` 0.10.8 | Enabled. Versioned purpose labels and length-prefixed application context; bounded to RFC output limits. HKDF is not password stretching. |
| Password derivation | Argon2id v=19, RFC 9106 | `argon2` 0.5.0; default m=64 MiB, t=3, p=1, output=32 bytes | Enabled. Input, memory, time, lanes, salt, and output are bounded. The default profile and resource ceilings still need platform/performance review. |
| Post-quantum KEM | ML-KEM-768, FIPS 203 | `ml-kem` 0.2.3; 1184-byte public key, 2400-byte private key, 1088-byte ciphertext, 32-byte shared secret | Enabled. FIPS-standardized parameters; Rust crate remains pre-1.0, so it warrants more scrutiny than mature symmetric backends. Zeroization is enabled. |
| Hybrid key establishment | X25519 (RFC 7748) + ML-KEM-768 (FIPS 203) | `x25519-dalek` 2.0.1 + `ml-kem` 0.2.3; HKDF-SHA-256 | Enabled as an explicitly named AegisCrypt construction. The transcript combiner is AegisCrypt-specific, not a standardized hybrid KEM; it requires a written argument and independent review. |
| Post-quantum signatures | ML-DSA-65, FIPS 204 | `ml-dsa` 0.1.2; opt-in `ml-dsa-provider` feature; requires Rust 1.87+ | Optional, not in the default build. This pre-1.0 provider has a younger maturity profile; round-trip/context tests exist, but no external KAT is included. |
| Hash-based signatures | SLH-DSA-SHA2-128s, FIPS 205 | No provider | Deferred. The identifier is recognized, but provider selection returns unavailable; there is no fallback. |
| Randomness | Operating-system CSPRNG | `getrandom` 0.2.12 | Enabled; errors are propagated rather than replaced with fallback output. |
| Key wrapping | AEAD-based wrapping of exactly 32-byte keys | Managed AES-256-GCM or XChaCha20-Poly1305 | Enabled as an AegisCrypt wrapper, not as a claim of RFC 3394 AES-KW interoperability. Context is authenticated. |
| Key management | Explicit key-store contract | No storage backend supplied | Lifecycle/rotation APIs accept provider-generated key material with exact-length allowlisting and define atomic nonce reservation; applications must provide a reviewed, rollback-resistant platform store. |

Only the parameter sets listed above are exposed. Other ML-KEM, ML-DSA, and
SLH-DSA parameter sets are not negotiated or silently substituted; SLH-DSA has no
provider in this build.

All cryptographic dependency versions are exactly pinned in the workspace
manifest and recorded in `Cargo.lock`. The ML-KEM and X25519 imports are isolated
in `aegis-primitives`; `aegis-kem` uses the wrapper interface. Optional ML-DSA
is feature-gated. Version pinning and source review do not establish that a
dependency is audited, certified, or free of vulnerabilities.
The ML-KEM dependency graph includes pre-release `kem 0.3.0-pre.0` and
`hybrid-array 0.2.0-rc.9` (pinned to retain the default Rust 1.75 MSRV); these
transitive components increase the review burden.

## Misuse controls implemented

- Managed AEAD keys generate monotonic big-endian counters in the final eight
  nonce bytes and refuse more than 2^32 encryptions per key. A storage provider
  must atomically reserve/persist each counter before encryption and prevent
  rollback; no production storage provider is included.
- AEAD contexts authenticate the current format version, canonical algorithm
  identifier, operation purpose, object identifier, and length-prefixed metadata.
  Unsupported versions and unimplemented algorithms fail closed.
- HKDF labels are purpose- and version-specific; caller context is length-bound.
  The hybrid KEM binds its explicit context and ciphertext transcript.
- Secret outputs, key material, and plaintext buffers use zeroizing wrappers
  where supported. ML-KEM's `zeroize` feature is enabled.
- Algorithm selection is explicit. There is no runtime negotiation, fallback,
  or downgrade path. ML-DSA and SLH-DSA availability is surfaced explicitly.
- Input lengths, Argon2 resource parameters, context sizes, and ciphertext
  layouts are checked before use. One-shot AEAD plaintext is capped at 64 MiB;
  wrapped-key records must contain exactly a 32-byte key plus its tag.
  Authentication errors do not reveal whether a tag, key, or ciphertext caused
  failure.

## Test evidence and interoperability limits

The suite covers empty plaintext, NIST AES-GCM empty-message KAT, XChaCha
known-answer data, RFC 7748 X25519 shared-secret KAT, wrong key/nonce lengths,
invalid tags, corrupted ciphertext, wrong AAD/context, nonce
uniqueness/exhaustion, key wrapping, KDF bounds, Argon2 resource bounds, hybrid
context binding, non-contributory X25519 inputs, and malformed hybrid ciphertext
lengths.

An ML-KEM-768 encapsulation KAT uses NIST ACVP test case 26 from
[`ACVP-Server` commit `65370b8`](https://github.com/usnistgov/ACVP-Server/tree/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/ML-KEM-encapDecap-FIPS203).
The public-key bytes are in
[`mlkem768-acvp-tc26-ek.bin`](../tests/vectors/mlkem768-acvp-tc26-ek.bin); the
test checks the standard ciphertext digest and shared secret. The suite also
contains RFC 5869 HKDF, RFC 4231 HMAC, SHA-2/SHA-3, and AEAD known-answer tests.

Remaining vector gaps: there is no external vector for the AegisCrypt hybrid
combiner or key-wrapping envelope, no ML-DSA KAT, and no Argon2id KAT in this
workspace. The hybrid round-trip test is not a substitute for interoperable
vectors or a security argument.

## Validation and open gates

Validation passed locally on stable Rust and the declared Rust 1.75 MSRV:

```text
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test -p aegis-primitives --features ml-dsa-provider --locked --offline
cargo doc --workspace --no-deps --locked --offline  # RUSTDOCFLAGS=-D warnings
python scripts/ci/check_docs.py
git diff --check
cargo +1.75.0 test --workspace --locked
```

Dependency review pinned exact direct versions, inspected the resolved direct
dependency graph, enabled ML-KEM zeroization, and pinned three transitive
dependencies to retain Rust 1.75 for the default build. `cargo audit` and
`cargo deny` were not available in this environment and were not run. No CI run,
fuzz campaign, benchmark review, or independent cryptographic audit is
represented here.

The following are explicit blockers for a production-readiness claim:

1. Independent review of nonce persistence semantics, wrappers, and secret
   handling.
2. A written security argument and independent review for the hybrid combiner
   and transcript format.
3. External KAT/interoperability coverage for ML-DSA and Argon2id, and broader
   ML-KEM key-generation/decapsulation vectors.
4. A concrete platform secure-store provider with tested atomic, rollback-
   resistant nonce reservation.
5. Full workspace CI, fuzzing, dependency audit/license validation, and review
   of platform-specific behavior.

The Phase 4 core implementation is therefore **not audited and not production
ready**. The next roadmap phase—container/file format work—was not started.
