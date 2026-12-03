# ADR-0010: Primitive backends and exact version pinning

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** [ADR-0014](ADR-0014-msrv-1.87-security-updates.md) for the
  X25519 version and MSRV

## Context

Phase 2B added the first primitive wrappers; the requested cryptographic-core
milestone extends them to KEM and signature providers. ADR-0003 requires
cryptographic primitives to come from established libraries and AegisCrypt to
implement no primitive itself. The workspace also declares MSRV 1.75, while
RustCrypto crates periodically raise their minimum supported Rust version.

Two risks follow:

1. choosing a backend that is not widely reviewed, or
2. resolving a newer minor version that silently raises the MSRV or changes
   behaviour between builds.

## Decision

1. Use RustCrypto implementations for the standardized primitives:
   - `aes-gcm` for AES-256-GCM,
   - `chacha20poly1305` for XChaCha20-Poly1305,
   - `sha2` and `sha3` for hashes,
   - `hmac` for HMAC,
   - `hkdf` for HKDF,
   - `argon2` for Argon2id,
   - `ml-kem` for ML-KEM-768,
   - `ml-dsa` for the optional ML-DSA-65 provider.
2. Use `x25519-dalek` for RFC 7748 X25519. The hybrid HKDF composition is
   AegisCrypt protocol logic, not a standardized KEM, and remains subject to
   independent review.
3. Pin exact versions in `Cargo.toml` (`=x.y.z`) for direct backends.
4. Keep wrappers thin: length validation, delegation, uniform typed errors,
   and zeroizing outputs. No custom primitive logic.
5. Treat a version bump as a reviewed change: update `Cargo.lock`, re-run KATs,
   check the backend's MSRV, and record the change.
6. Do not add a primitive to `aegis-primitives` unless the backend appears in
   this ADR or a superseding ADR. The hybrid combiner and key-wrap framing are
   compositions of approved primitives, not new primitive implementations.

## Pinned backends

| Purpose | Crate | Version | License |
|---|---|---|---|
| AES-256-GCM | `aes-gcm` | 0.10.3 | Apache-2.0 OR MIT |
| XChaCha20-Poly1305 | `chacha20poly1305` | 0.10.1 | Apache-2.0 OR MIT |
| SHA-256 / SHA-512 | `sha2` | 0.10.8 | MIT OR Apache-2.0 |
| SHA3-256 / SHA3-512 | `sha3` | 0.10.8 | MIT OR Apache-2.0 |
| HMAC | `hmac` | 0.12.1 | MIT OR Apache-2.0 |
| HKDF | `hkdf` | 0.12.4 | MIT OR Apache-2.0 |
| AEAD traits | `aead` | 0.5.2 | Apache-2.0 OR MIT |
| Digest traits | `digest` | 0.10.7 | MIT OR Apache-2.0 |
| Argon2id | `argon2` | 0.5.0 | Apache-2.0 OR MIT |
| ML-KEM-768 | `ml-kem` | 0.2.3; `zeroize` enabled | Apache-2.0 OR MIT |
| X25519 | `x25519-dalek` | 2.0.1 | BSD-3-Clause |
| Optional ML-DSA-65 | `ml-dsa` | 0.1.2; requires Rust 1.87 | Apache-2.0 OR MIT |
| Zeroization | `zeroize` | 1.8.2 (no derive feature) | Apache-2.0 OR MIT |

All are on the `crates.io` registry; their licenses are subject to the
repository's `deny.toml` allowlist, but `cargo deny` was not run for this
milestone. Transitive lockfile pins `base64ct` 1.6.0, `zeroize_derive` 1.4.2,
and `hybrid-array` 0.2.0-rc.9 retain the default-build Rust 1.75 MSRV; these
pins must be re-evaluated with dependency updates. The optional ML-DSA provider
is outside that MSRV.

## Consequences

### Positive

- The primitive surface is small and delegated to reviewed code.
- Exact pinning keeps builds reproducible and protects the MSRV.
- KATs pin observable behaviour independently of upstream release notes.
- A backend change is visible in review.

### Negative

- Exact pins do not receive patch updates automatically; security advisories
  still require a deliberate bump.
- `cargo update` will not move these crates, so dependency dashboards may show
  them as outdated by design.
- RustCrypto crates are widely used but have not been independently audited as
  a whole; this ADR is not an audit.
- ML-KEM and ML-DSA Rust crates are pre-1.0 and receive additional scrutiny.
  ML-DSA is optional; SLH-DSA has no selected provider. Neither status is a
  statement that the algorithms are insecure or secure.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Use ring / aws-lc-rs | Larger native build surface; platform toolchain constraints |
| Implement primitives in-tree | Violates ADR-0003 and the project charter |
| Float minor versions (`"0.10"`) | Can raise MSRV or change behaviour without a diff |
| Use one crate for everything | No single reviewed crate covers AEAD, hashes, HMAC, and HKDF at the required versions |

## References

- `docs/adr/ADR-0003-reviewed-primitives-only.md`
- `docs/DEPENDENCY_POLICY.md`
- `deny.toml`
- `crates/aegis-primitives/src/`
