# ADR-0010: Primitive backends and exact version pinning

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Phase 2B adds the first production-facing primitive wrappers. ADR-0003 requires
that production cryptography come from reviewed libraries and that AegisCrypt
implement no primitive itself. The workspace also declares MSRV 1.75, while
RustCrypto crates periodically raise their minimum supported Rust version.

Two risks follow:

1. choosing a backend that is not widely reviewed, or
2. resolving a newer minor version that silently raises the MSRV or changes
   behaviour between builds.

## Decision

1. Use RustCrypto implementations only:
   - `aes-gcm` for AES-256-GCM,
   - `chacha20poly1305` for XChaCha20-Poly1305,
   - `sha2` and `sha3` for hashes,
   - `hmac` for HMAC,
   - `hkdf` for HKDF.
2. Pin exact versions in `Cargo.toml` (`=x.y.z`) for these backends.
3. Keep the wrappers thin: length validation, delegation, uniform typed errors,
   and zeroizing outputs. No custom primitive logic.
4. Treat a version bump as a reviewed change: update `Cargo.lock`, re-run KATs,
   check the backend's MSRV, and record the change.
5. Do not add a primitive to `aegis-primitives` unless the backend appears in
   this ADR or a superseding ADR.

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
| Zeroization | `zeroize` | 1.8.2 (no derive feature) | Apache-2.0 OR MIT |

All are on the `crates.io` registry and pass the license allowlist in
`deny.toml`.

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
