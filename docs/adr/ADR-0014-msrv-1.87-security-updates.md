# ADR-0014: Raise MSRV for cryptographic dependency security updates

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

CI reported two vulnerable locked dependencies:

- `curve25519-dalek` 4.1.3, affected by RUSTSEC-2026-0620; fixed in 5.1.0.
- `snow` 0.9.6, affected by RUSTSEC-2026-0626; fixed in 0.9.7 or 0.10.2.

The existing `x25519-dalek` 2.0.1 and `snow` 0.9.6 constraints both resolve
`curve25519-dalek` 4.x. The patched `x25519-dalek` 3.0.0 uses
`curve25519-dalek` 5.x, while `snow` 0.10.2 uses `curve25519-dalek` 5.1 and
contains the handshake rollback fix. `snow` 0.10.2 requires Rust 1.87
(`x25519-dalek` 3.0.0 requires 1.85), so the existing Rust 1.75 MSRV cannot be
retained while removing these advisories from the dependency graph.

## Decision

1. Raise the workspace MSRV to Rust 1.87 and update the CI MSRV job and current
   platform/dependency documentation accordingly.
2. Pin `x25519-dalek` to 3.0.0 and `snow` to 0.10.2.
3. Configure Cargo's resolver to prefer dependencies compatible with the
   workspace MSRV, so updates do not silently select higher-MSRV transitive
   releases.
4. Keep the existing higher-level AegisCrypt APIs and protocol profile; validate
   compatibility with the complete workspace tests and security checks.
5. Do not suppress either advisory in `cargo-audit` or `cargo-deny`.

## Consequences

- The dependency graph can use patched curve25519 and Noise implementations
  without advisory exceptions.
- Rust 1.75 is no longer a supported compiler version; downstream users must
  use Rust 1.87 or newer.
- Cargo resolves transitive dependencies against the declared MSRV where
  compatible releases are available.
- The dependency lockfile must be regenerated and reviewed alongside these
  exact manifest pins.

## References

- [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)
- [RUSTSEC-2026-0626](https://rustsec.org/advisories/RUSTSEC-2026-0626)
- [ADR-0010](ADR-0010-primitive-backends.md)
- [ADR-0012](ADR-0012-secure-messaging.md)
