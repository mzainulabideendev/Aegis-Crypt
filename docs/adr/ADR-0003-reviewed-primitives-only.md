# ADR-0003: Production cryptography from reviewed libraries only

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

AegisCrypt's value depends on trust. New cryptographic primitives and novel
constructions are extremely difficult to get right; history shows that even expert
designs fail after years of analysis. A file-encryption product does not need a
new cipher — it needs correct composition of established ones.

## Decision

1. Production code MUST use established primitives implemented by reviewed,
   widely used libraries (RustCrypto, PQClean-derived crates, or equivalent).
2. AegisCrypt MUST NOT implement its own AES, ChaCha20, SHA-2/3, HKDF, Argon2,
   ML-KEM, ML-DSA, SLH-DSA, or equivalent production primitive from scratch.
3. Composition logic (framing, nonce derivation, key separation, chunking,
   authentication of metadata) is AegisCrypt's responsibility and MUST be specified
   and tested.
4. Any original construction is confined to `research/` and cannot influence
   production code until the promotion gate in
   `specifications/PRODUCTION_VS_EXPERIMENTAL.md` is met.
5. Adding a primitive requires dependency-policy review and known-answer tests.

## Consequences

### Positive

- Reduced risk from amateur cryptographic implementation.
- Faster path to a usable product.
- Auditors can focus on composition, formats, and key management.

### Negative

- Dependence on upstream maintainers and their release cadence.
- Limited control over performance and platform support.
- Post-quantum crates are less mature than classical ones and need extra scrutiny.

### Follow-up work

- Define the approved primitive list and backing crates in
  `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`.
- Add known-answer and differential tests when primitives are wired in.
- Track upstream security advisories.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Implement primitives in-house | Unacceptable risk and review burden |
| Invent a new cipher for production | Unsupportable security claims |
| Rely on OS crypto only | Insufficient control, inconsistent across platforms, limited PQ support |

## References

- `specifications/PRODUCTION_VS_EXPERIMENTAL.md`
- `docs/DEPENDENCY_POLICY.md`
- `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`
