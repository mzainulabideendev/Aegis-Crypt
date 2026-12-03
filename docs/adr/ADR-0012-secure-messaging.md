# ADR-0012: Secure messaging on Noise `XX` via `snow`

- **Status:** Accepted
- **Date:** 2026-12-02
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** [ADR-0014](ADR-0014-msrv-1.87-security-updates.md) for
  dependency versions and MSRV

## Context

Phase 7 requires authenticated session establishment, forward secrecy, replay
and reordering protection, key rotation, explicit versioning, and secure
streaming. ADR-0003 forbids implementing primitives or inventing an unreviewed
messaging protocol and calling it secure. The workspace declares MSRV 1.75.

Two mature options were evaluated:

1. **TLS 1.3 via `rustls`.** Well-reviewed record layer, but certificate-centric,
   with a large configuration surface and dependency tree. A pin-only peer model
   would either misuse certificates or bypass the parts that make TLS valuable.
2. **Noise Protocol Framework via `snow`.** Purpose-built for peer-to-peer
   authenticated key exchange, supports pin-only static keys, and exposes an
   explicit transport nonce.

`snow@0.10.3` declares `rust-version = 1.87` and cannot be used under MSRV 1.75.
`snow@0.9.6` supports the required patterns and compiles on 1.75. Its
`pqclean_kyber1024` feature uses Kyber, not the workspace's ML-KEM-768, and is
not used.

## Decision

1. Use the Noise `XX` handshake with `25519`, `ChaChaPoly`, and `SHA256` from
   `snow@0.9.6`, pinned exactly in `Cargo.toml`.
2. Offer `XXpsk0` when a pre-shared key is supplied. The PSK is defense in
   depth, not a replacement for identity pinning.
3. Do not implement any cryptographic primitive. Delegate the handshake and
   transport to `snow`, which delegates to the pinned RustCrypto backends.
4. Implement only an explicit **AegisCrypt application profile** on top:
   versioned framing, prologue, protected metadata, sequence and replay checks,
   expiry, per-direction rotation, and chunked streaming.
5. Document that the profile framing and streaming semantics are
   AegisCrypt-specific and have not been independently reviewed.
6. Do not claim post-quantum protection for messaging in this phase.

## Consequences

Positive:

- Uses an established handshake and a small, auditable wrapper surface.
- Forward secrecy, mutual authentication, and replay resistance come from the
  reviewed protocol rather than custom cryptography.
- MSRV 1.75 is preserved.
- Pinning raw static keys fits peer-to-peer messaging without a PKI.

Negative:

- `snow@0.9.6` is not the newest release; upgrading requires an MSRV decision.
- The framing, rotation schedule, and streaming semantics still need independent
  review.
- The handshake is classical only; there is no hybrid PQ messaging yet.
- Reliable, in-order transport is required.

Follow-up:

- Add a reviewed hybrid handshake before claiming PQ messaging.
- Fuzz the handshake, message, and chunk parsers.
- Add interoperability vectors against an independent Noise implementation.
- Revisit the `snow` version when the workspace MSRV changes.

## Alternatives

- **TLS 1.3 / `rustls`:** rejected for this phase as a poor fit for pin-only
  peer messaging and a much larger surface for no protocol benefit here.
- **Custom handshake:** rejected by ADR-0003 and ADR-0009.
- **`snow@0.10.3`:** rejected because it raises MSRV beyond 1.75 without an
  approved MSRV change.

## References

- [`specifications/SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md)
- [`docs/DEPENDENCY_POLICY.md`](../DEPENDENCY_POLICY.md)
- [`ADR-0003`](ADR-0003-reviewed-primitives-only.md)
- [`ADR-0010`](ADR-0010-primitive-backends.md)
- Noise Protocol Framework, revision 34
