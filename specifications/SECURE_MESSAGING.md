# Secure Messaging and Streaming Profile

- **Status:** Implementation draft, version 1
- **Date:** 2026-12-02
- **Implementation:** `aegis-message` and `aegis-stream`
- **Protocol basis:** Noise Protocol Framework `XX` / `XXpsk0` with
  X25519, ChaCha20-Poly1305, and SHA-256, via the `snow` crate
- **Related:** [`THREAT_MODEL.md`](THREAT_MODEL.md),
  [`CRYPTOGRAPHIC_ARCHITECTURE.md`](CRYPTOGRAPHIC_ARCHITECTURE.md),
  [`../docs/adr/ADR-0012-secure-messaging.md`](../docs/adr/ADR-0012-secure-messaging.md)

> **Review status.** The Noise `XX` handshake and the `snow` implementation are
> established, reviewed designs. The AegisCrypt framing, prologue, metadata
> layout, rotation schedule, and streaming chunk format in this document are
> AegisCrypt-specific and have **not** been independently reviewed. This profile
> is an implementation draft, not an audited protocol, and must not be described
> as one.

## 1. Scope and goals

This profile provides:

1. mutually authenticated session establishment;
2. forward-secret session keys;
3. replay and reordering rejection;
4. authenticated message metadata;
5. explicit session expiry and per-direction key rotation;
6. chunked, resumable streaming with truncation detection;
7. explicit versioning with no silent downgrade.

It deliberately does **not** define a new key-exchange or encryption primitive.
All cryptographic operations are delegated to `snow`, which in turn uses the
RustCrypto backends already pinned in the workspace. See
[`DEPENDENCY_POLICY.md`](../docs/DEPENDENCY_POLICY.md) and
[`ADR-0010`](../docs/adr/ADR-0010-primitive-backends.md).

## 2. Why Noise `XX` and not TLS 1.3

Both are mature designs. Noise was selected because the product needs a
peer-to-peer, message-oriented protocol rather than an HTTP/TCP record layer:

- Noise has a compact, deterministic transcript and no PKI requirement. Identity
  is a raw X25519 static key that callers pin out of band.
- The `XX` pattern authenticates both parties and hides their static keys until
  the handshake has derived keys.
- Noise exposes a simple transport state with explicit nonces, which maps
  directly onto ordered message framing and replay rejection.
- `snow@0.9.6` supports MSRV 1.75, whereas the current `snow` release requires a
  newer toolchain. TLS via `rustls` was not selected because its record layer,
  certificate model, and configuration surface are a poor fit for pin-only
  peer messaging and would add a large dependency tree for no protocol benefit
  at this phase.

This is a protocol-framework choice, not an endorsement of the custom framing in
this document.

## 3. Identities and trust

- An identity is a 32-byte X25519 static key pair. The public key is not
  self-authenticating.
- Callers must choose one of two trust modes:
  - **Pinned** — the peer's static key must equal an exact value. A mismatch
    fails the handshake with `TrustFailure` before any session is created.
  - **Unverified** — the handshake completes but the session reports
    `peer_authenticated() == false`. This is only appropriate for an explicit
    trust-on-first-use flow that verifies the key out of band later.
- Fingerprints are SHA-256 over a domain-separated encoding of the public key.
  They are a comparison aid, never a certificate.
- An optional 32-byte pre-shared key is mixed at position 0 (`XXpsk0`). The PSK is
  defense in depth; it does not replace pinning the peer's static key.

Identity private keys are held in zeroizing memory and redacted from `Debug`.
They are generated with the operating-system CSPRNG. Imported identity key
pairs are validated by deriving the X25519 public key from the private key and
comparing it to the supplied public key.

## 4. Handshake

The handshake uses `Noise_XX_25519_ChaChaPoly_SHA256` (or
`Noise_XXpsk0_...` when a PSK is supplied).

A prologue is derived from the application context:

```
prologue = "aegis/v1/message/session" || version(1) || len_u32_be(context) || context
```

Both peers must supply identical context bytes, or the handshake fails. This
binds application-level session intent into the Noise transcript.

Handshake frames are wrapped as:

| Field | Size | Meaning |
|---|---|---|
| magic | 8 | `AEGISH1\0` |
| version | 1 | wire version, currently `1` |
| length | 2 | big-endian Noise message length |
| message | `length` | exact Noise handshake message |

Parsers reject unknown versions (`UnsupportedVersion`), length mismatches,
truncation, and trailing bytes. Handshake payloads must be empty; the profile
does not carry early application data.

When the third `XX` message completes:

1. the peer static key is extracted and checked against the trust choice;
2. a session identifier is derived as
   `SHA-256("aegis/v1/message/session-id" || handshake_hash)[..16]`;
3. the transport state is created.

Forward secrecy comes from the ephemeral X25519 keys generated inside each Noise
handshake; a later compromise of a static key does not reveal past session keys.

## 5. Transport messages

Every message is a Noise transport ciphertext wrapped in an outer frame:

| Field | Size | Meaning |
|---|---|---|
| magic | 8 | `AEGMSG1\0` |
| version | 1 | wire version `1` |
| session_id | 16 | routing hint |
| length | 2 | ciphertext length |
| ciphertext | `length` | Noise-encrypted inner message |

The outer frame intentionally has no unauthenticated message kind. The outer
`session_id` is an untrusted routing hint; it is checked against the local
session before decryption and is also repeated in the authenticated inner
record.

The inner plaintext is:

| Field | Size | Meaning |
|---|---|---|
| magic | 8 | `AEGIN1\0\0` |
| version | 1 | wire version `1` |
| kind | 1 | `1` data, `2` rekey, `3` close, `4` ping |
| session_id | 16 | mirrors the outer session id |
| sequence | 8 | sender's per-session sequence, big-endian |
| sent_at | 8 | sender's Unix time in seconds, big-endian |
| message_id | 16 | random per-message identifier |
| metadata_len | 2 | ≤ 1024 |
| payload_len | 4 | ≤ configured maximum |
| metadata | `metadata_len` | authenticated application metadata |
| payload | `payload_len` | application data |

Because the entire inner record is inside the Noise ciphertext, metadata, the
sequence number, the timestamp, and the message identifier are all
confidentiality- and integrity-protected.

### 5.1 Ordering and replay

- Noise transport nonces are implicit and advance per direction. A replayed,
  reordered, or bit-flipped frame therefore fails AEAD authentication and is
  rejected with `AuthenticationFailed` without consuming the nonce.
- In addition, the authenticated `sequence` must equal the receiver's next
  expected value. A mismatch closes the session: once a valid frame is
  authenticated, the peers must agree on stream state or stop.
- The profile assumes reliable, in-order delivery (TCP, QUIC stream, or similar).
  It does not attempt lossy-media recovery; a lost frame requires a new
  handshake.

### 5.2 Expiry and rotation

- A session has an absolute `expires_at` computed from caller-supplied
  `now_secs` at handshake completion. Send and receive both fail once expired;
  callers must provide a trusted wall clock and a rollback before session
  creation is rejected.
- Optional per-message age and clock-skew checks bound stale `sent_at` values.
- `SessionLimits` also bounds total messages, message size, rekey intervals, and
  rekey byte budgets.
- Limits are local policy and are not negotiated. Each peer enforces its own
  receive-side rekey budget, so deployments must configure compatible limits;
  a lower receive threshold can close a session before the sender rotates.
- Rotation is explicit and per direction. `rotate_send_key` sends an
  authenticated `rekey` control message and then rotates the outgoing key. The
  peer rotates its matching inbound key on receipt, and exposes the epoch.
  A two-way rotation is one call at each endpoint.
- `should_rotate()` reports when a caller's configured message or byte budget
  has been reached. Further application data is rejected with
  `RekeyRequired` until the sender rotates; the receiver closes a session if a
  peer continues ordinary messages beyond its configured per-key budget.
  Authenticated close is still allowed. Exceeding the absolute `max_messages`
  limit fails closed.

### 5.3 Close

`send_close` emits an authenticated `close` message and marks the local session
closed. The peer marks its side closed on receipt. Any further use returns
`SessionClosed`.

## 6. Streaming profile

`aegis-stream` carries a stream inside `data` messages. The chunk header is part
of the authenticated inner payload:

| Field | Size | Meaning |
|---|---|---|
| magic | 8 | `AEGST1\0\0` |
| version | 1 | chunk version `1` |
| flags | 1 | bit 0 = final chunk |
| stream_id | 16 | random stream identifier |
| index | 8 | monotonically increasing chunk index |
| offset | 8 | byte offset of this chunk |
| total_len | 8 | exact total, or `u64::MAX` when unknown |
| data | rest | chunk bytes |

Rules enforced by `StreamReceiver`:

- the chunk must be a `data` message and belong to the expected `stream_id`;
- `index` and `offset` must equal the next expected values;
- a declared total must match any configured total;
- no chunk may exceed the declared total;
- only a final chunk may reach the total, and a final chunk must reach it;
- nothing may follow the final chunk.

`verify_complete()` returns `Truncated` if the final chunk was never accepted.

### 6.1 Interruption and resume

`StreamSender::resume` and `StreamReceiver::resume` accept the receiver's
`next_index`, `next_offset`, stream identifier, and total length. Resume is
application-level state, not a cryptographic guarantee: after a session failure
the peers must establish a new authenticated session before continuing, and the
application must decide whether the resumed prefix is trustworthy. The stream
layer detects gaps and truncation; it does not attest to bytes received in a
previous session.

Use `send_chunk` for bounded-memory incremental transfer. `send_all` is only a
convenience API: it buffers the complete set of encrypted frames in memory.
The streaming crate produces transport frames; callers remain responsible for
persisting authenticated received chunks safely and atomically if they form a
file.

## 7. Versioning and downgrade

- The wire version (`1`) appears in every handshake and message frame and in the
  inner record.
- The prologue includes the version and is bound into the Noise handshake hash.
- Unknown versions fail with `UnsupportedVersion`; unknown kinds, reserved
  flags, or trailing bytes fail with `InvalidFrame`.
- There is no negotiation that can select a weaker version. A future version
  must be a new explicit profile with its own identifier; a peer that does not
  support it fails closed.

## 8. Error behavior

All errors are typed and carry no key material, plaintext, or peer data.
Failures are fail-closed:

- a trust mismatch prevents session creation;
- authentication failure leaves the receive nonce untouched but never yields
  plaintext;
- an authenticated frame that violates ordering or framing closes the session;
- resource-limit violations are rejected before allocation.

## 9. Limits

| Limit | Value |
|---|---|
| Largest Noise message | 65,535 bytes |
| Largest metadata field | 1,024 bytes |
| Default maximum payload | 60 KiB |
| Default session age | 3,600 s |
| Default maximum messages | 1,000,000 |
| Default rekey interval | 100,000 messages / 64 MiB |
| Default stream chunk | 32 KiB |
| Maximum stream chunk payload | `MAX_APPLICATION_PAYLOAD - 50` |

Callers may lower these limits; the implementation validates and rejects values
outside the protocol bounds.

## 10. Limitations

- **Identity verification is caller-driven.** Pinning requires an out-of-band
  channel to learn the correct key. Unverified mode is unauthenticated.
- **No post-quantum messaging yet.** The handshake is X25519 only. It does not
  use the workspace's hybrid X25519 + ML-KEM-768 combiner, which is itself
  unreviewed. A future profile may add a reviewed hybrid handshake.
- **Metadata leakage.** Frame sizes, timing, message counts, and the fact that
  two identities communicate are observable to a network observer. Content and
  metadata fields are encrypted, but traffic analysis is out of scope.
- **Server trust.** The profile is peer-to-peer. If a relay or server is
  introduced, it can observe traffic volume and timing, and can deny service.
  It cannot read message content without the session keys, but it is trusted for
  availability and metadata handling.
- **Endpoint compromise defeats everything.** Malware with access to process
  memory or the OS can read plaintext and keys regardless of protocol design.
- **Reliable transport required.** Frame loss is not recovered at this layer.
- **Custom profile, no audit.** The framing and streaming semantics here are
  AegisCrypt-specific and unreviewed. The Noise handshake is not a substitute for
  review of this composition.
- **Stream resume is not a proof of prior delivery.** It is an application
  convenience with strict local checks.

## 11. Test coverage

See `crates/aegis-message/tests/session.rs` and
`crates/aegis-stream/tests/streaming.rs`. Covered behaviours include:

- handshake round trip with pinned and unverified trust;
- PSK handshake;
- wrong pinned identity (`TrustFailure`);
- tampered ciphertext and truncated frames;
- replay and reordering rejection;
- sender- and receiver-side rekey-budget enforcement;
- session expiry on send and receive;
- explicit rotation and epoch advancement;
- cross-session frame rejection and close handling;
- version downgrade rejection;
- multi-chunk, empty, and live (unknown-length) transfers;
- duplicate and out-of-order chunks, truncation, wrong stream, length
  mismatch, oversized chunks, and interrupted-transfer resume.
- interrupted-transfer recovery over a newly established session;
- rejection of empty non-final chunks.

Manual review, fuzzing of the parsers, interoperability vectors, and independent
cryptographic review remain outstanding.
