# Protocol Documentation

- **Status:** Audit summary of an unreviewed implementation draft.
- **Canonical specification:** [`../../specifications/SECURE_MESSAGING.md`](../../specifications/SECURE_MESSAGING.md)
- **Code:** `crates/aegis-message`, `crates/aegis-stream`
- **Related:** [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md),
  [`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md)

> The Noise `XX` handshake is an established design; the AegisCrypt framing,
> prologue, rotation schedule, expiry policy, and stream format are
> AegisCrypt-specific and have **not** been independently reviewed. This document
> is not an audit result.

## 1. Protocol basis

- Pattern: `Noise_XX_25519_ChaChaPoly_SHA256`, optionally `XXpsk0` with a 32-byte
  PSK at position 0.
- Provider: `snow = 0.9.6`, delegating primitives to the pinned RustCrypto
  backends.
- Identities: raw 32-byte X25519 static keys, pinned out of band or explicitly
  unverified. Fingerprints are comparison aids, not certificates.
- Forward secrecy: ephemeral X25519 keys inside each handshake.
- Post-quantum: **not present**; the handshake is X25519 only.

## 2. State machine

```
Start(initiator|responder)
  └─ write/read handshake messages 1..3
       ├─ trust/PSK/prologue/version failure ──► error, no session
       └─ all checks pass ──► Established(session_id, transport state, epoch=0)
                                 ├─ send_data / ping / rotate / close
                                 ├─ receive valid frame ──► advance expected sequence
                                 ├─ expired / rekey budget exhausted ──► fail closed
                                 └─ close sent or received ──► Closed
```

Supported message kinds: `Data=1`, `Rekey=2`, `Close=3`, `Ping=4`.

Handshake state is explicit; the implementation rejects messages in the wrong
state, unknown versions, length mismatches, truncation, and trailing bytes.
Handshake payloads must be empty.

## 3. Prologue and session binding

```
prologue = "aegis/v1/message/session" || version_u8(1) || len_u32_be(context) || context
session_id = SHA-256("aegis/v1/message/session-id" || handshake_hash)[..16]
```

The prologue is bound into the Noise transcript. Both peers must supply identical
context. The session ID is a routing hint in the outer frame and is repeated
inside the authenticated inner record.

## 4. Wire framing

### Handshake frame

| Field | Size | Meaning |
|---|---:|---|
| magic | 8 | `AEGISH1\0` |
| version | 1 | `1` |
| length | 2 | big-endian Noise message length |
| message | `length` | exact Noise handshake message |

### Transport frame

| Field | Size | Meaning |
|---|---:|---|
| magic | 8 | `AEGMSG1\0` |
| version | 1 | `1` |
| session_id | 16 | untrusted routing hint |
| length | 2 | ciphertext length |
| ciphertext | `length` | Noise transport ciphertext |

### Inner authenticated record

| Field | Size | Meaning |
|---|---:|---|
| magic | 8 | `AEGIN1\0\0` |
| version | 1 | `1` |
| kind | 1 | data/rekey/close/ping |
| session_id | 16 | mirrors outer ID |
| sequence | 8 | sender sequence, big-endian |
| sent_at | 8 | sender Unix seconds |
| message_id | 16 | random per-message ID |
| metadata_len | 2 | ≤ 1024 |
| payload_len | 4 | ≤ configured maximum |
| metadata | `metadata_len` | authenticated metadata |
| payload | `payload_len` | application data |

The outer frame has no unauthenticated message kind. All inner fields are inside
the Noise ciphertext and are confidentiality- and integrity-protected.

## 5. Ordering, replay, expiry, rotation

- Noise transport nonces advance per direction. A replayed, reordered, or modified
  frame fails AEAD authentication and is rejected without consuming the receive
  nonce.
- The authenticated `sequence` must equal the receiver's next expected value. A
  mismatch after authentication closes the session.
- The profile assumes reliable, in-order delivery. Frame loss requires a new
  handshake.
- Sessions have an absolute expiry from caller-supplied time. Optional per-message
  age and clock-skew bounds are enforced.
- `SessionLimits` bounds messages, payload, rekey interval, and rekey bytes. Limits
  are local policy, not negotiated; deployments must configure compatible values.
- `rotate_send_key` sends an authenticated `Rekey` control message and then
  rotates the outgoing key. The peer rotates the matching inbound key and exposes
  the epoch. Rotation is per direction. Pre-rotation frames no longer
  authenticate after rotation.
- Application data beyond the rekey budget is rejected with `RekeyRequired` until
  the sender rotates. Exceeding the absolute message limit fails closed.
- `close` is authenticated; both sides become `Closed`.

## 6. Streaming

A stream is carried in `data` messages. The chunk header is inside the
authenticated inner payload:

| Field | Size | Meaning |
|---|---:|---|
| magic | 8 | `AEGST1\0\0` |
| version | 1 | `1` |
| flags | 1 | bit 0 = final chunk |
| stream_id | 16 | random stream identifier |
| index | 8 | monotonic chunk index |
| offset | 8 | byte offset |
| total_len | 8 | exact total or `u64::MAX` if unknown |
| data | rest | chunk bytes |

Receiver checks: data kind, expected stream ID, exact index and offset, declared
total consistency, no overshoot, only final chunk reaches total, final chunk must
reach total, and nothing follows the final chunk. `verify_complete()` returns
`Truncated` if no final chunk was accepted.

Resume is application-level state. It detects gaps and truncation but does not
attest to bytes received in a previous session. A new authenticated session is
required after failure.

## 7. Versioning and downgrade resistance

- Version `1` appears in handshake outer frames, transport outer frames, and inner
  records.
- The prologue binds the version into the Noise handshake hash.
- Unknown versions, kinds, reserved flags, and trailing bytes are rejected.
- There is no negotiation that can select a weaker version. A future profile must
  use a new explicit identifier and fails closed for peers that do not support it.

## 8. Error behavior and boundaries

All errors are typed and contain no key material, plaintext, or peer data:
trust failure prevents session creation; authentication failure yields no
plaintext; an authenticated ordering/framing violation closes the session; and
resource limits are checked before allocation.

## 9. Limits

| Limit | Value |
|---|---:|
| Largest Noise message | 65,535 bytes |
| Largest metadata | 1,024 bytes |
| Default maximum payload | 60 KiB |
| Default session age | 3,600 s |
| Default maximum messages | 1,000,000 |
| Default rekey interval | 100,000 messages / 64 MiB |
| Default stream chunk | 32 KiB |
| Maximum stream chunk | `MAX_APPLICATION_PAYLOAD - 50` |

## 10. Audit focus and known limitations

1. **No post-quantum handshake.** Hybrid KEM work is not integrated into
   messaging. A future hybrid handshake needs separate review.
2. **Custom profile.** Prologue, framing, rotation, expiry, and stream semantics
   are unreviewed. The Noise handshake does not validate the composition.
3. **Traffic analysis.** Sizes, timing, message counts, session lifetime, and the
   existence of communication are observable.
4. **Identity verification is caller-driven.** Unverified mode is unauthenticated;
   pinning requires an out-of-band channel.
5. **Relay/server trust.** A relay can deny service and observe metadata; it
   cannot decrypt content without session keys.
6. **Resume is not proof of prior delivery.**
7. **Endpoint compromise defeats the protocol.**
8. **No fuzzing campaign or interoperability vectors have completed.**
