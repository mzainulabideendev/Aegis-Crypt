# Key-Management Documentation (Audit Package)

- **Status:** Audit index over an implementation draft. The canonical specification
  is [`../../specifications/KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md).
- **Code:** `crates/aegis-keymanager`
- **Related:** [`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md),
  [`../../specifications/THREAT_MODEL.md`](../../specifications/THREAT_MODEL.md) §5.1,
  [`../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`](../../specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) §4.1

> No platform path, envelope, backup, or recovery construction has been
> independently reviewed. The hybrid combiner is AegisCrypt-specific and
> unreviewed. This document is descriptive, not an assurance.

## 1. Scope

The key manager provides:

- 256-bit AEAD key and hybrid recipient identity generation;
- stable identifiers, monotonic versions, validity windows, rotation, revocation,
  and compromise marking;
- password and multi-recipient wrapping with recorded Argon2id parameters;
- public and device-sealed private export/import;
- encrypted keyset backups and fail-closed recovery; and
- OS-native at-rest protection for private keys.

It does not implement new primitives. It composes `aegis-primitives`,
`aegis-kem`, and `aegis-kdf`.

## 2. Lifecycle

| State | Usable? | Transitions | Notes |
|---|---|---|---|
| `Active` | Yes | rotate, revoke, compromise, expire | Only usable state |
| `NotYetValid` | No | becomes active when `not_before` passes | Clock-dependent |
| `Rotated` | No | terminal for use; superseded by a new version | Old key retained for decrypt/re-wrap policy |
| `Revoked` | No | terminal | Cannot be re-revoked, rotated, or re-wrapped |
| `Compromised` | No | terminal | Refused on import |
| `Expired` | No | terminal for use | `expires_at` is exclusive |

Effective status is computed from stored status plus the injected clock. A wrong
clock yields wrong status; callers needing trustworthy time must supply it.

Rotation creates a fresh random identifier and key, marks the new record `Active`,
and marks the old record `Rotated`. Revocation and compromise are terminal.

## 3. Storage and platform protection

| Platform | Mechanism | Guarantee claimed |
|---|---|---|
| Windows | DPAPI current-user scope, `CRYPTPROTECT_UI_FORBIDDEN` | Record bound to user/machine; not tested against privileged attackers |
| macOS/iOS | Keychain via `keyring` | Depends on Keychain access controls |
| Linux/BSD | Secret Service via `keyring` | Depends on a running provider |
| Android | Host-supplied `AndroidKeystoreBridge` | No built-in JNI; fails closed without a bridge |
| In-memory | `InMemoryKeyStore` | Test only; non-persistent |

`SealedFileStore` writes a magic/version/key-ID/protector-sealed record atomically
and refuses to overwrite an existing identifier. There is no plaintext fallback.

Secure deletion is best effort. `physically_guaranteed` is `false` on every
supported platform. Flash wear levelling, snapshots, and backups may retain bytes.

## 4. Envelope and backup layouts

### Password envelope

```
magic 8 "AEGPWD1\0", version 1, object_id 16,
memory_kib 4, time_cost 4, lanes 4, salt 16,
wrap_alg 1, nonce_len 4, nonce n, ct_len 4, ciphertext m
```

The key is 32 bytes; parameters are bounds-checked before Argon2id. Empty
passwords are rejected.

### Recipient envelope

```
magic 8 "AEGRCP1\0", version 1, object_id 16, count 2 (1..=256),
repeat: recipient_id 16, ct_len 4, kem_ct n (ML-KEM-768 1088 || X25519 pk 32),
        wrap_alg 1, nonce_len 4, nonce n, ct_len 4, ciphertext m
```

Duplicate recipients, an empty list, and more than 256 entries are rejected.
Wrapping is all-or-nothing. The envelope authenticates entries but not the author.

### Backup

```
magic 8 "AEGBAK1\0", version 1, mode 1 (password/recipient), backup_id 16,
env_len 4, envelope n, ct_len 4, ciphertext m
```

A fresh 32-byte data key encrypts the keyset payload under XChaCha20-Poly1305; the
data key is wrapped by a password or recipient envelope bound to `backup_id`.

### Private export

`AEGPKX1\0`, version 1, key ID, device-protector-sealed key record. It is
device/profile-bound and is **not** a cross-device backup.

## 5. Hybrid combiner

The recipient envelope uses the construction in
[`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md)
§3 C1 and [`KEY_MANAGEMENT.md`](../../specifications/KEY_MANAGEMENT.md) §5.2.

Status: **AegisCrypt-specific, not standardized, not independently analyzed, not
approved.** ML-KEM implicit rejection means a malformed ciphertext yields a
different secret rather than an error; downstream AEAD authentication is the
check.

## 6. Recovery semantics

- Wrong password, wrong recipient, modified ciphertext, truncation, or trailing
  data fails before plaintext is returned.
- Recovery never overwrites a different record with the same identifier.
- Byte-identical restore is idempotent.
- Conflicting identifier returns `AlreadyExists`; the caller resolves it.
- Recovery does **not** restore live nonce counters. A counter-based store must
  re-provision a recovered key before encrypting.
- A backup does not prove freshness against a store that can be rolled back.

## 7. Threat model summary

| Threat | Mitigation | Residual risk |
|---|---|---|
| Store theft without OS profile | DPAPI/Keychain/Secret Service sealing | Live-user token or compromised OS |
| Backup theft without secret | AEAD payload; wrapped data key | Size/identifier visible |
| Offline password guessing | Argon2id bounds | Weak passwords remain weak |
| Backup tampering/splicing | Tags + identifier binding + canonical parse | None known within model |
| Backup rollback | Preserved status/IDs; conflict refusal | Rollback-resistant storage is caller's job |
| Cross-device restore | Secret required | Anyone with secret can restore |
| Deletion residue | Best-effort overwrite | No physical guarantee |
| Revoked/expired reuse | Effective status checked at use | Wrong clock yields wrong result |

## 8. Audit focus

1. Is the hybrid combiner a sound KEM combiner, and is the transcript binding
   sufficient?
2. Can envelopes or backups be parsed noncanonically or confused across
   identifiers?
3. Are password-envelope KDF parameters safely bounded against hostile input?
4. Are rollback, conflict, and restore semantics fail-closed?
5. Are platform protectors used with correct binding, scope, and failure behavior?
6. Can a recovered key cause nonce reuse?
7. Are secrets absent from formats, logs, errors, and `Debug`?
8. Is the Android bridge contract safe for embedders?

## 9. Evidence and gaps

Implemented tests cover envelope/backup round trips, wrong keys, tampering,
truncation, lifecycle states, export/import, and Windows DPAPI. Missing:
independent review, fuzzing campaign, dynamic memory-safety analysis, and runtime
tests for Apple/Linux/Android.
