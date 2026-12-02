# Key Management

- **Status:** Phase 6 implementation draft. Local tests pass; independent
  cryptographic and platform review, cross-platform integration testing, and
  fuzzing remain outstanding. Nothing here is audited or production ready.
- **Crate:** `aegis-keymanager`
- **Related:** [`THREAT_MODEL.md`](THREAT_MODEL.md),
  [`CRYPTOGRAPHIC_ARCHITECTURE.md`](CRYPTOGRAPHIC_ARCHITECTURE.md),
  [`../docs/ROADMAP.md`](../docs/ROADMAP.md)

This document specifies what the key manager does, the byte layouts it writes,
the threat model for backup and recovery, and the limits it does not overcome.
It is descriptive of the implementation in this repository, not a promise of
security.

## 1. Scope

The module provides:

- generation of 256-bit AEAD keys and X25519 + ML-KEM-768 recipient key pairs;
- stable key identifiers, monotonic versions, validity windows, rotation,
  revocation, and compromise marking;
- password-based key wrapping with a recorded Argon2id profile;
- multi-recipient hybrid envelopes;
- public export and device-sealed private export/import;
- encrypted keyset backups and fail-closed recovery;
- OS-native at-rest protection for stored private keys.

It does **not** implement new primitives. It composes reviewed providers from
`aegis-primitives`, `aegis-kem`, and `aegis-kdf` behind typed, fail-closed APIs.

## 2. Key model

### 2.1 Identifiers, versions, and status

| Field | Meaning |
|---|---|
| `KeyId` | Random 128-bit identifier, stable for the lifetime of a key version. |
| `IdentityId` | Caller-supplied 128-bit owner/identity label. |
| `KeyVersion` | Starts at 1 and increments on rotation. |
| `KeyAlgorithm` | `Aead(Aes256Gcm)`, `Aead(XChaCha20Poly1305)`, or `RecipientHybrid`. |
| `KeyStatus` | `Active`, `NotYetValid`, `Rotated`, `Revoked`, `Compromised`, `Expired`. |
| `created_at` | Wall-clock seconds since the Unix epoch at creation. |
| `not_before` / `expires_at` | Optional validity window; the end is exclusive. |
| `supersedes` | Identifier of the version this key replaced. |
| `format_version` | Record format version. |

An effective status is computed from the stored status and the current clock.
A key is usable only when the effective status is `Active`. `NotYetValid`,
`Expired`, `Rotated`, `Revoked`, and `Compromised` all fail closed.

Rotation creates a new random identifier and a fresh key, marks the new record
`Active`, and marks the old record `Rotated`. Rotation is refused for terminal
states. Revocation and compromise are terminal: a revoked key cannot be
revoked again, rotated, re-wrapped, or used.

Expiry is evaluated at use time, not only at write time. Changing the system
clock can therefore make a key unusable or usable again; the manager takes an
injected [`Clock`](../crates/aegis-keymanager/src/time.rs), and callers that
need trustworthy time must supply one.

### 2.2 Fingerprints

A public key fingerprint is SHA-256 over a domain-separated encoding of the
algorithm and the canonical public key bytes. Exports carry the fingerprint and
the decoder recomputes it; a mismatch is rejected. A fingerprint is an
integrity and identification aid, not an authenticity proof.

## 3. Storage

### 3.1 Rules

- A private key or password is never written to an ordinary database or plain
  file by this crate.
- There is no plaintext fallback. If no platform protector is available,
  `SealedFileStore` fails to open.
- `InMemoryKeyStore` holds secrets only in process memory, is explicitly
  non-persistent, and must not be used for durable storage.
- The store authenticates every record before returning it.

### 3.2 Platform protection

| Platform | Mechanism | Notes |
|---|---|---|
| Windows | DPAPI `CryptProtectData` / `CryptUnprotectData`, current-user scope, `CRYPTPROTECT_UI_FORBIDDEN` | Context-derived optional entropy binds the purpose, key identifier, and device binding. A record copied to another user or machine fails to unseal. |
| macOS / iOS | Keychain via the `keyring` crate | The store writes a random lookup handle; the key material lives in the Keychain item. |
| Linux / BSD | Secret Service via the `keyring` crate | Availability depends on a running Secret Service provider; absence fails closed. |
| Android | `AndroidKeystoreBridge` host contract | The embedding app supplies the JNI/Keystore implementation. Without a bridge the protector fails closed; this crate does not obtain `Context` or `JavaVM` itself. |

`SealedFileStore` keeps a `AEGSEAL1` magic, a version byte, the key identifier,
and the protector's sealed bytes. It writes atomically through a temporary file
and rename, and it refuses to overwrite an existing identifier on `store`.

### 3.3 Secure deletion

`delete` removes the record and attempts a best-effort overwrite of ordinary
storage. It reports:

- `removed` — the record is gone from the store;
- `overwrite_attempted` — a best-effort overwrite ran;
- `provider_copy_destroyed` — a provider-side item was deleted;
- `physically_guaranteed` — currently `false` on every supported platform.

Flash wear levelling, copy-on-write filesystems, snapshots, and backups can
retain old bytes. Physical erasure is delegated to the OS and is not claimed.

## 4. Password wrapping and derivation

`PasswordEnvelope` wraps exactly one 32-byte data key:

1. A random 16-byte salt is generated.
2. A 32-byte key-encryption key is derived with Argon2id using the recorded
   parameters.
3. The data key is wrapped with XChaCha20-Poly1305 under a context bound to the
   envelope identifier and the label `aegis/v1/keymanager/password-key-wrap`.

The envelope stores the validated Argon2id parameters, salt, wrapped algorithm,
nonce, and ciphertext. Parameters read from an envelope are checked against the
reviewed bounds before use, so a hostile envelope cannot request unbounded
memory or CPU. Empty passwords are rejected.

The default profile is memory 64 MiB, time cost 3, lanes 1. A deliberately
cheap test profile exists and must not be used for real passwords.

Offline guessing is possible for anyone who obtains the envelope. The password
is the limiting factor; Argon2id raises cost but cannot create entropy.

### 4.1 Password envelope layout

All integers are big-endian.

```
magic         8   "AEGPWD1\0"
version       1   1
object_id    16   KeyId
memory_kib    4   Argon2id m
time_cost     4   Argon2id t
lanes         4   Argon2id p
salt         16
wrap_alg      1   1 = AES-256-GCM, 2 = XChaCha20-Poly1305
nonce_len     4
nonce         n
ct_len        4
ciphertext    m   wrapped key
```

An envelope decodes only when every length is within bounds, the KDF
parameters are valid, and no trailing bytes remain.

## 5. Recipient envelopes and the hybrid combiner

### 5.1 Construction

Each recipient entry performs the AegisCrypt v1 X25519 + ML-KEM-768 hybrid
encapsulation, then wraps the 32-byte data key with XChaCha20-Poly1305 under a
context bound to the envelope identifier and the recipient identifier.

Duplicate recipient identifiers, an empty recipient list, and lists longer than
256 entries are rejected. Wrapping is all-or-nothing.

The envelope authenticates entries but not the author. A recipient learns that
whoever created the entry knew their public key; this does not prove identity.

### 5.2 Combiner specification

For recipient public keys `pk_mlkem` and `pk_x25519`, encapsulation produces:

1. `(ct_mlkem, ss_mlkem) = ML-KEM-768.Encaps(pk_mlkem)`.
2. An ephemeral X25519 key pair is generated; `ss_x25519 = X25519(eph_sk,
   pk_x25519)`.
3. `ciphertext = ct_mlkem || eph_pk_x25519`.
4. `ikm = ss_mlkem || ss_x25519` (64 bytes).
5. `transcript_hash = SHA-256(ciphertext)`.
6. `info = "aegis/v1/kem/" || algorithm_id || len_be32(context) || context`.
7. `shared_secret = HKDF-SHA-256(salt = transcript_hash, ikm = ikm, info =
   info, length = 32)`.

Decapsulation repeats the same transcript and HKDF with the receiver's private
keys. ML-KEM uses implicit rejection; a malformed ciphertext produces a
different secret rather than an error, so callers must authenticate subsequent
data. Recipient entry authentication and the AEAD tag provide that check.

The `context` for a key-manager recipient entry is
`SHA-256("aegis/v1/keymanager/recipient-envelope") || object_id ||
recipient_id`, which binds the derived key to one envelope and one recipient.

### 5.3 Security analysis status

This is an **AegisCrypt-specific composition**, not a standardized combiner.
The design intent is that the shared secret remains unpredictable if either
ML-KEM-768 or X25519 remains secure, and that the HKDF transcript binds the
ciphertexts and protocol context. That intent has **not** been independently
analyzed or audited. It must not be described as reviewed, proven, or
guaranteed. Independent cryptanalysis and test vectors are required before any
production claim.

### 5.4 Recipient envelope layout

```
magic         8   "AEGRCP1\0"
version       1   1
object_id    16
count         2   1..=256
repeat count times:
  recipient_id 16
  ct_len        4
  kem_ct        n    ML-KEM-768 ct (1088) || X25519 pk (32)
  wrap_alg      1
  nonce_len     4
  nonce         n
  ct_len        4
  ciphertext    m
```

## 6. Private export and import

Private export is intended for transfer between stores on the same device or
user profile. It is **not** a cross-device backup.

- The canonical key record is encoded and sealed by a caller-supplied
  `DeviceProtector` with purpose `PrivateKeyExport`, the key identifier, and a
  32-byte device binding.
- The outer frame is `AEGPKX1\0`, version 1, the key identifier, and the sealed
  bytes.
- Import unseals, decodes, verifies the identifier, and refuses an existing
  identifier.
- A compromised key is refused on import.

Cross-device recovery must use an encrypted backup instead, because a device
protector is intentionally bound to the originating device or user.

Public export carries only metadata, public key bytes, and the fingerprint. The
decoder validates the algorithm, exact public key length, metadata consistency,
and fingerprint before returning anything.

## 7. Backup and recovery

### 7.1 Container

A backup encrypts a keyset payload under a fresh random 32-byte data key, then
wraps that data key with a password or for recipients.

```
magic         8   "AEGBAK1\0"
version       1   1
mode          1   1 = password, 2 = recipient
backup_id    16   random, authenticated
env_len       4
envelope      n   password or recipient envelope bound to backup_id
ct_len        4
ciphertext    m   XChaCha20-Poly1305(nonce||ct) under backup_id context
```

The payload is a count-prefixed sequence of canonical key records. The backup
identifier is authenticated in both the payload AEAD context
(`aegis/v1/keymanager/backup-payload`) and the key-wrap context, so a
ciphertext cannot be moved to another backup.

### 7.2 Recovery semantics

- A wrong password, wrong recipient, modified ciphertext, truncated container,
  or trailing data fails before any plaintext is returned.
- Recovery never overwrites a different key with the same identifier.
- Restoring a byte-identical record is idempotent.
- A conflicting record under the same identifier returns `AlreadyExists`; the
  caller must resolve it explicitly.
- Recovery does not restore nonce counters, so a store implementation that
  derives nonces from counters must treat a recovered key as fresh or
  re-provision it before encryption.

### 7.3 Backup threat model

Assets: private keys, recipient private keys, key metadata, and the recovered
keyset.

Adversaries and failure modes:

| Threat | Effect | Mitigation | Residual risk |
|---|---|---|---|
| Backup thief without secret | Learns backup identifier and approximate size only | AEAD payload; wrapped data key | Size and existence are visible |
| Offline password guessing | Recovers the keyset if the password is weak | Argon2id with recorded, bounded parameters | Weak passwords remain weak |
| Recipient private key theft | Recovers the keyset | Hybrid recipient wrap | Endpoint compromise |
| Backup modification | Attempted key substitution or corruption | AEAD tags; identifier binding; canonical parsing | None known within the model |
| Backup replay / rollback | Restores old key versions or revoked keys | Identifiers and status are preserved; conflicting records are refused | A store without rollback resistance can still present an old file |
| Cross-device restore | Moves keys to an attacker device | Password or recipient secret required | Anyone with the secret can restore |
| Accidental wrong backup | Restores unexpected keys | Explicit conflicts; no silent overwrite | User error |
| Deletion after restore | Old copies persist | Best-effort deletion only | No physical erasure guarantee |

Backups protect confidentiality and integrity of the keyset in transit and at
rest. They do not provide freshness against an attacker who can roll back the
live store, and they do not protect a device that is compromised while secrets
are in use.

## 8. Error behavior

All failures are typed and contain no secret material. Representative cases:

| Condition | Error |
|---|---|
| Wrong password or failed authentication | `AuthenticationFailed` |
| Envelope addressed to another recipient | `WrongRecipient` |
| Malformed or truncated backup/envelope | `CorruptBackup` |
| Invalid key length or material | `InvalidKeyLength`, `InvalidKeyMaterial` |
| Unsupported algorithm or operation | `UnsupportedAlgorithm` |
| Revoked / compromised / expired / not-yet-valid / rotated | matching lifecycle error |
| Identifier conflict on import or restore | `AlreadyExists` |
| Store unavailable or platform protector missing | `PlatformUnavailable` |
| Resource limit exceeded | `ResourceLimit` |

No error message includes key bytes, passwords, or plaintext.

## 9. Test coverage in this repository

The crate tests cover:

- password envelope round trip, wrong password, tampering, and out-of-bounds
  KDF parameters;
- multi-recipient fan-out, duplicate recipients, wrong recipient, corrupted
  ciphertext, and trailing data;
- backup round trip, wrong password, wrong recipient, corruption, truncation,
  and trailing data;
- create, encrypt, decrypt, rotate, revoke, compromise, expire, and delete;
- not-yet-valid and expired keys failing closed;
- public export tampering and recipient conversion;
- private export/import binding and identifier conflicts;
- native protector failure when no backend exists;
- on Windows, DPAPI sealing, context binding, corruption rejection, and sealed
  file persistence with no plaintext on disk.

These are implementation tests, not evidence of cryptographic security.

## 10. Known limitations

- The hybrid combiner is custom and unreviewed.
- No independent audit, fuzzing campaign, or cross-platform integration test has
  run.
- Android requires a host-provided Keystore bridge; there is no built-in JNI
  binding.
- Linux Secret Service and Apple Keychain behavior depends on the host
  environment and is not exercised on this Windows development machine.
- Expiry depends on the supplied clock; a wrong clock yields wrong status.
- Device protection does not resist an attacker with the live user token.
- Secure deletion is best effort; physical erasure is not guaranteed.
- Backups are not rollback-protected by themselves.
- The FFI layer and language SDKs are out of scope for this phase.
