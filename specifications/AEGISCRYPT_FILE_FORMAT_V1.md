# AegisCrypt File Container Format v1

- **Status:** implemented draft; independent format and cryptographic review pending
- **Scope:** `aegis-format` and `aegis-file` v1 password and single-recipient containers
- **Encoding:** fixed-width unsigned integers are big-endian; byte strings are exact
- **Security status:** this document is not a production-readiness claim

## 1. Fixed profile and limits

V1 supports exactly XChaCha20-Poly1305 (algorithm ID `1`) and two explicit
wrapping profiles: password (`1`) and single recipient (`2`). A reader MUST
reject every other version, profile, algorithm, nonzero reserved field, or
profile parameter. Header bytes cannot select a provider or cause fallback.
V1 does not support random access, multiple recipients, rekeying, or in-place
replacement.

The password profile fixes Argon2id v=19, 65,536 KiB memory, 3 passes, 1 lane,
16-byte salt, and 32-byte output. These values are checked before running
Argon2id; file input cannot raise its cost. Chunk sizes are multiples of 64 KiB
from 64 KiB through 4 MiB. Application metadata is at most 8 KiB, paths at most
4096 UTF-8 bytes, and manifest plaintext at most 16 KiB. At most
`2^32 - 1` data chunks are accepted so the final manifest uses one additional,
distinct AEAD nonce. The plaintext limit is
`(2^32 - 1) * chunk_size`; an implementation also rejects containers larger
than its published `MAX_CONTAINER_SIZE`.
Folder traversal and authenticated relative paths are limited to 64 directory
levels, 100,000 entries per directory, and 100,000 files/containers per
operation.

## 2. Header

The header is fixed-length for its profile. Its common prefix is 36 bytes:

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | ASCII `AEGCRYPT` |
| 8 | 4 | version bytes `00 01 00 00` (major 1, minor 0) |
| 12 | 1 | profile ID |
| 13 | 1 | AEAD ID `01` |
| 14 | 2 | reserved; MUST be zero |
| 16 | 4 | chunk size |
| 20 | 16 | random file ID |

The profile fields follow the common prefix:

* **Password:** 16-byte random salt; `u32` memory KiB; `u32` time cost; `u32`
  lanes. Exact v1 values are `65536`, `3`, and `1`.
* **Recipient:** 16-byte application-provided recipient key identifier,
  followed by exactly 1120 bytes: ML-KEM-768 ciphertext (1088 bytes), then
  ephemeral X25519 public key (32 bytes). The recipient identifier is clear
  metadata and SHOULD be an opaque, non-identifying value.

Both profiles then carry a 24-byte wrapping nonce, a 48-byte encrypted
32-byte data-encryption key (DEK) plus tag, and a 32-byte key commitment. The
password header is 168 bytes; the recipient header is 1276 bytes. The wrapping
nonce MUST be all zeroes: the wrapping key is per-container and its one use is
counter zero.

The DEK is freshly generated from the operating-system CSPRNG for each
container. Password wrapping derives a key with Argon2id, then HKDF-SHA-256.
Recipient wrapping derives a key from the hybrid shared secret with
HKDF-SHA-256. For both, the HKDF salt is the file ID and the HKDF context is
`ASCII("aegis/v1/file-kdf-context/") || SHA256(wrap_context)`. HKDF's
versioned purpose is `Wrap`. `wrap_context` is the canonical common prefix and
the complete profile fields, excluding nonce, wrapped DEK, and commitment.
Key wrapping uses XChaCha20-Poly1305, the v1 key-wrap purpose, file ID, and
`wrap_context` as authenticated context.

For recipients, the hybrid KEM transcript context is the common prefix
(`profile=2`) followed by the 16-byte recipient identifier. The hybrid
composition and combiner are defined by the current `aegis-kem` implementation
and remain AegisCrypt-specific, unreviewed composition; see the Phase 4
cryptographic-core report. This format therefore does not imply an independent
security argument for the hybrid.

The commitment is HMAC-SHA-256 under a separate HKDF-derived `Auth` key and
covers all encoded header bytes before the commitment. Its HKDF context is the
literal `aegis/v1/file-key-commitment`, with the same file ID salt and
context-hashing rule above. The full header, including the commitment, is then
authenticated as associated data for every record.

## 3. Records and manifest

Records continue to EOF. Each begins with a 13-byte header:

| Length | Field |
|---:|---|
| 1 | type: `01` chunk, `02` final manifest |
| 8 | sequence index |
| 4 | ciphertext length, including the 16-byte AEAD tag |

Chunk records have indexes starting at zero and increasing by one. Every
chunk's plaintext length is in `1..=chunk_size`; once a short chunk occurs, no
additional chunk is permitted. Empty files have zero chunk records. The final
manifest record has index equal to the number of chunks and MUST be present
exactly once. No bytes may follow it.

Every record's AAD is the exact encoded complete header followed by that
record's exact 13-byte header. The XChaCha20-Poly1305 nonce is 16 zero bytes
followed by the 8-byte big-endian record index. The per-container DEK and the
bounded record count prevent nonce reuse; the manifest consumes the next index
after the final chunk.

The decrypted manifest is:

| Length | Field |
|---:|---|
| 4 | ASCII `MAN1` |
| 8 | chunk count |
| 8 | total plaintext length |
| 4 | permission bits |
| 4 | UTF-8 relative-path byte length |
| 4 | application-metadata byte length |
| variable | canonical relative path, then application metadata |

Permission bits are restricted to `0o666`; special and executable bits are
never restored. The path is nonempty, relative, portable, and validated against
traversal, separators, reserved device names, and unsafe components. The
manifest is encrypted and authenticated as the final record. Its count and
length MUST match the records already authenticated. Paths are encrypted;
the recipient key identifier, profile, chunk size, total ciphertext size, and
approximate plaintext size remain observable.

## 4. Failure, output, and recovery behavior

Unknown versions/profiles/algorithms, malformed fixed fields, invalid
parameters, and resource-limit violations are rejected before expensive
cryptographic work or attacker-sized allocation. A missing record, short read,
bad tag, wrong key, invalid sequence, short chunk followed by another chunk,
missing/misplaced manifest, count/length disagreement, invalid authenticated
path, or trailing byte is an error. No such input is reported as successful.

Decryption authenticates each record before writing its plaintext to a
same-directory temporary file. The temporary file is not the requested output
and is never considered a completed result. The authenticated manifest and
exact EOF are required before publication. Publication is an atomic,
no-clobber hard link; existing destinations are rejected and never replaced.
Filesystems that do not support hard links fail explicitly; there is no
weaker fallback. The destination directory should be controlled by the caller.
On Unix, temporary files are created with mode `0600`; on Windows they inherit
the destination directory's ACL. Path checks use standard filesystem APIs and
are not a defense against an attacker concurrently replacing entries in a
directory; callers MUST use directories not writable by hostile principals.
An I/O error reported as `PublicationDurability` means the no-clobber link
already published the requested output, but final directory synchronization or
temporary-file cleanup failed; callers should inspect the output rather than
blindly retrying to the same path.

On normal errors the operation attempts to remove its temporary file. Cleanup
failure, process termination, or machine crash can leave a hidden
`.aegis-tmp-<random>.tmp` file; it is never resumed or published automatically.
A retry starts a fresh operation. Cleanup of stale files is an operator action
and MUST only be done when no AegisCrypt operation is active in that directory.
Folder operations commit one file at a time: if a later container fails,
already committed files remain, and directories created for the operation may
remain. Folder operations are not a whole-tree transaction. Symlinks and
non-regular source files are rejected.

Only the relative path, sanitized permission bits, plaintext length, chunk
count, and caller-supplied metadata are serialized in the encrypted manifest.
Ownership, timestamps, ACLs, extended attributes, and symlinks are not
preserved. Folder encryption uses random `.agc` names so original paths are
not exposed in output names.

## 5. Conformance vectors and review

The repository includes deterministic full-container vectors for a password
profile with an empty file, a password profile with one byte, and a
single-recipient profile with one byte in
[`tests/vectors/`](../tests/vectors/). The vector test fixes the file ID, salt,
DEK, path, metadata, permissions, password or recipient key material, and RNG
stream and checks exact bytes and decryption. These are implementation
regression vectors, not yet independent cross-implementation interoperability
evidence. Malformed-container and cross-language conformance vectors remain
outstanding.

The format, filesystem behavior, KEM composition, and dependency set have not
received an independent security review. Do not claim production readiness.
