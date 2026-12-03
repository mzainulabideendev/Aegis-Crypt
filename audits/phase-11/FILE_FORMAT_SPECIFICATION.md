# File-Format Specification (Audit Package)

- **Status:** Audit index over an implemented draft. The normative byte-level
  draft is
  [`../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md).
- **Code:** `crates/aegis-format`, `crates/aegis-file`
- **Related:** [`../../specifications/FILE_FORMAT_REQUIREMENTS.md`](../../specifications/FILE_FORMAT_REQUIREMENTS.md),
  [`TEST_VECTORS.md`](TEST_VECTORS.md),
  [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md)

> The format has not received independent review and is not a conformance or
> production-readiness claim. Do not call an implementation "AegisCrypt v1
> conformant" based only on this repository.

## 1. Fixed profile

V1 supports exactly XChaCha20-Poly1305 (algorithm ID `1`) and two wrapping
profiles: password (`1`) and single recipient (`2`). Every other version, profile,
algorithm, nonzero reserved field, or parameter is rejected. There is no
negotiation or fallback.

Fixed limits:

| Item | Limit |
|---|---:|
| Chunk size | multiples of 64 KiB, 64 KiB–4 MiB |
| Application metadata | 8 KiB |
| Relative path | 4096 UTF-8 bytes |
| Manifest plaintext | 16 KiB |
| Data chunks | at most `2^32 - 1` |
| Folder depth | 64 levels |
| Entries per directory | 100,000 |
| Files/containers per operation | 100,000 |
| Password Argon2id | m=65,536 KiB, t=3, p=1, salt 16, output 32 |

V1 does not support random access, multiple recipients in one container,
rekeying, or in-place replacement.

## 2. Header

Common prefix (36 bytes):

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | ASCII `AEGCRYPT` |
| 8 | 4 | version `00 01 00 00` |
| 12 | 1 | profile ID |
| 13 | 1 | AEAD ID `01` |
| 14 | 2 | reserved, MUST be zero |
| 16 | 4 | chunk size |
| 20 | 16 | random file ID |

Password profile adds: 16-byte salt, u32 memory KiB, u32 time cost, u32 lanes.

Recipient profile adds: 16-byte recipient key identifier, ML-KEM-768 ciphertext
(1088 bytes), ephemeral X25519 public key (32 bytes).

Both add: 24-byte wrapping nonce (MUST be all zeroes), 48-byte encrypted 32-byte
DEK plus tag, and 32-byte key commitment. Password header = 168 bytes; recipient
header = 1276 bytes.

Key derivation:

```
KEK = HKDF-SHA-256(salt=file_id,
                   ikm=password-derived or hybrid shared secret,
                   info=versioned Wrap label,
                   length=32)
wrap_context = canonical common prefix + complete profile fields
               (excluding nonce, wrapped DEK, commitment)
key commitment = HMAC-SHA-256(Auth key, all header bytes before commitment)
```

The full header, including commitment, is AAD for every record. The hybrid
composition is unreviewed.

## 3. Records and manifest

Each record starts with a 13-byte clear header:

| Length | Field |
|---:|---|
| 1 | type: `01` chunk, `02` final manifest |
| 8 | sequence index |
| 4 | ciphertext length including 16-byte tag |

Rules:

- Chunk indexes start at zero and increase by one.
- Each chunk plaintext length is `1..=chunk_size`; after a short chunk, no further
  chunk is allowed.
- Empty files have zero chunks.
- The manifest has index = number of chunks and appears exactly once.
- No bytes may follow the manifest.
- AAD = exact encoded complete header || exact 13-byte record header.
- Nonce = 16 zero bytes || 8-byte big-endian record index.

Decrypted manifest:

```
magic 4 "MAN1", chunk_count 8, total_plaintext_len 8,
permission_bits 4, path_len 4, metadata_len 4,
canonical relative path, application metadata
```

Permission bits are restricted to `0o666`; special/executable bits are never
restored. Paths are nonempty, relative, portable, and reject traversal,
separators, reserved device names, and unsafe components. Paths are encrypted;
recipient ID, profile, chunk size, ciphertext size, and approximate plaintext
size remain observable.

## 4. Failure and publication semantics

Rejected before expensive work or attacker-sized allocation: unknown versions,
profiles, algorithms, malformed fixed fields, invalid parameters, and resource
limit violations.

Rejected as errors: missing record, short read, bad tag, wrong key, invalid
sequence, short chunk followed by another chunk, missing/misplaced manifest,
count/length disagreement, invalid authenticated path, and trailing bytes. No such
input is reported as success.

Decryption authenticates each record before writing plaintext to a same-directory
temporary file. The manifest and exact EOF are required before publication.
Publication is an atomic, no-clobber hard link; existing destinations are
rejected, never replaced. Filesystems without hard links fail explicitly; there is
no weaker fallback.

On Unix, temporary files use mode `0600`; on Windows they inherit the destination
directory ACL. Libraries cannot defend against a hostile principal concurrently
replacing directory entries; callers must use directories not writable by hostile
principals.

`PublicationDurability` means the output may already be published but final
directory synchronization or temporary cleanup failed; callers should inspect
rather than blindly retry. Folder operations are not a whole-tree transaction.

Only relative path, permission bits, plaintext length, chunk count, and
caller-supplied metadata are serialized. Ownership, timestamps, ACLs, xattrs, and
symlinks are not preserved. Folder encryption uses random `.agc` output names.

## 5. Vectors and conformance

Deterministic vectors in `tests/vectors/`:

- password profile, empty file;
- password profile, one byte;
- recipient profile, one byte;
- ML-KEM-768 NIST ACVP public-key vector.

The vector test fixes file ID, salt, DEK, path, metadata, permissions, password or
recipient key material, and RNG stream, then checks exact bytes and decryption.

These are implementation regression vectors, **not** independent
cross-implementation interoperability evidence. Malformed-container and
cross-language conformance vectors remain outstanding.

## 6. Audit focus

1. Is the header encoding canonical and unambiguous for both profiles?
2. Is the key commitment sound and correctly bound?
3. Can the wrap context be confused across profiles, files, recipients, or
   versions?
4. Can records be reordered, duplicated, truncated, or spliced across containers?
5. Is the manifest binding sufficient to prevent truncation and length lies?
6. Are parser resource limits enforced before allocation and expensive work?
7. Can any failure publish partial plaintext or overwrite an existing output?
8. Are path validation and folder traversal safe against traversal and symlinks?
9. Is the hybrid recipient construction sound? (See C1 in the cryptographic
   package.)
10. Are observable metadata fields documented accurately?
