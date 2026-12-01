# File Format Requirements

- **Status:** requirements baseline, version 1.0; implementation draft documented
- **Date:** 2026-12-01
- **Scope:** requirements for the AegisCrypt container format, version 1 (`AEGIS
  v1`)
- **Implementation status:** a v1 implementation draft exists. The normative
  byte-level draft is [`AEGISCRYPT_FILE_FORMAT_V1.md`](AEGISCRYPT_FILE_FORMAT_V1.md);
  it has not received independent review and is not a conformance or production
  readiness claim.

The byte-level draft is not final until it passes independent review and the
remaining conformance work is complete. Do not claim conformance to "AegisCrypt
v1" based only on this implementation.

## 1. Conventions

- **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are used as in
  RFC 2119.
- "Container" means a single encrypted output object (one file, one message, or one
  stream recording).
- "Chunk" means an independently authenticated unit of ciphertext.
- "Header" means the cleartext-but-authenticated metadata preceding ciphertext.
- "Reader" and "writer" mean any conforming implementation.

## 2. General requirements

| ID | Requirement |
|---|---|
| G1 | The format MUST be language-neutral and fully specified so independent implementations interoperate. |
| G2 | Every container MUST begin with the 8-byte magic `AEGCRYPT`. |
| G3 | Every container MUST carry an explicit format version (`major.minor`), 16-bit each, big-endian; major `0` is invalid. |
| G4 | Every container MUST identify its algorithms by stable numeric or canonical string identifiers. |
| G5 | Unknown magic, version, algorithm, or parameter values MUST be rejected; there MUST be no fallback. |
| G6 | The format MUST support streaming encryption and decryption with bounded memory. |
| G7 | The format MUST support random access to chunks where the profile allows it. |
| G8 | The format MUST be deterministic in structure for a given input and parameters, so test vectors are stable. |
| G9 | All integer fields MUST use fixed-width, big-endian encoding; no native-endian fields are permitted. |
| G10 | All variable-length fields MUST be length-prefixed with explicit limits. |
| G11 | The format MUST NOT rely on undocumented behavior, undefined behavior, or platform-specific layout. |

## 3. Header requirements

| ID | Requirement |
|---|---|
| H1 | The header MUST contain: magic, format version, profile/mode, algorithm IDs, KDF parameters (where applicable), salts, nonces, and recipient/wrapping records. |
| H2 | The entire header MUST be authenticated as associated data for every chunk and for the final record. |
| H3 | The header MUST be parsed with strict length checks before any allocation proportional to attacker-controlled sizes. |
| H4 | The header MUST include a canonical serialization; a reader MUST reject non-canonical encodings where the spec defines canonicity. |
| H5 | Algorithm and parameter identifiers MUST be bound to the format version, so a v1 container cannot silently use a v2 algorithm. |
| H6 | The header MUST NOT contain plaintext file names or other sensitive metadata unless the chosen profile explicitly marks it as exposed. |
| H7 | Profile/mode MUST distinguish password-based and recipient-based containers and MUST be authenticated. |
| H8 | The header MUST include a key-commitment value or a construction that provides key commitment (see §7). |
| H9 | Reserved fields MUST be zero on write and MUST cause rejection if non-zero on read, unless a future version defines them. |

## 4. Payload and chunking requirements

| ID | Requirement |
|---|---|
| P1 | Plaintext MUST be encrypted in chunks; each chunk MUST be independently authenticated with AEAD. |
| P2 | Each chunk MUST bind its sequence number (index) as associated data. |
| P3 | Chunk indices MUST start at 0 and increase by exactly 1; gaps, duplicates, and reordering MUST be rejected. |
| P4 | Every chunk MUST be bound to the container identity (for example a random container ID in the header) to prevent splicing between containers. |
| P5 | The final chunk MUST be distinguishable from non-final chunks, and truncation MUST be detected. |
| P6 | The total plaintext length and total chunk count MUST be authenticated, either in the header or in an authenticated final record. |
| P7 | Chunk size MUST be fixed per container or explicitly recorded and authenticated; readers MUST reject out-of-range sizes. |
| P8 | A chunk's ciphertext length MUST be validated before decryption; a reader MUST NOT allocate unbounded buffers from attacker-controlled lengths. |
| P9 | The format MUST define behavior for empty plaintext (a valid empty container MUST authenticate correctly). |
| P10 | The format MUST define a maximum plaintext size and MUST fail closed if exceeded. |

## 5. Cryptographic requirements

| ID | Requirement |
|---|---|
| C1 | Confidentiality MUST use an AEAD algorithm from the approved list (XChaCha20-Poly1305 default; AES-256-GCM alternative). |
| C2 | Keys MUST be 256 bits. Nonces MUST be unique per key, with a specified derivation or random strategy and documented limits. |
| C3 | The DEK MUST be unique per container. |
| C4 | Password-based containers MUST use Argon2id with a per-container random salt of at least 16 bytes and reviewed parameters. |
| C5 | Recipient-based containers MUST use hybrid post-quantum key establishment (X25519 + ML-KEM-768) by default. |
| C6 | Key wrapping MUST be authenticated and MUST bind recipient identity and format version. |
| C7 | All derived keys MUST use domain-separated HKDF labels including the format version. |
| C8 | Authentication tags MUST be verified before any plaintext from that chunk is released or written. |
| C9 | The format MUST provide key commitment so a ciphertext cannot decrypt validly under two different keys. |
| C10 | Cryptographic parameters MUST be authenticated; changing them MUST cause authentication failure. |

## 6. Integrity and adversarial robustness

| ID | Requirement |
|---|---|
| A1 | Any modification to any byte of the container MUST cause decryption to fail, except where the spec explicitly permits non-authenticated padding that is verified separately. |
| A2 | Truncation at any point MUST be detected and MUST NOT yield a partial "success". |
| A3 | Reordering, duplication, deletion, or insertion of chunks MUST be detected. |
| A4 | Moving a chunk or header between containers MUST be detected (container binding). |
| A5 | Parsing MUST be total: every byte string either parses to a valid structure or returns a typed error; no panics. |
| A6 | Readers MUST be resistant to resource-exhaustion inputs within documented limits (bounded allocations, depth, and counts). |
| A7 | Error messages MUST NOT reveal secret-dependent information or accept/reject distinctions beyond what the spec allows. |
| A8 | The writer MUST write atomically or to a temporary object that is only published on success. |

## 7. Key commitment

AEAD schemes do not all guarantee that a ciphertext commits to one key. The format
MUST provide key commitment by one of:

- a key-committing AEAD,
- a commitment tag derived from the DEK and included in the authenticated header,
- a separate HMAC over the header under a key derived from the DEK.

The chosen mechanism MUST be specified, versioned, and tested for cross-key
forgery resistance.

## 8. Metadata requirements

| ID | Requirement |
|---|---|
| M1 | The format MUST define exactly which metadata is cleartext, which is encrypted, and which is authenticated. |
| M2 | The minimum exposed set MUST be documented: container size (hence approximate plaintext size) and the fact that the object is an AegisCrypt container. |
| M3 | File names, paths, recipient identities, and timestamps MUST be encrypted by default or explicitly documented as exposed for a given profile. |
| M4 | If metadata is encrypted, its ciphertext MUST be authenticated and bound to the container. |
| M5 | Optional size padding, if implemented, MUST be authenticated and MUST NOT be silently stripped. |

## 9. Versioning and compatibility

| ID | Requirement |
|---|---|
| V1 | The major version MUST change for any incompatible wire change. |
| V2 | The minor version MAY add optional fields that older readers can safely reject or ignore only if explicitly allowed. |
| V3 | A reader MUST support all minor versions of a major version it claims to support, or clearly report unsupported. |
| V4 | Deprecated algorithms MUST remain available for decryption for the documented compatibility period. |
| V5 | There MUST be no automatic upgrade of an existing container's version in place. |
| V6 | Every version MUST have published test vectors and a conformance test suite. |

## 10. Limits

The specification MUST define and enforce at least:

- maximum header size,
- maximum number of recipients,
- maximum chunk size,
- maximum container size,
- maximum metadata size,
- maximum Argon2id parameters accepted (to prevent DoS),
- maximum nesting or indirection depth (if any).

Values must be chosen to prevent memory exhaustion while supporting realistic
files, including multi-terabyte archives via streaming.

## 11. Test and conformance requirements

| ID | Requirement |
|---|---|
| T1 | Known-answer test vectors for every profile, algorithm, and edge case. |
| T2 | Negative vectors for tampering, truncation, reordering, splicing, downgrade, and malformed headers. |
| T3 | Empty, one-byte, chunk-boundary, and multi-chunk inputs. |
| T4 | Cross-implementation interoperability tests. |
| T5 | Fuzzing of the parser and decoder. |
| T6 | Deterministic vectors for any randomized field via a test-only RNG injection point. |

## 12. Open questions

These must be resolved before the byte-level specification is normative:

1. Exact header layout and field ordering.
2. Numeric algorithm tags and their registry.
3. Hybrid combiner and transcript binding.
4. Key-commitment mechanism.
5. Random-access layout and its truncation-resistance trade-offs.
6. Chunk size defaults and limits.
7. Metadata encryption profile and padding policy.
8. Streaming rekey thresholds.
9. Error taxonomy mapping to SDK error codes.

## 13. Out of scope for v1

- Deniable encryption.
- Multi-party access structures beyond a recipient list.
- Format-level compression.
- Built-in key escrow or recovery.
- Storing plaintext metadata in a way that is hidden from the container owner.

These may be proposed later through an ADR; none may weaken the requirements above.
