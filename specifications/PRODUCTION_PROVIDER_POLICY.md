# Production cryptographic provider policy

- **Status:** Normative release policy; there is currently no production-approved
  AegisCrypt provider or cryptographic product profile.
- **Applies to:** release builds, file/container readers and writers, SDKs, CLI,
  applications, and any package described as suitable for production.

## Non-negotiable rules

1. Cryptographic operations delegate to maintained, reviewed provider libraries.
   AegisCrypt does not implement primitive algorithms.
2. No research module, optional research feature, or unreviewed algorithm is
   enabled by a release feature set.
3. Input headers and network peers cannot select arbitrary providers, parameters,
   or fallback behavior. Selection is a local allowlist fixed by the specification.
4. Unsupported identifiers fail closed. No silent downgrade, substitution, or
   compatibility retry is permitted.
5. A provider is not approved merely because its algorithm is standardized,
   widely used, or passes known-answer tests. The exact library version,
   configuration, composition, target platforms, and failure behavior require
   independent review.
6. Every shipped profile must have test vectors, interoperability evidence,
   dependency and license review, resource limits, error behavior, and a
   documented threat model.

## Implementation inventory (not an approved production allowlist)

The table describes code present in the repository. It does not authorize use
for real data.

| Function | Implementation inventory | Current release status |
|---|---|---|
| File AEAD | XChaCha20-Poly1305 through `chacha20poly1305`; file v1 fixes this profile | Draft construction; no production approval |
| General AEAD API | AES-256-GCM and XChaCha20-Poly1305 wrappers | Draft; nonce-store contract lacks a reviewed platform implementation |
| Password KDF | Argon2id through `argon2` | Draft profile; platform/performance and independent review pending |
| KDF | HKDF-SHA-256/SHA-512 through `hkdf` | Draft; compositions and contexts require review |
| Recipient wrapping | ML-KEM-768 plus X25519 hybrid composition | Unreviewed custom combiner; disabled for production |
| Messaging | Noise `XX` over X25519 in an AegisCrypt-specific profile | Unreviewed profile; not a production feature and not post-quantum |
| ML-DSA | Optional `ml-dsa-provider` feature | Disabled in release profile; provider and external KAT review pending |
| SLH-DSA | Identifier only; no provider | Unavailable; no fallback |

No certificate, FIPS validation, Common Criteria evaluation, or external
cryptographic approval is claimed. Release engineering must remove or disable
any feature that has not passed the gate; it must not relabel an implementation
inventory as an approved provider list.

## Promotion gate

Before any profile is approved, the release record must attach:

- exact specification revision and cryptographic dependency versions;
- independent cryptographic review of primitives, composition, nonce lifecycle,
  metadata binding, downgrade handling, and key lifecycle;
- independent application-security review of parsers, FFI, filesystem behavior,
  and relevant platform integration;
- known-answer, negative, boundary, fuzz, memory-safety, and cross-implementation
  interoperability results;
- per-target build and runtime evidence;
- SBOM, licenses, advisory scan, reproducible-build evidence, signatures, and
  independent sign-off.

Until that record exists, the product status remains **no production-approved
provider**.
