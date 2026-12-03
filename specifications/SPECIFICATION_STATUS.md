# Specification status and versioning

- **Status:** Release policy; no cryptographic specification is approved as a
  stable production specification yet.
- **Scope:** Status labels, version identifiers, change control, and compatibility
  for AegisCrypt specifications.

## Status labels

| Label | Meaning |
|---|---|
| Draft | Implemented or proposed behavior may change; do not rely on interoperability or stability. |
| Review candidate | Frozen for independent review; still not approved for production. |
| Stable | Approved by the required independent review and release sign-off; compatibility obligations apply. |
| Deprecated | Still documented for reading old data, but new writes are disallowed on the stated schedule. |
| Retired | No implementation may read or write this version unless a documented recovery tool explicitly requires read-only support. |

Repository presence, tests, a release-candidate version string, or a public
source repository do not promote a specification. Only a signed release record
that names the exact specification revision and approving evidence can mark it
Stable.

## Versioning rules

- Wire formats use explicit major/minor identifiers. A reader rejects unknown
  major versions, unknown algorithms, reserved bits, and unsupported features;
  it never retries with a weaker algorithm.
- A minor version may add only explicitly optional fields that old readers are
  required to reject safely. It must not reinterpret existing bytes.
- SDK and ABI versions are independent of file-format versions. ABI changes
  that alter layout, ownership, calling convention, or error semantics require a
  major ABI version.
- A cryptographic profile is immutable once Stable. A security correction that
  changes bytes or meaning receives a new profile/version and migration notes.
- Every implementation change must identify the normative specification
  revision it implements. Test vectors are versioned and hash-listed.

## Current specification inventory

| Specification | Current status | Release use |
|---|---|---|
| File container v1 | Draft; independent format and filesystem review pending | No production use |
| Secure messaging profile | Draft; custom framing and lifecycle semantics unreviewed | Not exposed as a supported product feature |
| Key management | Draft; platform and envelope review pending | No production use |
| Rust SDK / C ABI | Development draft | No public package release |
| Algorithm/provider selection | No production-approved provider set | No production profile |

See the linked specifications for their full limits and open questions. This
document does not elevate any of them to Stable.
