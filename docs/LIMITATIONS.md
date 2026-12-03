# Current limitations

**AegisCrypt is unreleased, unaudited, and not production-ready. Do not use it
to protect important or irreplaceable data.**

## Cryptographic and format limitations

- The file format v1, managed AEAD contexts/nonces, password and recipient
  wrappers, hybrid X25519 + ML-KEM construction, key-management envelopes, and
  Noise application profile are implementation drafts without independent
  review.
- There is no production-approved cryptographic provider profile.
- ML-DSA is optional and disabled by default; its provider is pre-1.0 and lacks
  an external KAT in this workspace. SLH-DSA has no provider. Do not claim
  either as a supported product operation.
- The recipient hybrid combiner is custom and unreviewed. Messaging uses
  X25519 and is not post-quantum.
- No FIPS, Common Criteria, ISO, or other certification is claimed.

## Product and platform limitations

- No platform or version is production-supported; there are no signed release
  packages or published SDK packages.
- Desktop functionality is development-only password file and folder
  processing. Folder output is per-file atomic, not a whole-folder transaction;
  completed files can remain after a later failure.
- Android and iOS hosts have no packaged per-architecture Rust library or safe
  scoped-storage bridge. Cryptographic operations are disabled on mobile.
- Recipient management, persistent key-store integration across targets,
  secure messaging, mobile operations, arbitrary batch workflows, and
  platform-specific recovery are unavailable or incomplete.
- A compromised endpoint, malicious operating system, weak/lost passwords,
  forgotten keys, and metadata or traffic analysis are outside the protection
  guarantees. Encryption is not a substitute for backups.

See the [threat model](../specifications/THREAT_MODEL.md), [release blockers](../audits/phase-11/RELEASE_BLOCKERS.md),
and [platform matrix](../release/SUPPORTED_PLATFORMS.md).
