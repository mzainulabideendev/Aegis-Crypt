# Known Limitations

- **Status:** Consolidated limitations for reviewers and users.
- **Related:** [`../../specifications/THREAT_MODEL.md`](../../specifications/THREAT_MODEL.md) §7–8,
  [`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md),
  [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md)

> A limitation listed here is not a minor disclaimer. Some are release blockers.
> None is waived by internal testing.

## 1. Assurance limitations

- **No independent audit.** No external cryptographer or application security
  auditor has reviewed the code. A package existing is not a review.
- **No certification.** No FIPS 140, Common Criteria, ISO, or other certification
  exists or is claimed.
- **No external findings.** The findings register contains no external audit
  finding because no audit occurred.
- **No completed fuzzing campaign.** Harnesses exist; results do not.
- **No dynamic memory-safety run.** Miri/ASan/TSan were not run on the preparation
  host.
- **No local advisory scan.** `cargo-audit`/`cargo-deny` are configured in CI but
  were not run locally.
- **Reproducibility is same-host only.** Independent rebuild and signed
  provenance are not established.
- **Self-authored tests.** Phase 10 tests were written by the implementation
  authors; shared assumptions are not independently challenged.

## 2. Cryptographic limitations

- **Hybrid combiner is custom.** The X25519 + ML-KEM-768 HKDF combiner is
  AegisCrypt-specific and has no independent security argument.
- **No proof of hybrid security.** The claim that security holds if either
  component holds is an intent, not a proven theorem.
- **ML-KEM/ML-DSA providers are pre-1.0.** Maturity and review burden are higher
  than mature symmetric backends.
- **ML-DSA is optional and not production-approved.** It is default-off and has no
  external KAT in this workspace.
- **SLH-DSA is unavailable.** There is no provider and no fallback.
- **Key commitment is a local construction.** Its soundness is unproven.
- **Counter nonces depend on storage.** Reuse after rollback, restore, or
  concurrent reservation is a deployment hazard; no production store is included.
- **Constant-time behavior is not verified.** The timing harness is coarse,
  debug-profile, single-algorithm, and single-host.
- **Compiler/hardware paths are not analyzed.** AES-NI/SIMD/fallback dispatch and
  secret-dependent code generation are unverified.

## 3. Protocol limitations

- **No post-quantum messaging.** The Noise handshake is X25519 only.
- **Custom framing and rotation.** The AegisCrypt profile is unreviewed.
- **Traffic analysis is out of scope.** Sizes, timing, message counts, session
  lifetime, and communication existence are observable.
- **Identity verification is caller-driven.** Unverified mode is unauthenticated.
- **Reliable transport required.** Loss/reordering requires a new handshake.
- **Resume is not proof of prior delivery.**
- **Relay/server trust.** A relay can deny service and observe metadata.
- **Endpoint compromise defeats the protocol.**

## 4. File-format and filesystem limitations

- **Metadata is partly visible.** Recipient IDs, profile, chunk size, ciphertext
  size, and approximate plaintext size are observable. Paths are encrypted.
- **No random access, multi-recipient container, rekeying, or in-place
  replacement in v1.**
- **No whole-tree transaction.** Folder operations commit one file at a time.
- **No symlink or special-file preservation.** Symlinks and non-regular files are
  rejected.
- **Directory race is caller responsibility.** Use directories not writable by
  hostile principals.
- **Hard-link publication is required.** Filesystems without it fail; no weaker
  fallback.
- **No cross-implementation conformance.** Vectors are local regression vectors.
- **No physical secure deletion.**

## 5. Key-management limitations

- **Platform protection is uneven.** Windows DPAPI was tested; Apple Keychain,
  Linux Secret Service, and Android Keystore were not exercised here.
- **Android requires a host bridge.** No built-in JNI/Keystore binding.
- **Clock-dependent validity.** A wrong clock yields wrong status.
- **Live-user token defeats device sealing.**
- **Backups are not rollback-protected by themselves.**
- **Recovery does not restore nonce counters.**
- **Secure deletion is best effort.**

## 6. SDK and platform limitations

- **Language wrappers are source drafts.** Kotlin, Swift, and C++ toolchains were
  unavailable on the preparation host.
- **No packages or native binaries published.**
- **C ABI review pending.** Pointer/length/ownership contracts are application
  security scope.
- **Cross-platform runtime support not established.**

## 7. Supply-chain and process limitations

- **Advisory status unknown locally.** CI configuration is not a scan result.
- **SBOM is not schema-validated or signed.**
- **No signed release or provenance attestation.**
- **No protected-branch/review evidence in this package.**
- **No external reviewer has validated the release blockers.**

## 8. Experimental and research

- **All original research candidates were rejected for production.**
- **No research code is imported by production crates.**
- **No experimental algorithm is enabled in a production profile.**
- **Internal tests do not promote research to production.**

## 9. User-facing limitations

- **Do not use AegisCrypt to protect real data.**
- **Encryption is not a backup.**
- **Lost keys mean lost data.**
- **Weak passwords remain weak.**
- **Compromised endpoints are out of scope.**
- **Metadata can reveal sensitive facts even when content is encrypted.**
