# ADR-0006: Zeroizing secret types and no secrets in logs

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Key material and plaintext can leak through logs, panic messages, debug output,
error strings, core dumps, and accidental copies in memory. A file-encryption tool
that leaks keys is worse than no tool.

## Decision

1. Secret material is represented by dedicated types (for example `SecretBytes`)
   that:
   - zeroize on drop,
   - are not `Clone` or `Copy` by default,
   - implement `Debug` without contents,
   - provide constant-time equality,
   - avoid panic paths on invalid input.
2. Secret bytes MUST NOT appear in logs, error messages, `Display`, `Debug`,
   telemetry, or test snapshots.
3. Comparison of secrets and authentication tags MUST use constant-time
   comparison.
4. Where a key must persist, storage goes through the OS key store
   (`aegis-keymanager`), not plain files.
5. Zeroization is best effort in the presence of a compromised OS; the threat model
   states this limitation explicitly.

## Consequences

### Positive

- Fewer accidental disclosures through diagnostics.
- Consistent handling across crates and SDKs.
- Auditable invariant: secrets have a small number of representations.

### Negative

- Some ergonomic cost (no `Clone`, fallible construction).
- FFI and language SDKs must copy carefully at the boundary.
- Compiler optimizations can defeat naive wiping; a reviewed zeroization crate is
  required.

### Follow-up work

- Apply the same policy to keys in `aegis-keymanager` and in SDK wrappers.
- Add tests that assert secrets never appear in `Debug` output.
- Document the FFI copy and wipe contract.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Plain `Vec<u8>` / `String` for keys | No wipe guarantee; easy to clone and log |
| Encrypt keys in memory with a global key | Adds a key-management problem without removing exposure |
| Rely on OS memory protection only | Insufficient and platform-dependent |

## References

- `crates/aegis-core/src/secret.rs`
- `docs/SECURE_DEVELOPMENT_POLICY.md`
