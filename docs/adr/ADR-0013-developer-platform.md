# ADR-0013: Versioned C ABI as the polyglot SDK boundary

- **Status:** Accepted for the Phase 8 implementation draft; release approval remains pending
- **Date:** 2026-12-02
- **Deciders:** AegisCrypt maintainers

## Context

Phase 8 requires a Rust API, C ABI, and bindings for .NET, Python, Kotlin,
Swift, and C++. The file engine already provides bounded, authenticated
file operations, while language-specific cryptographic implementations would
duplicate sensitive logic and risk format divergence. The file format and
recipient hybrid construction have not been independently reviewed.

## Decision

Keep the Rust file engine authoritative. Add a narrow safe Rust facade and a
versioned C ABI; all foreign-language bindings delegate file operations to
that ABI. The public surface selects only the fixed v1 password-wrapping or
single-recipient hybrid profile. Inputs are explicit, errors are categorical,
and file output retains no-clobber publication and authenticate-before-publish
semantics.

No low-level nonce/key operation, caller-selected provider negotiation, or
plaintext field-encryption API is added. Do not publish any binding until the
underlying format, ABI, platform support, and packages pass the release gates
in `docs/DEVELOPER_PLATFORM.md`.

## Consequences

- The container implementation is shared across languages, reducing format
  duplication.
- The ABI introduces an unsafe pointer boundary; every call requires exact
  buffer lengths and valid memory. Rust-side pointer checks cannot validate
  arbitrary foreign pointers.
- Foreign languages depend on matching native binaries and toolchain/platform
  builds. A source wrapper alone is not a supported platform.
- Cross-language tests must consume shared vectors and reject tampering; current
  local validation does not cover every language or target.
- The pre-existing Phase 4/5/7 cryptographic and protocol review gaps remain
  release blockers.

## Alternatives

- Reimplement file parsing and cryptography in each language: rejected because
  it duplicates sensitive implementation and can diverge from the canonical
  Rust format.
- Expose raw cryptographic primitives to each SDK: rejected because the
  requested developer surface needs high-level file operations and safer
  defaults.
- Publish wrappers before the Rust profile review: rejected by the explicit
  no-publish requirement.

## References

- [`DEVELOPER_PLATFORM.md`](../DEVELOPER_PLATFORM.md)
- [`ADR-0001-rust-core-polyglot-sdks.md`](ADR-0001-rust-core-polyglot-sdks.md)
- [`AEGISCRYPT_FILE_FORMAT_V1.md`](../../specifications/AEGISCRYPT_FILE_FORMAT_V1.md)
