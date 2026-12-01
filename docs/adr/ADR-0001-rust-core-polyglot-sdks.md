# ADR-0001: Rust core with a C ABI and polyglot SDKs

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

AegisCrypt targets desktop, mobile, server, CLI, and several language ecosystems
(.NET, Python, Kotlin/JVM, Swift, C++). Implementing cryptographic logic separately
in each language would multiply the attack surface, diverge behavior, and make
constant-time and memory-safety review impractical. The project also needs a
language that can produce native libraries for all target platforms and that has a
mature cryptographic ecosystem.

## Decision

1. The single source of truth for cryptographic behavior is a **Rust workspace**
   under `crates/`.
2. Cross-language access is provided through **one stable C ABI** in
   `crates/aegis-ffi`. SDKs in other languages call this ABI; they do not
   reimplement cryptography.
3. The **wire format is language-neutral** and specified in `specifications/`, so
   independent implementations can interoperate and be tested differentially.
4. Applications (`applications/`) are thin clients over the core. They must not
   contain cryptographic logic.
5. The C ABI is treated as a security boundary: no panics across FFI, explicit
   ownership rules, length-checked buffers, and no secret material in error
   strings.

## Consequences

### Positive

- One implementation to review, fuzz, and audit.
- Memory safety for most code; `unsafe` is confined to the FFI layer.
- Consistent behavior and error taxonomy across platforms.
- A language-neutral format enables third-party implementations.

### Negative

- Rust toolchain and cross-compilation complexity for mobile and .NET.
- The FFI boundary adds unsafe code and ABI-stability obligations.
- Language SDKs must translate error types and manage native lifetimes carefully.

### Follow-up work

- Define the C ABI ownership and error contract before Phase 6.
- Add cross-language interoperability and differential tests.
- Document supported targets and build instructions per platform.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Separate native implementations per language | Multiplies attack surface and review cost; behavior drift |
| Pure C core | Memory-safety risk for security-critical code |
| WebAssembly-only core | Poor fit for files, OS key stores, and mobile |
| Rust-only, no FFI | Excludes most target ecosystems |

## References

- `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`
- `specifications/FILE_FORMAT_REQUIREMENTS.md`
- `crates/aegis-ffi`
