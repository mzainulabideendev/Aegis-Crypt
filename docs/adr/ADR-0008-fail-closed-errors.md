# ADR-0008: Typed fail-closed errors, no panics in libraries

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Cryptographic code must fail closed: on any unexpected condition it should refuse
to produce output rather than emit unauthenticated or partially correct data.
Panics are especially dangerous across FFI and in servers, and stringly typed
errors make it easy to leak secrets or mishandle failures.

## Decision

1. Library crates return a typed `Result<T, AegisError>`; they do not panic on
   invalid input, I/O errors, or RNG failure.
2. Errors never contain secret material.
3. Authentication failures are a distinct, non-retryable error
   (`AuthenticationFailed`); callers MUST NOT return partial plaintext.
4. `unwrap`, `expect`, and indexing that can panic are forbidden in library code
   except where a documented invariant makes them impossible, and then only with a
   comment.
5. Panics MUST NOT cross the C ABI; `aegis-ffi` catches and converts them to error
   codes.
6. Release builds use `panic = "abort"`; correctness must not depend on unwinding.
7. Errors are classified so callers can distinguish misuse, unsupported input,
   cryptographic failure, and environmental failure.

## Consequences

### Positive

- Predictable, testable failure behavior.
- No panic-based information leaks or process aborts from malformed input.
- Safer FFI and server integration.

### Negative

- More verbose signatures and error plumbing.
- Some convenience patterns (indexing, `unwrap`) are unavailable.

### Follow-up work

- Add lints that deny `unwrap_used` and `expect_used` in library crates.
- Add fuzz targets that assert error returns instead of panics.
- Document the error-to-SDK mapping.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Panic on invalid input | Aborts processes; unsafe across FFI; hard to recover |
| `Box<dyn Error>` everywhere | Loses classification; easier to leak context |
| Silent fallback to plaintext or weaker mode | Violates fail-closed and downgrade rules |

## References

- `crates/aegis-core/src/error.rs`
- `specifications/SECURITY_OBJECTIVES.md`
