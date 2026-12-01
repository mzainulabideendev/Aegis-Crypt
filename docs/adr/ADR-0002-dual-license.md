# ADR-0002: Dual license MIT OR Apache-2.0

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

AegisCrypt is intended as an open-source-first ecosystem used by individuals,
companies, and applications with diverse licensing constraints. Cryptography also
raises patent questions that permissive licenses do not all address. The Rust
ecosystem has a strong convention of dual MIT/Apache-2.0 licensing.

## Decision

The project is dual-licensed under **MIT OR Apache-2.0**, at the user's option.
The `Cargo.toml` workspace declares `license = "MIT OR Apache-2.0"`. The full texts
are `LICENSE-MIT` and `LICENSE-APACHE`. Contributions are accepted under the same
terms via DCO sign-off, without a separate CLA.

## Consequences

### Positive

- Permissive use in open-source and proprietary applications.
- Apache-2.0 provides an express patent grant; MIT offers maximum compatibility.
- Matches Rust ecosystem expectations and most dependencies.

### Negative

- Two texts to maintain and check in dependency review.
- Apache-2.0 is incompatible with some licenses (e.g., GPLv2-only) for distributors
  who choose it; the MIT option mitigates this.
- No trademark grant is implied.

### Follow-up work

- Keep `deny.toml` license allowlist in sync with shipped dependencies.
- Confirm copyright holder identity before a tagged release.
- Consider a trademark policy before branding and app-store distribution.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| MIT only | No express patent grant |
| Apache-2.0 only | Incompatible with some downstream licenses; less common in Rust |
| GPL/AGPL | Restricts adoption in proprietary applications |
| Public domain / Unlicense | Weak patent and warranty clarity in some jurisdictions |

## References

- `docs/LICENSE_DECISION.md`
- `LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`
