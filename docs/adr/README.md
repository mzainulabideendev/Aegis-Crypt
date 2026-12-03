# Architecture Decision Records

An Architecture Decision Record (ADR) captures a decision that is expensive to
reverse, together with the context and consequences. ADRs are immutable once
accepted: to change a decision, add a new ADR that supersedes the old one.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](ADR-0001-rust-core-polyglot-sdks.md) | Rust core with a C ABI and polyglot SDKs | Accepted |
| [0002](ADR-0002-dual-license.md) | Dual license: MIT OR Apache-2.0 | Accepted |
| [0003](ADR-0003-reviewed-primitives-only.md) | Production cryptography from reviewed libraries only | Accepted |
| [0004](ADR-0004-versioned-identifiers.md) | Versioned algorithm identifiers and formats | Accepted |
| [0005](ADR-0005-research-separation.md) | Separate research from production code | Accepted |
| [0006](ADR-0006-secret-handling.md) | Zeroizing secret types and no secrets in logs | Accepted |
| [0007](ADR-0007-docs-first-phase-gates.md) | Documentation-first phase gates | Accepted |
| [0008](ADR-0008-fail-closed-errors.md) | Typed fail-closed errors, no panics in libraries | Accepted |
| [0009](ADR-0009-phase-2-research-rejections.md) | Reject all Phase 2 original research candidates for production | Accepted |
| [0010](ADR-0010-primitive-backends.md) | Primitive backends and exact version pinning | Accepted |
| [0011](ADR-0011-phase-3-prototype-gate.md) | Phase 3 prototype track requires an approved candidate | Accepted |
| [0012](ADR-0012-secure-messaging.md) | Secure messaging on Noise `XX` via `snow` | Accepted |
| [0013](ADR-0013-developer-platform.md) | Versioned C ABI as the polyglot SDK boundary | Accepted |
| [0014](ADR-0014-msrv-1.87-security-updates.md) | Raise MSRV for cryptographic dependency security updates | Accepted |

## Format

Each record uses [`template.md`](template.md):

- **Status**: Proposed, Accepted, Superseded, or Deprecated
- **Date**: decision date (ISO 8601)
- **Context**: the forces at play
- **Decision**: what was chosen
- **Consequences**: positive, negative, and follow-up work
- **Alternatives**: what was rejected and why
- **References**: related documents

## Adding an ADR

1. Copy `template.md` to `ADR-NNNN-short-title.md` using the next number.
2. Fill in every section; do not leave placeholders.
3. Open a pull request. Cryptographic or format decisions require two reviewers.
4. On acceptance, add the ADR to the index above and update any superseded record.
