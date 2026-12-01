# ADR-0005: Separate research from production code

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

AegisCrypt wants to support serious cryptographic research without exposing users
to unproven constructions. Research code and production code have different
quality bars, review standards, and failure consequences. Mixing them creates a
constant risk that an experiment is mistaken for a product.

## Decision

1. Original research lives under `research/`, organized by family
   (`lattice/`, `code_based/`, `hash_based/`, `nonlinear/`, `hybrid/`,
   `mathematics/`, `security_proofs/`, `attack_analysis/`).
2. Production code lives under `crates/` and `specifications/`.
3. Production **MUST NOT** depend on `research/` code. This is enforced by CI and
   by review.
4. Experimental constructions are never added to the `AlgorithmId` registry or
   any released format.
5. Research artifacts must be labeled experimental, state assumptions, and include
   reproducible experiments and negative results.
6. Promotion from research to production requires the gate in
   `specifications/PRODUCTION_VS_EXPERIMENTAL.md`, including independent review.

## Consequences

### Positive

- Users cannot accidentally deploy unproven cryptography as if it were reviewed.
- Research can be exploratory without weakening production guarantees.
- Clear communication about what is and is not trustworthy.

### Negative

- Some duplicated effort between prototype and production code.
- Researchers may feel constrained by production rules.
- Enforcement requires tooling, not just documentation.

### Follow-up work

- Add a CI check that forbids production crates from depending on `research/`.
- Add an experimental banner to every research README.
- Define the review panel and evidence required for promotion.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Single tree with feature flags | Easy to enable experiments in production by mistake |
| Separate repository | Harder to keep specs, tests, and research aligned |
| Allow research in production behind "beta" | Users still store real data under weak guarantees |

## References

- `research/RESEARCH_CHARTER.md`
- `specifications/PRODUCTION_VS_EXPERIMENTAL.md`
