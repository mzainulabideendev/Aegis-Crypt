# ADR-0007: Documentation-first phase gates

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Cryptographic projects often accumulate code before their threat model, format,
and security objectives are written down. That ordering makes it easy to ship
features whose guarantees were never defined and impossible to tell whether a
change weakens security.

## Decision

Work is organized into phases. Each phase has:

- a written scope and deliverables,
- explicit exit criteria,
- a review gate before the next phase starts.

**Phase 0** produces the charter, threat model, security objectives, architecture,
format requirements, research charter, policies, and ADRs. No original encryption
algorithm is implemented in Phase 0. Later phases may not begin until the prior
gate is approved.

Documentation is treated as part of the product: broken links, missing required
files, and absolute security claims fail CI.

## Consequences

### Positive

- Security requirements exist before code.
- Reviewers can check implementation against a written contract.
- Fewer late-stage design reversals.

### Negative

- Slower start; documentation can lag behind implementation if not maintained.
- Adds process overhead for small changes.

### Follow-up work

- Keep `docs/ROADMAP.md` as the source of truth for phase status.
- Require ADRs for decisions that change guarantees or formats.
- Automate the documentation checks in CI.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Code-first, document later | Guarantees get reverse-engineered from behavior |
| Lightweight README only | Insufficient for threat modeling and audit preparation |
| No phase gates | Scope creep and premature releases |

## References

- `docs/ROADMAP.md`
- `docs/SECURE_DEVELOPMENT_POLICY.md`
