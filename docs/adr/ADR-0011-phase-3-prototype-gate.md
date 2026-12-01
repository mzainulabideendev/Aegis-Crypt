# ADR-0011: Phase 3 prototype track requires an approved candidate

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

A Phase 3 request asked for experimental cryptographic prototypes, with the rule that
only research candidates approved at the end of Phase 2 may be implemented. Phase 2A
rejected all five original candidates, and ADR-0009 records that none was promoted or
approved for production. No ADR approved any candidate for experimental prototyping
either.

Phase 2B also remains implementation-complete but review-pending: GitHub CI, fuzz
runs, and two-reviewer approval are outstanding. The roadmap's own Phase 3 (key
derivation and encapsulation) is a different, production-oriented phase and cannot
start yet.

Implementing a rejected candidate anyway would conflict with the Phase 2 decision and
risk creating an artifact that looks approved.

## Decision

1. The experimental prototype track remains **closed**.
2. No Phase 2 candidate is approved for Phase 3 prototyping.
3. No prototype source, vectors, benchmarks, or attack scripts are added under these
   conditions.
4. A future prototype requires a **new ADR** that names the candidate, states the
   research question, defines the specification and evidence plan, and limits the work
   to `research/prototypes/`.
5. Every prototype must carry an `EXPERIMENTAL — NOT FOR PRODUCTION` warning, reject
   real-data use, and remain unreachable from `crates/`.
6. Completion of a prototype does not approve production use; promotion still requires
   the gate in `specifications/PRODUCTION_VS_EXPERIMENTAL.md`.
7. The requested prototype track is documented separately from the roadmap's numbered
   Phase 3 (key derivation and encapsulation), which remains not started.

## Consequences

### Positive

- The Phase 2 rejection decision stays coherent.
- No misleading experimental artifact is created.
- The evaluation method and gate are recorded before any code exists, reducing
  after-the-fact justification.
- Production isolation remains unchanged.

### Negative

- The Phase 3 request produces no prototype, vectors, or measurements.
- Contributors who wanted to experiment must first write and review an ADR.
- The phase numbering now has two distinct meanings: the roadmap's production Phase 3
  and the requested experimental-prototype track. Reports must name which one they
  mean.

### Follow-up

- If maintainers want to prototype a rejected candidate, record a new ADR naming it
  and follow `research/prototypes/EVALUATION_PROTOCOL.md`.
- Complete the Phase 2B review gate before starting the roadmap's Phase 3.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Prototype all five rejected candidates | Violates the approval rule and the Phase 2 decision |
| Prototype the "most promising" rejected candidate | No candidate was designated; choosing one would be an unreviewed approval |
| Treat standardized primitives as research candidates | They are already approved production backends; prototyping them adds no research value |
| Start the roadmap's Phase 3 (KDF/KEM) instead | It is a different phase and is blocked by the Phase 2B review gate |
| Skip documentation and say nothing | Loses the audit trail and invites accidental implementation |

## References

- `docs/adr/ADR-0009-phase-2-research-rejections.md`
- `docs/adr/ADR-0003-reviewed-primitives-only.md`
- `docs/adr/ADR-0005-research-separation.md`
- `docs/adr/ADR-0007-docs-first-phase-gates.md`
- `research/original/REVIEW.md`
- `research/prototypes/README.md`
- `research/prototypes/CANDIDATE_EVALUATION_MATRIX.md`
- `research/prototypes/EVALUATION_PROTOCOL.md`
- `research/prototypes/NEGATIVE_RESULTS.md`
- `docs/PHASE_3_PROTOTYPE_REPORT.md`
- `specifications/PRODUCTION_VS_EXPERIMENTAL.md`
