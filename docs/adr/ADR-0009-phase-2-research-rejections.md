# ADR-0009: Reject all Phase 2 original research candidates for production

- **Status:** Accepted
- **Date:** 2026-12-01
- **Deciders:** AegisCrypt maintainers
- **Supersedes:** none
- **Superseded by:** none

## Context

Phase 2 examined five original research streams: AC-Lattice, AC-Code,
AC-Nonlinear, AC-Hash, and AC-Hybrid. Each was specified at the mathematical level,
compared with prior art, and assessed against the Phase 1 literature and the
project's rules.

The project requires both a defensible security argument and a research advantage
before a construction can be considered a contribution. A novel-looking construction
with no proof is not enough, and a proven construction with no advantage is not enough
either.

## Decision

1. **Reject AC-Lattice-1, AC-Code-1, AC-Nonlinear-1, AC-Hash-1, and AC-Hybrid-1**
   as production candidates.
2. **Do not assign any of them an algorithm identifier**, format version, or SDK
   surface.
3. **Do not integrate any of them into `crates/`** or into the production
   specification tree. They remain research artifacts under `research/original/`.
4. **Do not describe any of them as secure, quantum-safe, or impossible to break.**
5. **Keep the production path unchanged:** standardized primitives from reviewed
   libraries, with hybrid key establishment following SP 800-227 / X-Wing / RFC 9954
   when Phase 2B or Phase 3 reaches that point.
6. **Reopen a stream only if** the evidence listed in
   `research/original/UNCERTAINTIES.md` and `research/original/REVIEW.md` is supplied
   and independently reviewed.

## Reasons

| Candidate | Rejection reason |
|---|---|
| AC-Lattice-1 | No new hardness result; both halves use MLWE; larger than X-Wing; composition proof absent |
| AC-Code-1 | No new code-family analysis; DFR and reaction attacks unresolved; BIKE/HQC already cover the space |
| AC-Nonlinear-1 | No product need; no cryptanalysis; immature security margin |
| AC-Hash-1 | Classical concatenation combiner; folklore proof only; no advantage |
| AC-Hybrid-1 | X-Wing and 2026 transcript-bound combiner work already cover it; no proof for the exact KDF |

Details are in `research/original/REVIEW.md`.

## Consequences

### Positive

- The production tree remains free of unproven cryptography.
- The project avoids the cost of implementing and maintaining candidates with no
  advantage.
- The research record is honest: formal definitions, prior art, and explicit gaps.
- Future work has a clear reopening condition instead of an open-ended claim.

### Negative

- Phase 2 produced no new production primitive. That is the correct outcome if none
  met the bar, but it means the research effort did not yield a deployable result.
- Some engineering effort in Phase 2B (validation and wrappers) is still required
  before the project can use even standardized primitives.

### Follow-up work

- Keep `research/original/` frozen unless a reopening condition is met.
- Use Phase 2B to validate the scaffold and add reviewed primitive wrappers.
- Add a CI check that the research documents remain linked and that no production
  crate imports `research/`.
- Revisit the open questions in `research/original/UNCERTAINTIES.md` only with new
  evidence.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Promote the most promising candidate (AC-Hybrid) | It is not novel, has no proof for its exact KDF, and X-Wing is better |
| Keep all candidates as "experimental" APIs | Users could mistake them for usable features; violates the research separation |
| Implement one candidate to "see if it works" | Implementation is not a security argument; it adds maintenance and misuse risk |
| Claim the constructions are secure because no attack is known | Absence of an attack is not evidence of security |

## References

- `research/original/README.md`
- `research/original/REVIEW.md`
- `research/original/UNCERTAINTIES.md`
- `specifications/PRODUCTION_VS_EXPERIMENTAL.md`
- `docs/adr/ADR-0003-reviewed-primitives-only.md`
- `docs/adr/ADR-0005-research-separation.md`
