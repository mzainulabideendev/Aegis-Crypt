# Phase 3 Report — Experimental Cryptographic Prototypes

- **Date:** 2026-12-01
- **Status:** Blocked at the approval gate; **no prototype implemented**
- **Scope:** requested experimental prototype track, not the roadmap's Phase 3 (key
  derivation and encapsulation)
- **Related:** [`ADR-0009`](adr/ADR-0009-phase-2-research-rejections.md),
  [`ADR-0011`](adr/ADR-0011-phase-3-prototype-gate.md),
  [`PHASE_2B_REPORT.md`](PHASE_2B_REPORT.md),
  [`../research/prototypes/README.md`](../research/prototypes/README.md)

> This report records a gate decision. It is not a security evaluation, an audit, or a
> production-readiness claim.

## 1. Summary

The request was to implement Phase 3 experimental prototypes for research candidates
approved at the end of Phase 2. **No candidate was approved.** Phase 2A rejected all
five candidates, and ADR-0009 records that none was promoted or approved for
production. No later decision approved any of them for experimental prototyping.

Consequently, this phase produced **no prototype source code, test vectors,
correctness tests, parameter-validation tests, benchmarks, or attack scripts**. It
produced the gate record, the candidate evaluation matrix, the evaluation protocol,
the negative-result record, and this report. That is the compliant outcome, not an
omission.

Phase 2B is also not fully complete: GitHub CI execution, fuzz runs, and two-reviewer
approval remain outstanding.

## 2. Gate check

| Condition | Status | Evidence |
|---|---|---|
| A candidate is approved for Phase 3 prototyping | **Not met** | [`ADR-0009`](adr/ADR-0009-phase-2-research-rejections.md); [`REVIEW.md`](../research/original/REVIEW.md) |
| Phase 2B exit criteria are met | **Not met** | [`PHASE_2B_REPORT.md`](PHASE_2B_REPORT.md) |
| A candidate has a written specification and falsifiable research question for this phase | **Not met** | No approved candidate |
| Prototype isolation rules exist | **Met** | `research/prototypes/README.md`, existing isolation checks |
| An evaluation protocol exists for future use | **Met** | `research/prototypes/EVALUATION_PROTOCOL.md` |

The first condition is decisive: the task rule allows implementing only approved
candidates.

## 3. Candidate approval status

| Candidate | Phase 2 verdict | Approved for Phase 3 | Prototype |
|---|---|---|---|
| AC-Lattice-1 | Rejected | No | None |
| AC-Code-1 | Rejected | No | None |
| AC-Nonlinear-1 | Rejected | No | None |
| AC-Hash-1 | Rejected as an original primitive | No | None |
| AC-Hybrid-1 | Rejected as novel research | No | None |

Detailed rationale and reopen conditions are in
[`CANDIDATE_EVALUATION_MATRIX.md`](../research/prototypes/CANDIDATE_EVALUATION_MATRIX.md).

## 4. Deliverables

| Requested deliverable | Status | Location or reason |
|---|---|---|
| Source code | **Not produced** | No approved candidate |
| Test vectors | **Not produced** | No prototype |
| Correctness tests | **Not produced** | No prototype |
| Parameter validation | **Not produced** | No prototype |
| Benchmarks | **Not produced** | No prototype |
| Experimental attack scripts | **Not produced** | No prototype |
| Candidate evaluation matrix | Produced | [`CANDIDATE_EVALUATION_MATRIX.md`](../research/prototypes/CANDIDATE_EVALUATION_MATRIX.md) |
| Evaluation method | Produced | [`EVALUATION_PROTOCOL.md`](../research/prototypes/EVALUATION_PROTOCOL.md) |
| Negative results | Produced | [`NEGATIVE_RESULTS.md`](../research/prototypes/NEGATIVE_RESULTS.md) |
| Experimental warnings | Produced | Banner on every prototype-track document |

## 5. Requested evaluation dimensions

All dimensions are **not evaluated** because no prototype exists. A blank cell would
hide that fact, so the status is stated explicitly.

| Dimension | Status | Notes |
|---|---|---|
| Encryption/decryption correctness | Not evaluated | No implementation or vectors |
| Key sensitivity | Not evaluated | No implementation |
| Parameter sensitivity | Not evaluated | No implementation |
| Avalanche behaviour | Not evaluated | No implementation |
| Statistical output properties | Not evaluated | No implementation |
| Differential characteristics | Not evaluated | No implementation; applicability varies by design |
| Linear characteristics | Not evaluated | No implementation; applicability varies by design |
| Algebraic structure | Not evaluated | No implementation |
| Performance | Not benchmarked | No implementation |
| Memory behaviour | Not measured | No implementation |
| Known attacks and implementation weaknesses | Literature recorded in Phase 2 only | No new analysis or implementation evidence |

## 6. Exploratory measurements versus formal evidence

- **Exploratory measurements produced:** none.
- **Formal security evidence produced:** none.
- **Proof status:** unchanged from Phase 2; no candidate has a security proof.
- **Review status:** no independent review of a prototype, because no prototype exists.

The evaluation protocol specifies how future measurements would be labeled and why
they cannot be promoted to formal evidence. A statistical suite pass, an avalanche
average near 50%, or a benchmark result is not a security argument.

## 7. Why no rejected candidate was prototyped "for completeness"

- It would contradict ADR-0009 and the Phase 2 review.
- It would create code that could be mistaken for an approved design.
- It would spend effort on constructions with no accepted research question.
- It would risk accidental use of experimental cryptography.
- It would blur the line between a negative result and an implicit endorsement.

The project's research charter explicitly treats a documented negative result as a
success.

## 8. Isolation and warnings

- No file under `research/prototypes/` is referenced by any crate in `crates/`.
- No `AlgorithmId`, container format, or production API changed.
- Every prototype-track document carries the `EXPERIMENTAL — NOT FOR PRODUCTION`
  banner.
- The existing repository check rejects production dependencies on `research/` and
  now also checks the prototype-track banners.

## 9. Relationship to the roadmap's Phase 3

The roadmap's numbered Phase 3 is **key derivation and encapsulation**
(`aegis-kdf`, `aegis-kem`): Argon2id parameters, an HKDF key schedule, and an
X25519 + ML-KEM-768 hybrid. That phase is separate from this experimental-prototype
track and remains **not started**. Starting it requires the Phase 2B review gate to
close and its own approval.

Naming the two efforts "Phase 3" in the same conversation is ambiguous; future
reports must state which track they mean.

## 10. What would unblock this track

1. A new ADR approving experimental prototyping of a named candidate, with a research
   question and evidence plan.
2. A written specification with parameters, encodings, and failure behaviour.
3. Completion of the Phase 2B exit criteria, or a recorded, time-boxed maintainer
   exception with its risks.
4. A pre-registered evaluation plan derived from
   [`EVALUATION_PROTOCOL.md`](../research/prototypes/EVALUATION_PROTOCOL.md).
5. A commitment to publish failed experiments and negative results.

## 11. Limitations

- No implementation means no empirical claim can be made about any candidate.
- No independent review was performed for this phase.
- The Phase 2 rejection rationale is literature- and proof-based, not experimental.
- The evaluation protocol is untested against a real prototype.
- CI was not executed on GitHub for this change; only local repository checks ran.

## 12. Decision

**Phase 3 (experimental prototype track) is stopped at the gate. No candidate is
approved, no prototype is implemented, and no production path changes.** Work may
resume only through the procedure in ADR-0011.
