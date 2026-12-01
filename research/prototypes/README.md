# Phase 3 — Experimental Cryptographic Prototypes

> **EXPERIMENTAL — NOT FOR PRODUCTION.** Nothing in this directory may encrypt real
> user data, be imported by `crates/`, be added to an algorithm registry, or be
> described as secure. The Phase 3 prototype track is **closed**: no candidate was
> approved for prototyping at the end of Phase 2, so this directory contains **no
> prototype implementation, test vectors, benchmarks, or attack scripts**.

- **Status:** Blocked at the approval gate (no approved candidate)
- **Date:** 2026-12-01
- **Inputs:** [`../original/REVIEW.md`](../original/REVIEW.md),
  [`../original/UNCERTAINTIES.md`](../original/UNCERTAINTIES.md),
  [`../../docs/adr/ADR-0009-phase-2-research-rejections.md`](../../docs/adr/ADR-0009-phase-2-research-rejections.md)
- **Decision:** [`../../docs/adr/ADR-0011-phase-3-prototype-gate.md`](../../docs/adr/ADR-0011-phase-3-prototype-gate.md)
- **Report:** [`../../docs/PHASE_3_PROTOTYPE_REPORT.md`](../../docs/PHASE_3_PROTOTYPE_REPORT.md)

## 1. Why this directory is empty of prototypes

Phase 2A evaluated five original candidates. Each was **rejected** for production and
none was accepted as a novel research contribution worth pursuing now:

| Candidate | Phase 2 verdict | Approved for Phase 3? |
|---|---|---|
| AC-Lattice-1 | Rejected | No |
| AC-Code-1 | Rejected | No |
| AC-Nonlinear-1 | Rejected | No |
| AC-Hash-1 | Rejected as an original primitive | No |
| AC-Hybrid-1 | Rejected as novel research | No |

The task rule is to implement **only** candidates approved at the end of Phase 2. No
candidate meets that condition. Implementing a rejected candidate would contradict
the Phase 2 decision and could create a misleading "almost secure" artifact. The
correct Phase 3 output is therefore a documented gate block, not code.

Phase 2B is also not fully complete: CI execution, fuzz runs, and two-reviewer
approval remain outstanding. See
[`../../docs/PHASE_2B_REPORT.md`](../../docs/PHASE_2B_REPORT.md).

## 2. Documents

| Document | Purpose |
|---|---|
| [`CANDIDATE_EVALUATION_MATRIX.md`](CANDIDATE_EVALUATION_MATRIX.md) | Approval status and evaluation status for every Phase 2 candidate |
| [`EVALUATION_PROTOCOL.md`](EVALUATION_PROTOCOL.md) | Reproducible methodology to use **if** a candidate is later approved |
| [`NEGATIVE_RESULTS.md`](NEGATIVE_RESULTS.md) | Negative-result record for the blocked phase |

## 3. Rules if this track is reopened

A candidate may be prototyped here only after all of the following:

1. A new ADR explicitly approves **experimental prototyping** (not production) of a
   named candidate and states the research question.
2. The candidate has a written specification with explicit assumptions, parameters,
   and falsifiable claims.
3. The prototype is a separate workspace or package under `research/prototypes/`; it
   must not be a dependency of any crate in `crates/`.
4. Every public API carries an `EXPERIMENTAL` warning and refuses to run on data
   marked as real or production input by the harness.
5. Test vectors and measurements are reproducible from documented commands on stated
   hardware and tool versions.
6. Negative results, failed tests, and attacks are recorded even when inconvenient.
7. No `AlgorithmId`, container format, released artifact, or production claim changes
   without the separate promotion gate in
   [`../../specifications/PRODUCTION_VS_EXPERIMENTAL.md`](../../specifications/PRODUCTION_VS_EXPERIMENTAL.md).

## 4. Evidence standard

Passing correctness tests, avalanche measurements, or statistical test suites is
**exploratory evidence**, not a security proof. No amount of measurement promotes a
candidate to production. Formal security evidence requires a written argument with
explicit assumptions, reductions or cryptanalysis, and independent review.

## 5. Safety

- Never use real user data or real keys in any experiment.
- Never import research code from a production crate.
- Never present a prototype as a product or a security guarantee.
- If a prototype is dangerous, remove it from the main branch rather than leaving it
  available by default.
