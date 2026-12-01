# Negative Results — Phase 3 Prototype Track

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This is a record of a blocked phase, not an
> evaluation of any algorithm's mathematics.

- **Date:** 2026-12-01
- **Scope:** requested Phase 3 experimental prototypes
- **Outcome:** no prototype approved; no prototype implemented; no experiment run

## NR-P3-001 — No candidate passed the Phase 3 approval gate

### What was attempted

The Phase 3 request was checked against the Phase 2 outcome and the project gates.

### What was found

1. Phase 2A rejected all five original candidates for production.
2. It also declined to treat any of them as a novel research contribution worth
   pursuing now.
3. No ADR approved any candidate for **experimental prototyping**.
4. Phase 2B is not fully complete: GitHub CI execution, fuzz runs, and two-reviewer
   approval remain outstanding.
5. The task rule permits implementing only candidates approved at the end of Phase 2.

### What was produced

| Deliverable | Status | Reason |
|---|---|---|
| Prototype source code | Not produced | No approved candidate |
| Test vectors | Not produced | No prototype |
| Correctness tests | Not produced | No prototype |
| Parameter-validation tests | Not produced | No prototype |
| Benchmarks | Not produced | No prototype |
| Attack scripts | Not produced | No prototype |
| Candidate evaluation matrix | Produced | Records that all candidates are not approved |
| Evaluation protocol | Produced | Defines the method for a future approved candidate |
| Phase 3 report | Produced | Records the gate decision and limitations |

### Why this is the correct result

Implementing a rejected candidate would:

- contradict the recorded Phase 2 decision;
- create code that could be mistaken for an approved or nearly secure design;
- spend effort on a construction with no accepted research question;
- risk accidental use of experimental cryptography.

A documented block is a successful negative result: it prevents misleading work and
preserves the audit trail.

### What this does not mean

- It does not mean any candidate is broken; it means none was approved for this
  phase.
- It does not close the mathematical questions in
  [`../original/UNCERTAINTIES.md`](../original/UNCERTAINTIES.md).
- It does not change the production path, which remains standardized primitives only.

### What would reopen the phase

1. A new ADR approves experimental prototyping of a named candidate.
2. The candidate has a written specification and a falsifiable research question.
3. The Phase 2B exit criteria are met, or the maintainers explicitly record a
   time-boxed exception with its risks.
4. A pre-registered evaluation plan based on
   [`EVALUATION_PROTOCOL.md`](EVALUATION_PROTOCOL.md) is committed.

Until then, no prototype code is added.
