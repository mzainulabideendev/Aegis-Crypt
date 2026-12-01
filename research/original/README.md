# Phase 2 — Original Cryptographic Mathematical Research

> **EXPERIMENTAL — NOT FOR PRODUCTION.** Every construction in this directory is
> unproven, unaudited, and may be insecure. Nothing here may be used to protect real
> data, added to an algorithm registry, or described as secure or quantum-safe.

- **Phase:** 2 (research track)
- **Status:** Complete (research only); **all five streams rejected for production**
- **Date:** 2026-12-01
- **Inputs:** [`../RESEARCH_CHARTER.md`](../RESEARCH_CHARTER.md),
  [`../literature_review/REPORT.md`](../literature_review/REPORT.md),
  [`../literature_review/RECOMMENDATIONS.md`](../literature_review/RECOMMENDATIONS.md)
- **Related:** [`ADR-0009`](../../docs/adr/ADR-0009-phase-2-research-rejections.md)

## Verdict summary

| Stream | Candidate | Verdict | Primary reason |
|---|---|---|---|
| AC-Lattice | AC-Lattice-1: dual-instance rank-heterogeneous MLWE KEM | **Rejected** | No new hardness result; both halves rely on MLWE; larger than X-Wing; no proof |
| AC-Code | AC-Code-1: rate-adaptive QC-MDPC KEM | **Rejected** | No new code-family analysis; DFR and reaction attacks; BIKE/HQC already cover the space |
| AC-Nonlinear | AC-Nonlinear-1: 4-branch power-law SPN/sponge | **Rejected** | No product need; no cryptanalysis; immature security margin |
| AC-Hash | AC-Hash-1: domain-separated dual-hash combiner | **Rejected as an original primitive** | Standard concatenation combiner; no advantage; 2× cost |
| AC-Hybrid | AC-Hybrid-1: transcript-bound split-key KEM combiner | **Rejected as novel research** | X-Wing and 2026 transcript-bound combiner work already cover it |

**No candidate was promoted. No candidate is approved for production. No original
algorithm was added to the production tree.**

## Documents

| Document | Purpose |
|---|---|
| [`METHOD.md`](METHOD.md) | Research method, candidate template, rejection criteria, game conventions |
| [`PRIOR_ART.md`](PRIOR_ART.md) | Dated novelty search log, closest prior work, name collisions |
| [`AC-LATTICE.md`](AC-LATTICE.md) | AC-Lattice-1 formal definition and analysis |
| [`AC-CODE.md`](AC-CODE.md) | AC-Code-1 formal definition and analysis |
| [`AC-NONLINEAR.md`](AC-NONLINEAR.md) | AC-Nonlinear-1 formal definition and analysis |
| [`AC-HASH.md`](AC-HASH.md) | AC-Hash-1 formal definition and analysis |
| [`AC-HYBRID.md`](AC-HYBRID.md) | AC-Hybrid-1 formal definition and analysis |
| [`REVIEW.md`](REVIEW.md) | Cross-stream comparison, rejection rationale, lessons |
| [`UNCERTAINTIES.md`](UNCERTAINTIES.md) | Registry of unresolved proofs and unknowns |

## What this phase did not do

- It did not implement any candidate.
- It did not run experiments, benchmarks, or test vectors.
- It did not prove any candidate secure.
- It did not claim novelty for a construction without a search for prior work.
- It did not modify `crates/`, the format, or any algorithm identifier.

## Reading the word "rejected"

"Rejected" means **not accepted as a production candidate and not accepted as a novel
research contribution worth pursuing now**. It does not mean the mathematics is
false. A rejected candidate can be revived if the missing evidence in
[`UNCERTAINTIES.md`](UNCERTAINTIES.md) is supplied.
