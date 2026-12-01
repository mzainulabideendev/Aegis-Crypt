# AegisCrypt Research Charter

> **EXPERIMENTAL — NOT FOR PRODUCTION.** Everything under `research/` is
> unproven, unaudited, and may be insecure. Do not use it to protect real data.

- **Status:** Phase 0, version 1.0
- **Date:** 2026-12-01
- **Related:** [`PRODUCTION_VS_EXPERIMENTAL`](../specifications/PRODUCTION_VS_EXPERIMENTAL.md), [`RESEARCH_QUESTIONS`](RESEARCH_QUESTIONS.md)

## 1. Purpose

The research program exists to:

- explore cryptographic questions that could improve future versions of
  AegisCrypt,
- build the evidence needed for informed, conservative decisions,
- train contributors in rigorous evaluation,
- publish useful negative results.

It does **not** exist to ship novel cryptography to users. AegisCrypt's production
security comes from established primitives; research is an investment in the
future, not a feature.

## 2. Guiding principles

1. **Honesty over novelty.** A well-documented negative result is a success.
2. **Clarity over cleverness.** If an argument cannot be explained simply, it is
   not ready.
3. **Reproducibility.** Every claim must be backed by runnable experiments, data,
   or a written proof.
4. **Explicit assumptions.** State what must be true and what happens if it is not.
5. **Adversarial thinking.** Actively try to break your own work before presenting
   it.
6. **Safety.** Research must not create deployable "almost secure" artifacts that
   could be mistaken for products.
7. **Respect for prior work.** Cite and compare against existing literature; most
   ideas are not new.

## 3. Scope

Research families, each with a directory:

| Area | Directory | Focus |
|---|---|---|
| Mathematics | `mathematics/` | Foundations, hardness assumptions, algebraic tools |
| Lattice-based | `lattice/` | Lattice constructions and parameter analysis |
| Code-based | `code_based/` | Error-correcting-code constructions |
| Hash-based | `hash_based/` | Hash-based signatures and commitments |
| Nonlinear | `nonlinear/` | Symmetric nonlinear components and analysis |
| Hybrid | `hybrid/` | Safe combination of assumptions |
| Security proofs | `security_proofs/` | Formal arguments and reductions |
| Attack analysis | `attack_analysis/` | Cryptanalysis of candidate and existing schemes |

## 4. Non-goals

Research must not:

- produce a "production-ready" algorithm,
- be imported by `crates/`,
- be published as an AegisCrypt release or SDK,
- be used to justify a production security claim,
- claim security without a written argument and external scrutiny,
- encourage users to protect real data with unproven constructions.

## 5. Methodology

Every research project follows these stages:

1. **Question.** State a precise, falsifiable question.
2. **Literature review.** Survey existing work; identify what is genuinely new.
3. **Model.** Define the security model, adversary capabilities, and assumptions.
4. **Construction or analysis.** Develop the idea with small, testable pieces.
5. **Experiments.** Implement prototypes, measure, and record failures.
6. **Attack.** Attempt to break the construction; document attempts even when they
   fail.
7. **Write-up.** Produce a reproducible report with limitations and open questions.
8. **Review.** Obtain at least one internal review; seek external feedback where
   appropriate.
9. **Archive.** Preserve code, data, and results so the work can be reproduced or
   refuted.

## 6. Evidence standard

A research claim is only as strong as its evidence. Acceptable evidence includes:

- a written proof with explicit assumptions and a reduction,
- a reproducible implementation with test vectors,
- measurements with methodology and raw data,
- a documented attack with complexity estimates and verification.

Unacceptable evidence includes: intuition, appeals to authority, benchmarks without
methodology, and "no one has broken it yet".

## 7. Code rules for `research/`

- Every research directory has a README with the experimental banner, status, and
  how to run the experiments.
- Prototype code must be clearly non-production: no stability promises, no secret
  handling guarantees, no published artifacts.
- Do not copy production code into research in a way that drifts; link to the
  crate instead.
- Tests and experiments must be runnable from documented commands.
- Never use real user data or real keys in experiments.
- Known-broken prototypes must be labeled and, if dangerous, removed from the main
  branch or guarded behind clear warnings.

## 8. Review and publication

- Internal review is required before a result is treated as a project position.
- External publication is encouraged for mature results, with maintainer
  coordination.
- Negative results should be published when they save others effort.
- Publication must not imply that AegisCrypt endorses deployment of the
  construction.
- Venue requirements may impose a different license on a paper or dataset; that is
  recorded per artifact and does not change the code license.

## 9. Ethics and safety

- Do not target third-party systems or data.
- Do not publish exploits against deployed systems without coordinated disclosure.
- Consider dual-use risk: some results could weaken widely used systems.
- Follow the project [Code of Conduct](../CODE_OF_CONDUCT.md).
- Report security issues in AegisCrypt itself through [`SECURITY.md`](../SECURITY.md),
  not as research.

## 10. Relationship to production

The only path from research to production is the promotion gate in
[`PRODUCTION_VS_EXPERIMENTAL`](../specifications/PRODUCTION_VS_EXPERIMENTAL.md).
Passing it requires independent review, external scrutiny, test vectors, and
maintainer approval recorded in an ADR. Until then, research has no bearing on
production guarantees.

## 11. Recognition

Contributors to research are credited in the relevant README and in publications
where appropriate. Research contributions are licensed under the repository license
unless a specific artifact states otherwise.

## 12. Current state

As of Phase 0, `research/` contains only this charter and the questions list. No
constructions, proofs, or experiments exist yet. The directories are placeholders
for future work and confer no security value.
