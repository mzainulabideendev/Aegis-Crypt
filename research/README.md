# AegisCrypt Research

> **EXPERIMENTAL — NOT FOR PRODUCTION.** Nothing in this directory is audited or
> safe to deploy. Research informs future decisions; it does not change the
> production guarantees described in `specifications/`.

## Contents

| Document | Purpose |
|---|---|
| [`RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md) | Rules, methodology, and ethics for research |
| [`RESEARCH_QUESTIONS.md`](RESEARCH_QUESTIONS.md) | Open questions by research area |
| [`literature_review/REPORT.md`](literature_review/REPORT.md) | Phase 1 cryptographic literature review |
| [`literature_review/BIBLIOGRAPHY.md`](literature_review/BIBLIOGRAPHY.md) | Dated, annotated references with evidence grading |
| [`literature_review/COMPARISON_MATRIX.md`](literature_review/COMPARISON_MATRIX.md) | Comparison of candidate research directions |
| [`literature_review/OPEN_QUESTIONS.md`](literature_review/OPEN_QUESTIONS.md) | Questions the literature does not settle |
| [`literature_review/RECOMMENDATIONS.md`](literature_review/RECOMMENDATIONS.md) | Concrete recommendations and proposed next steps |

## Areas

- [`mathematics/`](mathematics/) — foundations and hardness assumptions
- [`lattice/`](lattice/) — lattice-based constructions
- [`code_based/`](code_based/) — code-based constructions
- [`hash_based/`](hash_based/) — hash-based constructions
- [`nonlinear/`](nonlinear/) — nonlinear and arithmetization-oriented components
- [`hybrid/`](hybrid/) — combining assumptions safely
- [`security_proofs/`](security_proofs/) — models and reductions
- [`attack_analysis/`](attack_analysis/) — cryptanalysis and side channels

Each area directory has a scope `README.md` and a clear experimental banner. Add
research notes only with a stated question, sources, and success criteria. Nothing
here becomes a production dependency.
