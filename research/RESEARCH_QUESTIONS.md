# Research Questions

> **EXPERIMENTAL — NOT FOR PRODUCTION.** Questions and any future results here do
> not affect AegisCrypt's production guarantees.

- **Status:** Phase 2A research complete; questions remain open
- **Date:** 2026-12-01
- **Related:** [`RESEARCH_CHARTER.md`](RESEARCH_CHARTER.md),
  [`literature_review/OPEN_QUESTIONS.md`](literature_review/OPEN_QUESTIONS.md),
  [`original/UNCERTAINTIES.md`](original/UNCERTAINTIES.md)

Each question is falsifiable, has success criteria, and states why it matters. All
are **open**. Nothing here is a commitment to implement a construction; a negative
result is a valid outcome.

Priority: **P1** = potentially affects future architecture; **P2** = useful
knowledge; **P3** = exploratory.

## 1. Mathematics (`research/mathematics/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| MQ-1 | Which concrete hardness assumptions best match the parameter regimes AegisCrypt might use for long-lived data (10+ years)? | Parameter choices must survive a changing cryptanalytic landscape | Survey with quantified security estimates and sensitivity analysis | P1 | Open |
| MQ-2 | How do reduction tightness gaps affect practical parameter selection for lattice and code-based schemes? | Loose reductions lead to over- or under-sized parameters | A comparison of known reductions and their concrete cost implications | P2 | Open |
| MQ-3 | Can we formalize the security of hybrid combiners more tightly than "secure if either component is secure"? | Hybrid PQ is AegisCrypt's default; imprecise claims are a risk | A model, a theorem with explicit assumptions, and counterexamples to naive combiners | P1 | Open |

## 2. Lattice-based (`research/lattice/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| LQ-1 | What is the concrete cost of known lattice attacks at ML-KEM-768-like parameters when side information is available? | Implementation leakage may reduce effective security | Reproducible estimates and a leakage model | P2 | Open |
| LQ-2 | Are there practical issues when composing ML-KEM with classical KEMs in a single handshake or container? | Hybrid deployment details can introduce subtle flaws | Analysis of transcript binding and key reuse; test vectors | P1 | Open |
| LQ-3 | How sensitive are lattice parameter choices to advances in sieving and memory trade-offs? | Long-term data needs conservative margins | Sensitivity table across cost models | P2 | Open |

## 3. Code-based (`research/code_based/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| CQ-1 | Do code-based KEMs offer a credible diversity hedge against lattice cryptanalysis for archival data? | Algorithm diversity reduces single-assumption risk | Comparative analysis with concrete parameters and costs | P2 | Open |
| CQ-2 | What are the practical key-size and performance penalties of code-based schemes in a file-encryption setting? | May rule them out for mobile or streaming use | Benchmarks with methodology and limits | P3 | Open |
| CQ-3 | How do decoding-failure-rate assumptions affect long-term security estimates? | DFR is a common source of parameter error | Sensitivity analysis and validation against literature | P2 | Open |

## 4. Hash-based (`research/hash_based/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| HQ-1 | When is SLH-DSA preferable to ML-DSA for AegisCrypt signatures, given size and speed constraints? | Conservative hash-based signatures are a valuable hedge | Decision matrix with measured trade-offs | P1 | Open |
| HQ-2 | Can hash-based structures provide transparent, post-quantum key transparency for recipient lists? | Recipient integrity is hard to audit | A construction with a security argument and prototype | P3 | Open |
| HQ-3 | What are the state-management risks of stateful hash-based signatures, and can they be eliminated? | State reuse is catastrophic; stateless options matter | Analysis and a recommendation | P2 | Open |

## 5. Nonlinear components (`research/nonlinear/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| NQ-1 | Are there measurable, reproducible criteria for evaluating nonlinear components without overclaiming? | Symmetric design is easy to get wrong | A checklist plus a worked example and a failed candidate | P2 | Open |
| NQ-2 | Can differential and linear bounds be computed automatically for candidate components at practical sizes? | Manual analysis does not scale | Tooling and validation against known results | P3 | Open |
| NQ-3 | What would a credible, conservative path from a symmetric component to a reviewed construction look like? | Prevents premature deployment | A gated process with explicit evidence requirements | P2 | Open |

## 6. Hybrid constructions (`research/hybrid/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| HY-1 | Which hybrid KEM combiner is safest for AegisCrypt's container format, and why? | Wrong combiners can lose the security of a component | Comparative proof and test vectors | P1 | Open |
| HY-2 | How should hybrid signatures bind context to prevent cross-protocol reuse? | Signature confusion is a realistic attack | A transcript-binding design with negative tests | P1 | Open |
| HY-3 | Can hybrid constructions be made resilient to one component being backdoored rather than merely broken? | Supply-chain trust is a real threat | Threat model and analysis of combiner behavior | P2 | Open |

## 7. Security proofs (`research/security_proofs/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| SQ-1 | What is the minimal formal model that captures AegisCrypt's container security goals? | Needed to state and check guarantees | A model covering confidentiality, integrity, truncation, and key commitment | P1 | Open |
| SQ-2 | Can the streaming/chunked construction be proven secure with random access under a clear model? | Random access complicates integrity arguments | A proof or a counterexample | P1 | Open |
| SQ-3 | How should key commitment be modeled for the chosen AEADs? | Cross-key forgery is subtle | A definition, a construction, and a test methodology | P2 | Open |

## 8. Attack analysis (`research/attack_analysis/`)

| ID | Question | Why it matters | Success criteria | Priority | Status |
|---|---|---|---|---|---|
| AQ-1 | What are realistic attack trees against the intended container format and key lifecycle? | Guides testing and design review | Attack trees mapped to mitigations and tests | P1 | Open |
| AQ-2 | Which implementation-level side channels are most likely in Rust and at the C ABI? | Crypto can be broken by implementation details | A survey with reproductions and mitigations | P1 | Open |
| AQ-3 | How effective are padding and metadata-hiding strategies against real traffic analysis? | Metadata leakage is a known limitation | Empirical study with clear scope | P3 | Open |
| AQ-4 | What failure modes arise when users lose, rotate, or share keys incorrectly? | Operational security often dominates | Usability study and concrete recommendations | P2 | Open |

## 9. How to take a question

1. Claim it in an issue to avoid duplicate effort.
2. Write a short plan: model, method, and expected evidence.
3. Follow the methodology in the [charter](RESEARCH_CHARTER.md).
4. Record negative results; do not delete failed experiments silently.
5. Submit a report and code under `research/<area>/`.
6. Request internal review before treating the result as a project position.

## 10. Explicit non-questions

The following are **not** research goals and will not be pursued as a path to
production:

- Attempting to prove AegisCrypt is "unbreakable"; no such proof is possible.
- Designing a proprietary cipher intended for immediate deployment.
- Bypassing the promotion gate through performance or convenience arguments.
- Using research results to market the product.
