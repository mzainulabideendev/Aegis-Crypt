# Uncertainties and Unresolved Proofs

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This registry records what is *not* known.
> An entry here is not a minor caveat; it is a reason a candidate cannot be promoted.

- **Date:** 2026-12-01
- **Scope:** Phase 2 candidates
- **Rule:** "unproven" does not mean "broken". It means the evidence required to make
  a security claim is absent.

## Registry

| ID | Uncertainty | Why unresolved | Evidence that would settle it | Impact | Phase |
|---|---|---|---|---|---|
| U01 | No IND-CCA proof for AC-Lattice-1's composition | Two FO checks feed one KDF; component proofs do not compose automatically | A game-based proof with a composition lemma and tightness analysis | AC-Lattice has no security claim | 3+ |
| U02 | HKDF-SHA-256 as a dual-PRF | No standard theorem in ROM/QROM for HMAC-based HKDF in this role | A dual-PRF proof or a different, proven combiner (X-Wing QSF) | Blocks AC-Lattice and AC-Hybrid proofs | 3+ |
| U03 | DFR of rate-adaptive QC-MDPC | No decoder model or measurement for the `s = 3` variant | A verified decoder model and a measured bound `δ ≤ 2^-λ` | AC-Code cannot claim CCA security | 4+ |
| U04 | Structural security of a new code rate/family | New rates change the decoding and weak-key landscape | Published structural and decoding cryptanalysis | AC-Code has no confidence | 4+ |
| U05 | Algebraic security of AC-Nonlinear-1 | No differential, linear, Gröbner, or CICO analysis | A published cryptanalysis with a security margin | AC-Nonlinear has no security claim | none |
| U06 | Sponge bounds for AC-Nonlinear-1 | Generic bounds assume an ideal permutation; the concrete `P` is not ideal | An indifferentiability or PRP argument for `P` | Hash/AEAD security unproven | none |
| U07 | Scope of AC-Hash-1's combiner proof | The folklore proof covers CR/PRE, not PRF/MAC or protocol misuse | A proof for the intended use, plus encoding review | The combiner is not a new primitive | 3+ |
| U08 | Whether dual hashing provides a regulatory benefit | No requirement analysis | A compliance requirement that names the combiner | No product need established | 3+ |
| U09 | Transcript binding in the QROM | Hashing the transcript is classical; QROM composition is subtle | A QROM proof for the exact encoding and KDF | AC-Hybrid's binding claim is partial | 3+ |
| U10 | Side-channel behaviour of all candidates | No implementations; no timing/power/cache measurements | Constant-time implementations and leakage tests | Promotion is blocked | 4+ |
| U11 | Quantum security margins | Grover/Shor estimates are model-dependent; lattice/code estimates move | A documented quantum risk analysis per parameter set | No quantum-safe claim is made | 4+ |
| U12 | Naming and trademark status | No trademark or patent search was performed | A legal/name review | External use of "AC-*" is unsafe | before publication |
| U13 | No implementation or test vectors | Phase 2 is specification-only | Reference code, KATs, negative tests, independent implementation | No interoperability or correctness evidence | 5+ |
| U14 | No independent review | All analysis is by the authors | Two external cryptography reviewers | No promotion | 9 |
| U15 | Prior-art search is not exhaustive | Search-engine coverage, no patent DB, no full-text reading | A systematic literature/patent review | Novelty claims remain provisional | before publication |
| U16 | No peer review or publication | The work has not been exposed to the community | Conference/workshop review or equivalent public scrutiny | No research claim is validated | 9+ |
| U17 | No performance measurements | No benchmarks were run | Benchmarks on target hardware | Complexity claims are asymptotic only | 4+ |

## What is *not* uncertain

- No candidate was implemented.
- No candidate was added to the production tree, format, or algorithm registry.
- No candidate is described as secure, quantum-safe, or impossible to break.
- The production path still uses standardized primitives only (ADR-0003).

## Closing an uncertainty

An entry is closed only when:

1. the evidence is cited and dated;
2. the result is reproducible or peer-reviewed;
3. the affected candidate is re-reviewed against
   [`METHOD.md`](METHOD.md);
4. the decision is recorded in an ADR if it changes a guarantee;
5. any production impact is assessed under
   [`../../specifications/PRODUCTION_VS_EXPERIMENTAL.md`](../../specifications/PRODUCTION_VS_EXPERIMENTAL.md).

Until then, the candidate stays in `research/` and is not used for real data.
