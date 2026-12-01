# Candidate Evaluation Matrix — Phase 3 Prototype Track

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This matrix records a **gate decision**, not
> a security evaluation. No candidate is approved, implemented, measured, or safe to
> deploy.

- **Date:** 2026-12-01
- **Scope:** AC-Lattice-1, AC-Code-1, AC-Nonlinear-1, AC-Hash-1, AC-Hybrid-1
- **Phase 2 source:** [`../original/REVIEW.md`](../original/REVIEW.md)
- **Decision:** [`../../docs/adr/ADR-0009-phase-2-research-rejections.md`](../../docs/adr/ADR-0009-phase-2-research-rejections.md),
  [`../../docs/adr/ADR-0011-phase-3-prototype-gate.md`](../../docs/adr/ADR-0011-phase-3-prototype-gate.md)

## 1. Legend

| Code | Meaning |
|---|---|
| **REJ** | Rejected at the end of Phase 2 |
| **NA** | Not approved for experimentation |
| **NE** | Not evaluated — no approved prototype exists |
| **NR** | Not run — no code, vectors, or harness |
| **NONE** | No formal or exploratory evidence was produced |

`NE` is not a measured negative result about the candidate's mathematics. It means the
Phase 3 gate was never opened, so no experiment was performed.

## 2. Approval status

| Candidate | Primitive type | Phase 2 verdict | Phase 3 approval | Prototype |
|---|---|---|---|---|
| AC-Lattice-1 | Dual-instance rank-heterogeneous MLWE KEM | **REJ** | **NA** | None |
| AC-Code-1 | Rate-adaptive QC-MDPC KEM | **REJ** | **NA** | None |
| AC-Nonlinear-1 | 4-branch power-law SPN/sponge/AEAD | **REJ** | **NA** | None |
| AC-Hash-1 | Domain-separated dual-hash combiner | **REJ as novel** | **NA** | None |
| AC-Hybrid-1 | Transcript-bound split-key KEM combiner | **REJ as novel** | **NA** | None |

## 3. Evaluation matrix

Every cell in the requested evaluation dimensions is `NE`: no approved prototype
exists, so no measurements were taken. The final column records the only defensible
Phase 3 conclusion.

| Candidate | Correctness / vectors | Key sensitivity | Parameter sensitivity | Avalanche | Statistical output | Differential / linear | Algebraic structure | Performance | Memory | Known attacks / implementation weaknesses | Formal security evidence |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AC-Lattice-1 | NE / NR | NE | NE | NE | NE | NE | NE | NE | NE | NE — literature only in Phase 2 | NONE |
| AC-Code-1 | NE / NR | NE | NE | NE | NE | NE | NE | NE | NE | NE — literature only in Phase 2 | NONE |
| AC-Nonlinear-1 | NE / NR | NE | NE | NE | NE | NE | NE | NE | NE | NE — literature only in Phase 2 | NONE |
| AC-Hash-1 | NE / NR | NE | NE | NE | NE | NE | NE | NE | NE | NE — literature only in Phase 2 | NONE |
| AC-Hybrid-1 | NE / NR | NE | NE | NE | NE | NE | NE | NE | NE | NE — literature only in Phase 2 | NONE |

## 4. Why each candidate was not evaluated

### AC-Lattice-1

- **Phase 2 finding:** dual-instance MLWE; no new hardness result, no composition
  proof, and larger than X-Wing/ML-KEM-768.
- **Phase 3 action:** none. The open composition and dual-PRF questions (U01, U02) are
  proof obligations, not performance measurements.
- **Reopen condition:** a multi-instance MLWE theorem or a concrete single-instance
  weakness that the second rank prevents, with a tight proof and a size advantage.

### AC-Code-1

- **Phase 2 finding:** rate-adaptive QC-MDPC; no new decoding-hardness result, no DFR
  bound, and unresolved reaction/fault behaviour.
- **Phase 3 action:** none. Correctness and DFR measurements would require a specified
  decoder and a defensible parameter set, neither of which exists.
- **Reopen condition:** a new code family or decoder with a decoding-hardness
  argument, measured DFR, structural-attack resistance, and a size/confidence
  advantage over HQC/BIKE.

### AC-Nonlinear-1

- **Phase 2 finding:** new power-law SPN/sponge with no cryptanalysis and no proof for
  the sponge/AEAD composition; no product requirement.
- **Phase 3 action:** none. Avalanche and statistical tests without a design rationale
  and cryptanalysis would create false confidence.
- **Reopen condition:** a product zero-knowledge requirement plus published
  differential, linear, algebraic, and CICO analysis, and a proof of the composition.

### AC-Hash-1

- **Phase 2 finding:** classical concatenation combiner with domain tags; not novel,
  twice the cost, and no advantage over SHA-512 or SHA-3.
- **Phase 3 action:** none. Test vectors would only confirm known hash behaviour, not
  establish a new primitive.
- **Reopen condition:** a new property or compliance requirement that a standard
  hash/combiner cannot satisfy.

### AC-Hybrid-1

- **Phase 2 finding:** transcript-bound X25519 + ML-KEM-768 combiner already covered
  by X-Wing and 2026 transcript-bound combiner work; no proof for the exact KDF
  layout.
- **Phase 3 action:** none. Interoperability and performance measurements would not
  close the missing proof.
- **Reopen condition:** a new theorem for this exact KDF layout (tighter dual-PRF,
  anonymity, or deniability) that X-Wing does not provide.

## 5. What would change the matrix

A row changes only if a new ADR approves **experimental prototyping** of that
candidate. The ADR must name the candidate, the research question, the evidence plan,
and the safety constraints. Reopening does not approve production use; it only permits
measurement under [`EVALUATION_PROTOCOL.md`](EVALUATION_PROTOCOL.md).

## 6. Evidence boundary

- **Exploratory measurements:** none were produced.
- **Formal security evidence:** none exists for any candidate.
- **Production approval:** none. No candidate has an `AlgorithmId`, a format slot, or
  a dependency edge into `crates/`.
