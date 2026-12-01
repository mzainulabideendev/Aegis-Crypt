# Production versus Experimental

- **Status:** Phase 0 baseline, version 1.0; current status reflects Phase 2B
- **Date:** 2026-12-01
- **Related:** [`ADR-0003`](../docs/adr/ADR-0003-reviewed-primitives-only.md), [`ADR-0005`](../docs/adr/ADR-0005-research-separation.md), [`RESEARCH_CHARTER`](../research/RESEARCH_CHARTER.md)

AegisCrypt contains two very different kinds of cryptography. Confusing them is
the single easiest way for this project to harm its users. This document defines
the boundary, the rules on each side, and the only permitted path from one to the
other.

## 1. Definitions

### Production cryptography

Code and formats that:

- are intended to protect real user data,
- use only established primitives from reviewed libraries,
- have a written specification and test vectors,
- have passed the phase gate and review requirements,
- may be shipped in a release.

Production code lives in `crates/` and is specified in `specifications/`.

### Experimental research

Code, notes, proofs, or prototypes that:

- explore a question or hypothesis,
- may use new constructions, new parameters, or unproven assumptions,
- have no security guarantee,
- are never shipped to users,
- are expected to change or be abandoned.

Research lives in `research/`. It is not a product, not supported, and not safe.

### The dangerous middle

"Almost production" is not a category. An experimental construction does not
become safer because it has tests, a nice API, or good performance. It remains
experimental until the promotion gate in §5 is fully satisfied.

## 2. Hard rules

| Rule | Requirement |
|---|---|
| R1 | Production crates MUST NOT depend on `research/` code, directly or transitively. |
| R2 | Experimental constructions MUST NOT appear in the `AlgorithmId` registry. |
| R3 | Experimental data MUST NOT be accepted by production decoders, even behind a feature flag. |
| R4 | Research code MUST NOT be published as a release artifact or SDK. |
| R5 | Production MUST use reviewed libraries for all primitives (see ADR-0003). |
| R6 | No original encryption algorithm may be implemented in Phase 0 or used for real data at any phase without promotion. |
| R7 | Documentation MUST label research clearly, at the top of every research document and module. |
| R8 | A change that weakens a production guarantee requires an ADR and security review. |

## 3. Labeling

Every research artifact begins with a banner equivalent to:

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This material is unproven, unaudited, and
> may be insecure. Do not use it to protect real data.

Every production API documents the format version and algorithm identifiers it
uses, and points to the relevant specification. Production documentation never
uses research results to justify a security claim.

## 4. Why the separation exists

- **Different failure costs.** A bug in research wastes time; a bug in production
  can expose user data.
- **Different review standards.** Production requires two reviewers, test vectors,
  and audit; research requires reproducibility and honest reporting.
- **Different lifetimes.** Formats must remain decryptable for decades; research
  prototypes may be deleted next week.
- **Honesty.** Users must be able to tell whether a feature is trustworthy.

## 5. Promotion gate

An experimental construction may be proposed for production only when **all** of
the following are true. Meeting some of them is not enough.

1. **Written specification.** Precise algorithms, parameters, encodings, and
   failure behavior, sufficient for an independent implementation.
2. **Security argument.** A written analysis with explicit assumptions, a
   reduction or a clear argument, and a discussion of known attacks.
3. **Independent review.** At least two reviewers with cryptography expertise who
   were not authors, documenting their findings.
4. **External scrutiny.** Publication or equivalent exposure to the research
   community, with a reasonable period for comment.
5. **Test vectors.** Known-answer vectors for every defined operation and negative
   cases.
6. **Implementation.** A production implementation using reviewed building blocks
   where possible, with no undefined behavior and fail-closed errors.
7. **Interoperability.** At least one independent implementation agrees on vectors
   and edge cases.
8. **Performance and misuse analysis.** DoS, resource limits, key/nonce reuse
   resistance, and side-channel considerations.
9. **Threat-model update.** The new construction's threats and assumptions are
   integrated into `specifications/THREAT_MODEL.md`.
10. **Maintainer approval.** Explicit approval recorded in an ADR, including a
    rollback plan.

Even after promotion, the construction must be versioned as a new algorithm
identifier. Existing data is never reinterpreted.

## 6. Demotion and retirement

A production algorithm may be deprecated or removed when:

- a practical attack or serious weakness is found,
- its library becomes unmaintained or is compromised,
- a standardized replacement is preferred.

Retirement never breaks old data silently: the old algorithm remains decrypt-only
for as long as the format compatibility policy requires, and users are warned.

## 7. Review checklist for pull requests

Before approving a change, reviewers ask:

- [ ] Does this add a primitive, construction, or parameter that is not from a
      reviewed library?
- [ ] If yes, is it confined to `research/` and clearly labeled?
- [ ] Does any production crate import research code?
- [ ] Are algorithm identifiers and format versions explicit and documented?
- [ ] Does any documentation imply a guarantee the code cannot support?
- [ ] Are there negative tests for failure and misuse?

## 8. Current status

As of Phase 2B (implementation complete; review pending):

- `aegis-primitives` wraps reviewed RustCrypto AEAD, hash, HMAC, and HKDF
  implementations. It implements no primitive itself and is **not audited**.
- `aegis-core` contains non-cryptographic foundation types and a secret buffer
  built on reviewed crates (`zeroize`, `getrandom`).
- `research/` contains the literature review and Phase 2 formal research, but
  **no implementations** of the rejected candidates.
- All five Phase 2 research candidates were rejected for production; see
  [`ADR-0009`](../docs/adr/ADR-0009-phase-2-research-rejections.md).
- The requested Phase 3 experimental-prototype track is **blocked**: no candidate was
  approved, so no prototype code, vectors, benchmarks, or attack scripts exist. See
  [`ADR-0011`](../docs/adr/ADR-0011-phase-3-prototype-gate.md) and
  [`docs/PHASE_3_PROTOTYPE_REPORT.md`](../docs/PHASE_3_PROTOTYPE_REPORT.md).
- No original algorithm exists, and none may be added to production.
- Phase 2B is not fully complete: CI/MSRV execution, fuzz runs, and two-reviewer
  approval remain outstanding. See
  [`docs/PHASE_2B_REPORT.md`](../docs/PHASE_2B_REPORT.md).
