# Phase 2 Research Review

> **EXPERIMENTAL — NOT FOR PRODUCTION.** No candidate in this review is approved,
> implemented, or safe to deploy.

- **Date:** 2026-12-01
- **Scope:** AC-Lattice, AC-Code, AC-Nonlinear, AC-Hash, AC-Hybrid
- **Outcome:** all five rejected for production; none accepted as a novel research
  contribution

## 1. Cross-stream comparison

| Dimension | AC-Lattice-1 | AC-Code-1 | AC-Nonlinear-1 | AC-Hash-1 | AC-Hybrid-1 |
|---|---|---|---|---|---|
| Primitive type | KEM | KEM | Permutation/sponge/AEAD | Hash combiner | KEM combiner |
| Underlying assumption | MLWE (two ranks) | QC syndrome decoding | None (new permutation) | SHA-2 CR/PRE | X25519 + MLWE |
| New assumption? | No | No | No | No | No |
| New theorem? | No | No | No | Folklore only | No |
| Proof status | None | None (standard FO path only) | None | CR/PRE reduction | None for the exact KDF |
| Prior art overlap | High | High | High | Exact | Exact |
| Advantage over standard | None; larger | None | None for the product | None; 2× cost | None; same size as X-Wing |
| Product need | Low | Niche | None | Low | High (but solved by X-Wing) |
| Naming collision | Yes | Yes | No | No | No |
| Verdict | Rejected | Rejected | Rejected | Rejected as novel | Rejected as novel |

## 2. Why each stream was rejected

### AC-Lattice

The construction is a dual-instance MLWE KEM. Both instances rely on the same
assumption family, so it provides no assumption diversification. It is 67.6% larger
in public key and 70.6% larger in ciphertext than ML-KEM-768, and X-Wing is both
smaller and proven. The claimed hedge against a rank-specific parameter error is not
backed by a theorem, and the composition of two FO checks through one KDF has an
explicit proof gap. The label also collides with an order-theory term.

### AC-Code

The construction is a rate-adaptive QC-MDPC KEM. QC-MDPC KEMs are already represented
by BIKE and HQC, with active DFR, weak-key, reaction, and fault analysis. A new rate
changes the decoding landscape without providing a new hardness result or a DFR bound.
Constant-time decoding and failure behaviour are unresolved. There is no size or
confidence advantage over HQC/BIKE or Classic McEliece.

### AC-Nonlinear

The construction is a power-law SPN/sponge. AegisCrypt has no zero-knowledge
requirement, which is the only setting where this design might have an advantage.
The permutation has no cryptanalysis, the sponge bounds apply only to an ideal
permutation, and the AEAD composition is unanalyzed. It would violate the project's
reviewed-primitives-only rule if promoted.

### AC-Hash

The construction is the classical concatenation combiner with domain tags and a
length prefix. It has a clean folklore reduction for collision and preimage
resistance, but it is not novel, doubles the hash cost, and offers no advantage over
SHA-512 or SHA-3 for AegisCrypt. It is a legitimate protocol pattern, not a new hash.

### AC-Hybrid

The construction is a transcript-bound split-key combiner of X25519 and ML-KEM-768.
X-Wing already specifies and proves this combination, and the 2026 transcript-bound
combiner work already formalizes the downgrade-resilience property. The candidate has
the same sizes as X-Wing but no proof for its exact HKDF layout. It is an engineering
instantiation, not research.

## 3. What would change a verdict

| Stream | Minimum evidence to reopen |
|---|---|
| AC-Lattice | A multi-instance MLWE theorem or a concrete single-instance weakness that the second rank prevents, with a tight proof and a size advantage |
| AC-Code | A new code family/decoder with a decoding-hardness argument, measured DFR, structural-attack resistance, and better size/confidence than HQC/BIKE |
| AC-Nonlinear | A product zero-knowledge requirement plus published cryptanalysis and a proof of the sponge/AEAD composition |
| AC-Hash | A new property or a compliance requirement that a standard hash/combiner cannot satisfy |
| AC-Hybrid | A new theorem for this exact KDF layout (tighter dual-PRF, anonymity, deniability) that X-Wing does not provide |

None of these is satisfied by the current work.

## 4. Lessons

1. **Composition is not novelty.** Combining two known schemes can be useful
   engineering, but it needs its own proof and a reason to exist.
2. **Same-family hybrids do not diversify assumptions.** Two MLWE instances hedge
   parameter risk, not algorithmic risk.
3. **Parameter knobs increase analysis cost.** A selectable code rate or module rank
   multiplies the security analysis without creating a new hardness result.
4. **A proof of a component is not a proof of the composition.** FO transforms, KDFs,
   and validity checks interact.
5. **"No known attack" is not a security argument.** New AO permutations and new code
   families need years of scrutiny.
6. **Naming matters.** Two labels collided with established terms; a research label is
   not a standard.
7. **The standardized alternative was better in every stream.** ML-KEM/X-Wing,
   HQC/BIKE/McEliece, SHA-2/SHA-3, Poseidon2, and X-Wing cover the space with more
   evidence.

## 5. What AegisCrypt should do instead

- Production remains on standardized primitives and reviewed libraries (ADR-0003).
- Hybrid key establishment, when implemented, should follow SP 800-227 and X-Wing or
  RFC 9954, not AC-Hybrid-1.
- Hashes remain SHA-256/SHA-512/SHA-3; no dual-hash combiner is needed.
- No code-based, hash-based, or nonlinear construction is needed for the core product.
- Research may continue on the open questions in
  [`../literature_review/OPEN_QUESTIONS.md`](../literature_review/OPEN_QUESTIONS.md)
  and [`UNCERTAINTIES.md`](UNCERTAINTIES.md), but not as a production dependency.

## 6. Decision

**No candidate is promoted.** No candidate receives an algorithm identifier. No
candidate is integrated into `crates/`. The production path remains unchanged.

Recorded in [`ADR-0009`](../../docs/adr/ADR-0009-phase-2-research-rejections.md).
