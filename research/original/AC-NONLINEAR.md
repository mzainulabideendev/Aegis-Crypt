# AC-Nonlinear-1 — Power-Law SPN and Sponge

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This construction is unproven, unaudited,
> and **rejected** as a production or novel research candidate. Do not implement it
> for real data.

- **Stream:** AC-Nonlinear
- **Candidate:** AC-Nonlinear-1
- **Date:** 2026-12-01
- **Verdict:** **Rejected** (RJ1, RJ2, RJ3, RJ5, RJ6)
- **Related:** [`METHOD.md`](METHOD.md), [`PRIOR_ART.md`](PRIOR_ART.md),
  [`UNCERTAINTIES.md`](UNCERTAINTIES.md)

## 1. Novelty hypothesis

**Claimed idea.** A four-branch substitution-permutation network over a 64-bit prime
field, using the power map `x ↦ x^7` as the S-box and a Cauchy matrix as the linear
layer, iterated in a sponge for hashing and a simple keyed mode for encryption.

**Exact novelty claim.** The design is a *new permutation*, not a new hardness
assumption. The hoped-for advantage is a low multiplicative complexity for
arithmetization-oriented settings (fewer constraints in a zero-knowledge circuit) and
a simple native implementation.

AegisCrypt has no zero-knowledge requirement in its product scope. The only possible
advantage is therefore outside the project's needs, and the design has no
cryptanalysis.

## 2. Formal definitions

### 2.1 Field and S-box

Let

```
p = 2^64 - 2^32 + 1
```

and let `F = GF(p)`. Define `S: F → F` by `S(x) = x^7`.

**Lemma 1 (S is a permutation).** `x ↦ x^7` is a permutation of `F` iff
`gcd(7, p-1) = 1`.

*Check.* `p - 1 = 2^32(2^32 - 1)`. Modulo 7, `2^3 ≡ 1`, so `2^32 = 2^(3·10+2) ≡ 4`,
hence `2^32 - 1 ≡ 3` and `p - 1 ≡ 4·3 = 12 ≡ 5 (mod 7)`. Thus `7 ∤ (p-1)`, so
`gcd(7, p-1) = 1`. ∎

### 2.2 Linear layer

Let `x_0, x_1, x_2, x_3` and `y_0, y_1, y_2, y_3` be distinct elements of `F` with
`x_i + y_j ≠ 0` for all `i, j`. Define the Cauchy matrix

```
M_{i,j} = 1 / (x_i + y_j),   0 ≤ i, j ≤ 3.
```

`M` is invertible and MDS over any field when the `x_i` are distinct and the `y_j` are
distinct. The candidate fixes `x_i = i` and `y_j = j + 4`, so all denominators are
nonzero.

### 2.3 Round function and permutation

For round constants `c^(r) ∈ F^4`,

```
R_{c^(r)}(z)_i = (M · S(z))_i + c_i^(r),    S(z) = (S(z_0), ..., S(z_3)).
```

The permutation is

```
P = R_{c^(8)} ∘ R_{c^(7)} ∘ ... ∘ R_{c^(1)}
```

with `8` full rounds. Round constants are generated deterministically from a
domain-separated SHAKE stream, e.g. `c^(r)_i = SHAKE256("AC-Nonlinear-1/rc" || r || i)`.

**Lemma 2 (P is a permutation).** `P` is a bijection on `F^4`.

*Proof.* Each `S` is a permutation by Lemma 1, `M` is invertible, and addition of a
constant is a bijection. A composition of bijections is a bijection. ∎

### 2.4 Sponge

The sponge state is `F^4`, with rate `2` and capacity `2`.

```
Init:  state = (0,0,0,0)
Absorb(block = (a0,a1)):
    state[0] += a0; state[1] += a1
    state ← P(state)
Pad(M): M || 1 || 0...0 || encode64(|M|)   // to a multiple of 2 field elements
Squeeze(2 elements):
    output state[0..1]; state ← P(state)
```

The exact byte encoding of field elements (canonical little-endian, rejection of
non-canonical values) is part of the definition and must be specified for an
implementation. This document defines the shape, not a byte format.

### 2.5 Hash, keyed permutation, and AEAD shape

```
H_AC(M) = first 32 bytes of Sponge(domain="AC-Nonlinear-1/hash" || Pad(M))

P_k(z) = P(z + k),  k ∈ F^4    // keyed permutation

AEAD.Enc(K, N, A, M):
    S ← Sponge(domain="enc" || K || N || A, squeeze |M|)
    C ← M + S                      // field-wise addition of encoded blocks
    T ← H_AC(domain="tag" || K || N || A || C)[0..31]
    return (C, T)

AEAD.Dec(K, N, A, C, T):
    recompute S, M ← C + S
    T' ← H_AC(domain="tag" || K || N || A || C)[0..31]
    if T' ≠ T in constant time: return ⊥
    return M
```

This AEAD is an *encrypt-then-MAC* composition over the sponge. It is defined only to
show what the stream would need; it is **not analyzed**, and it is not the recommended
way to build an AEAD.

## 3. Correctness argument

**Hash:** the sponge is deterministic; equal inputs produce equal outputs. Collision
resistance is a security property, not a correctness property.

**AEAD:** if encryption and decryption use the same `K, N, A`, the keystream `S`
matches and `M` is recovered; the tag check accepts. If `T' ≠ T`, decryption rejects.

**Lemma 3 (AEAD correctness).** For honest inputs and unchanged ciphertext,
`AEAD.Dec(K,N,A,AEAD.Enc(K,N,A,M)) = M`.

*Proof.* Deterministic sponge and tag computation. ∎

**Status.** Correctness is trivial; security is not.

## 4. Security assumptions

| ID | Assumption | Status |
|---|---|---|
| A1 | `P` behaves like an ideal permutation for the sponge bounds | **Not proven**; no cryptanalysis |
| A2 | The sponge construction is indifferentiable from a random oracle when `P` is ideal | Standard-style, but only for an ideal `P` |
| A3 | `H_AC` is collision- and preimage-resistant | **Not proven** for this `P` |
| A4 | The keyed permutation `P_k` is a PRP | **Not proven** |
| A5 | Encrypt-then-MAC with this tag function is INT-CTXT secure | **Not proven** |
| A6 | Nonces are unique per key | Protocol assumption |
| A7 | Field encoding is canonical and rejects non-canonical values | Implementation assumption |

The ideal-permutation assumption A1 is the load-bearing one. A concrete permutation is
not ideal, and no evidence is offered that it is close.

## 5. Security games

### 5.1 PRP

`A` has oracle access to `P_k` for a random key `k` or to a uniformly random
permutation on `F^4`, and must distinguish them.

### 5.2 Hash CR / PRE

- **CR:** `A(1^λ) → (m0, m1)`, `m0 ≠ m1`, `H_AC(m0) = H_AC(m1)`.
- **PRE:** `y ← H_AC(x*)` for `x* ←$ D`; `A(y) → x` with `H_AC(x) = y`.

### 5.3 AEAD IND-CPA / INT-CTXT

- **IND-CPA:** nonce-respecting `A` chooses equal-length `m0, m1`, receives
  `AEAD.Enc(K, N, A, mb)`, and guesses `b`.
- **INT-CTXT:** `A` wins if it outputs `(N, A, C, T)` not returned by the encryption
  oracle and `AEAD.Dec` accepts it.

## 6. Reduction analysis

**Theorem status: none.**

*Generic sponge bounds.* If `P` were an ideal permutation, the sponge would inherit
indifferentiability bounds with a loss related to the number of permutation queries.
Those bounds do not apply to a concrete `P`; they are a design target, not a proof.

*What a proof would need:*

1. a differential/linear/algebraic analysis of `P` showing no high-probability
   distinguisher for 8 rounds;
2. a bound on the algebraic degree and on CICO resistance;
3. a PRP or ideal-permutation argument (or a documented gap);
4. an AEAD proof for the specific encrypt-then-MAC composition, including nonce
   handling and tag truncation.

None exists. The candidate is a sketch, not a analyzed primitive.

## 7. Complexity and parameter analysis

Per round: `4` power maps (`x^7`, about `4` multiplications each with square-and-
multiply) and a `4×4` matrix multiplication (`16` field multiplications), so roughly
`32` field multiplications plus additions per round. For `8` rounds, about `256` field
multiplications per permutation, plus key/constant additions.

| Primitive | Native cost | Circuit cost | Maturity |
|---|---|---|---|
| AC-Nonlinear-1 | ~256 field mults / permutation | Low multiplicative depth | None |
| Poseidon2 | Similar order | Designed for circuits | Published, analyzed |
| AES-256 | Hardware-accelerated | High circuit cost | Very mature |
| SHA-256 | Dedicated instructions | Moderate | Very mature |

For file encryption on desktop/mobile, AES or ChaCha20 is faster and far better
understood. The only plausible advantage is in a proof system, which AegisCrypt does
not use.

## 8. Known-attack analysis

| Attack class | Relevance | Notes |
|---|---|---|
| Algebraic / Gröbner basis | High | Power-law S-boxes are algebraic; CICO attacks are the standard tool (P11–P13) |
| Interpolation / degree growth | High | Low-degree S-boxes can have exploitable degree growth |
| Differential / linear cryptanalysis | High | MDS layer helps, but round count is unanalyzed |
| Invariant subspaces / nonlinear invariants | High | Common failure of AO designs |
| Guess-and-determine | Medium | Depends on rate and field size |
| Side-channel | High | Field multiplication and inversion are data-dependent unless carefully coded |
| Related-key attacks | Medium | The keyed permutation is a simple feed-forward |

No attack was run in this phase. The absence of a published attack is **not** evidence
of security.

## 9. Comparison with established constructions

| Scheme | Design | Standard | Cryptanalysis | Product fit |
|---|---|---|---|---|
| Poseidon2 | AO sponge, HADES | Widely used in ZK | Active (P11, P12) | ZK only |
| Rescue-Prime | AO sponge | ZK ecosystem | Active | ZK only |
| MiMC | Low-degree AO | ZK ecosystem | Active (B110) | ZK only |
| SHA-256 / SHA-3 | Dedicated hashes | FIPS | Extensive | General |
| AC-Nonlinear-1 | Power-law SPN sponge | None | **None** | None |

## 10. Novelty assessment

- The design is a conventional SPN/sponge with a power-law S-box and a Cauchy MDS
  matrix; these are standard components in the AO literature (B109–B112, P11–P13).
- No new hardness assumption, attack, or proof is offered.
- The candidate solves a zero-knowledge circuit problem that AegisCrypt does not have
  (RJ6).
- The name does not collide with an established cryptographic term, but that is not a
  contribution.

**Novelty verdict:** non-novel and out of scope.

## 11. Verdict and what would revive it

**Rejected.** Reasons:

- **RJ1:** no new assumption or reduction.
- **RJ2:** slower and less analyzed than AES/ChaCha20/SHA-2/SHA-3 for the product.
- **RJ3:** no cryptanalysis and no security argument.
- **RJ5:** side-channel and implementation risk are high.
- **RJ6:** no zero-knowledge product requirement.

**Would revive if:** AegisCrypt adds a zero-knowledge feature, and the design
outperforms Poseidon2/Rescue-Prime in a specific circuit model with a published
cryptanalysis. That is a separate research program and would still need independent
review.

## 12. Uncertainties

See [`UNCERTAINTIES.md`](UNCERTAINTIES.md): U05 (algebraic security), U06 (sponge
bounds), U10 (side channels), U13 (no implementation), U14 (no review), U15 (search
limits).

## 13. References

- B109 Poseidon, B110 MiMC, B111/B112 AO cryptanalysis, B16 Ascon (contrast).
- P11 Poseidon/Neptune, P12 Poseidonb/Poseidon2b, P13 algebraic attacks.
- Phase 1 [`REPORT.md`](../literature_review/REPORT.md) Section 13.
