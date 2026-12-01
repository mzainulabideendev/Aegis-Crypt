# Research Method

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This method governs unproven research. It
> does not create a security guarantee.

- **Date:** 2026-12-01
- **Applies to:** AC-Lattice, AC-Code, AC-Nonlinear, AC-Hash, AC-Hybrid

## 1. Question

Phase 1 found that AegisCrypt can be built from standardized primitives. Phase 2 asks
a narrower question:

> Is there an original construction in any of the five streams that has a defensible
> security argument **and** a research advantage over the standardized alternative?

Both halves are required. A construction that is merely different is not a
contribution. A construction that is faster but has no security argument is not a
contribution either.

## 2. Candidate template

Each stream document uses the same structure:

1. **Novelty hypothesis.** The exact claimed difference from prior work.
2. **Formal definitions.** Sets, distributions, algorithms, parameter space.
3. **Parameter specification.** Symbolic parameters and, where safe, illustrative
   values borrowed from a standard.
4. **Key generation.** Inputs, outputs, invariants.
5. **Encryption/decryption, encapsulation/decapsulation, or signing/verification.**
6. **Correctness argument.** Why honest execution agrees, and with what probability.
7. **Security assumptions.** Numbered, explicit, and falsifiable.
8. **Security games.** IND-CPA, IND-CCA, EUF-CMA, PRP, CR, or a stream-specific game.
9. **Reduction analysis.** What is proven, what is only sketched, and where a proof
   fails.
10. **Complexity and parameter analysis.** Asymptotic operations, communication
    sizes, and the cost relative to a named standard.
11. **Known-attack analysis.** Published attacks and attack classes that apply.
12. **Comparison.** A named standardized construction, not a straw man.
13. **Novelty assessment.** Prior art and whether the difference survives it.
14. **Verdict.** Accept for further research, reject, or reject as non-novel.
15. **Uncertainties.** Pointers into [`UNCERTAINTIES.md`](UNCERTAINTIES.md).

## 3. Rejection criteria

A candidate is rejected if **any** of the following holds:

| ID | Criterion | Meaning |
|---|---|---|
| RJ1 | **No new assumption or reduction** | The construction reuses a standard assumption without a new theorem or a new tightness/robustness result. |
| RJ2 | **No advantage** | It is larger, slower, or more complex than a standardized construction with the same or stronger evidence. |
| RJ3 | **No defensible security argument** | There is no proof, no convincing reduction sketch, and no well-studied attack surface. |
| RJ4 | **Novelty fails** | Closely related prior work already contains the idea, or the difference is an obvious parameter choice. |
| RJ5 | **Unacceptable implementation risk** | Correctness or side-channel behaviour cannot be analyzed with available evidence. |
| RJ6 | **No product need** | The construction solves a problem AegisCrypt does not have. |
| RJ7 | **Naming or standards conflict** | The label collides with an established term or implies a standard status it lacks. |

Passing all seven is necessary, not sufficient. A candidate also needs a realistic
path to the promotion gate in
[`../../specifications/PRODUCTION_VS_EXPERIMENTAL.md`](../../specifications/PRODUCTION_VS_EXPERIMENTAL.md).

## 4. Notation

| Symbol | Meaning |
|---|---|
| `λ` | Security parameter |
| `negl(λ)` | A function smaller than every inverse polynomial for large `λ` |
| `x ←$ S` | Uniform sampling from finite set `S` |
| `D_0 ≈_c D_1` | Computational indistinguishability |
| `A` | Adversary; PPT unless stated; quantum adversaries are called out explicitly |
| `R_q` | `Z_q[X]/(X^n + 1)` for lattice schemes |
| `R` | `F_2[X]/(X^r - 1)` for quasi-cyclic code schemes |
| `wt(·)` | Hamming weight |
| `H(·)` | A hash function; `H` is a random oracle only when explicitly modeled |
| `KDF`, `PRF` | Key-derivation function and pseudorandom function |
| `⊥` | Rejection / failure |
| `ct`, `pk`, `sk`, `ss` | Ciphertext, public key, secret key, shared secret |

All algorithms are randomized unless stated. Probabilities are over the coins of the
algorithms and the adversary.

## 5. Security-game conventions

A game is written as a sequence of challenger steps and an adversary win condition.
The advantage is

```
Adv^G_A(λ) = | Pr[G_A(λ) = 1] - 1/2 |
```

for distinguishing games, and `Pr[win]` for unforgeability or collision games.

### 5.1 KEM IND-CPA

1. `(pk, sk) ← KeyGen(1^λ)`.
2. `(ct*, K0*) ← Encaps(pk)`; `K1* ←$ K`; `b ←$ {0,1}`.
3. `b' ← A(pk, ct*, Kb*)`.
4. `A` wins if `b' = b`.

### 5.2 KEM IND-CCA

As IND-CPA, but `A` has access to `Decaps(sk, ·)` with the restriction that it may not
query `ct*`. The oracle returns `⊥` on malformed input and must not leak why.

### 5.3 PKE IND-CPA / IND-CCA

The challenger generates a key pair, `A` chooses two equal-length messages `m0, m1`,
receives an encryption of `mb`, and guesses `b`. IND-CCA adds a decryption oracle that
may not be queried on the challenge ciphertext.

### 5.4 Signature EUF-CMA

`A` receives `pk` and a signing oracle. It wins if it outputs `(m, σ)` for a message
`m` it did not query and `Verify(pk, m, σ) = 1`.

### 5.5 Hash games

- **CR:** `A(1^λ) → (m0, m1)` with `m0 ≠ m1` and `H(m0) = H(m1)`.
- **PRE:** `x* ←$ D`; `y ← H(x*)`; `A(1^λ, y) → x` with `H(x) = y`.
- **SPR:** `x* ←$ D`; `A(1^λ, x*) → x ≠ x*` with `H(x) = H(x*)`.

### 5.6 PRP / ideal-permutation games

`A` has oracle access to either a keyed permutation `P_k` or a uniformly random
permutation, and must distinguish them. Sponge bounds in the ideal-permutation model
do **not** automatically apply to a concrete permutation.

### 5.7 AEAD

- **IND-CPA:** nonce-respecting `A` cannot distinguish encryptions of equal-length
  messages.
- **INT-CTXT:** `A` cannot produce a ciphertext that decrypts successfully and was
  not produced by the encryption oracle.

Nonce-misuse games are separate and must be named explicitly if claimed.

## 6. Reduction honesty rules

1. A sketch is labelled **sketch**, never **proof**.
2. Every game hop names the assumption it uses.
3. If a hop needs an unproven property (for example, "HKDF is a dual-PRF in the
   quantum random-oracle model"), that property is listed as an assumption, not
   hidden.
4. Tightness losses are stated if known; "tight" is not claimed without checking.
5. A proof of a component does not transfer automatically to a composition. The
   composition needs its own argument.
6. If no reduction is known, the document says so and explains what a proof would
   require.

## 7. Complexity conventions

- Count group/ring operations and asymptotic bit operations; do not invent benchmark
  numbers.
- Communication sizes are given in bytes and compared with a named standard.
- Side-channel cost is discussed qualitatively unless measurements exist.
- A construction that is only asymptotically comparable but concretely larger is
  recorded as a disadvantage.

## 8. Novelty-search protocol

For each candidate:

1. Search the candidate label and the underlying idea separately.
2. Search the closest standardized construction and its variants.
3. Search recent IACR ePrint, CFRG, NIST, and peer-reviewed venues.
4. Record the query, date, result, and implication in
   [`PRIOR_ART.md`](PRIOR_ART.md).
5. Treat "no exact name match" as **no evidence**, not as novelty.
6. If the idea is a known construction with a new label, the verdict is
   **non-novel**.

The search is not exhaustive. It is a good-faith check, and its limits are recorded.

## 9. Evidence and language rules

- Never describe a candidate as secure, quantum-safe, or impossible to break.
- Say "relies on assumption X" and "no proof is established".
- Distinguish "no known attack" from "resistant to attack".
- A negative result is a valid Phase 2 outcome.
- Research never becomes production without the promotion gate and an ADR.

## 10. Viability scorecard

| Criterion | AC-Lattice | AC-Code | AC-Nonlinear | AC-Hash | AC-Hybrid |
|---|---|---|---|---|---|
| New assumption / theorem | Fail | Fail | Fail | Fail | Fail |
| Advantage over standard | Fail | Fail | Fail | Fail | Fail |
| Defensible security argument | Fail | Fail | Fail | Pass (folklore) | Partial |
| Novelty survives prior art | Fail | Fail | Fail | Fail | Fail |
| Implementation risk acceptable | Partial | Fail | Fail | Pass | Partial |
| Product need | Fail | Partial | Fail | Partial | Pass |
| No naming conflict | Fail | Fail | Pass | Pass | Pass |

No column passes every row. See [`REVIEW.md`](REVIEW.md) for the reasoning.
