# AC-Code-1 — Rate-Adaptive QC-MDPC KEM

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This construction is unproven, unaudited,
> and **rejected** as a production or novel research candidate. Do not implement it
> for real data.

- **Stream:** AC-Code
- **Candidate:** AC-Code-1
- **Date:** 2026-12-01
- **Verdict:** **Rejected** (RJ1, RJ2, RJ3, RJ4, RJ5, RJ7)
- **Related:** [`METHOD.md`](METHOD.md), [`PRIOR_ART.md`](PRIOR_ART.md),
  [`UNCERTAINTIES.md`](UNCERTAINTIES.md)

## 1. Novelty hypothesis

**Claimed idea.** Use a quasi-cyclic moderate-density parity-check (QC-MDPC) code with
a *selectable code rate* (`s = 2` or `s = 3`, where the code length is `s·r`) so that
one family can serve multiple security levels while keeping the block size `r`
constant.

**Exact novelty claim.** The primitive remains McEliece/Niederreiter-style code-based
encryption. The only proposed difference is a rate parameter shared across security
levels, with the decoder and key generation adapted to each rate. No new decoding
problem, structural assumption, or reduction is claimed.

This is a parameter-family hypothesis, not a new hardness assumption.

## 2. Formal definitions

### 2.1 Ring and codes

Let `r` be an odd prime and `R = F_2[X]/(X^r - 1)`. Multiplication in `R` is cyclic
convolution. A **quasi-cyclic (QC) code** of index `s` and block size `r` is a binary
linear code of length `n = s·r` invariant under cyclic shifts of each block.

For `s = 2`, a parity-check matrix is

```
H = [ H0 | H1 ]
```

where each `H_i` is the `r × r` circulant matrix of a vector `h_i ∈ R`. The code is
`C = { c ∈ F_2^{2r} : H c^T = 0 }`.

A **QC-MDPC code** chooses `h0, h1` with row weight `w/2` each, so each column of `H`
has weight `w` (moderate density). The secret decoder exploits the sparse structure.

### 2.2 Parameters

| Parameter | Meaning | Candidate value |
|---|---|---|
| `λ` | Target security parameter | 128 / 192 / 256 |
| `r` | Circulant block size | Symbolic; illustrative `r = 12,323` |
| `s` | Code index / rate denominator | `2` or `3` |
| `n` | Code length | `s·r` |
| `k` | Message length | `(s-1)·r` for systematic form |
| `w` | Column weight of `H` | Symbolic, even |
| `t` | Error weight per encryption | Symbolic |
| `δ` | Decoding failure rate (DFR) | Must be ≤ `2^-λ` for the CCA argument |
| `D` | Decoder | Bit-flipping / BF-style, specified separately |

Concrete `r, w, t` values are **not selected**. A real instantiation would need a DFR
study for each rate, which this candidate does not have. The illustrative `r` is
borrowed from the QC-MDPC design space, not endorsed.

### 2.3 Key generation

```
KeyGen(1^λ, s):
  repeat:
    h0, h1 ←$ R with wt(h0) = wt(h1) = w/2
    if h0 is not invertible in R: continue
    H ← [ circ(h0) | circ(h1) ]          // for s = 2
    G ← systematic generator of ker(H)   // k × n binary matrix
    if G cannot be put in systematic form: continue
  sk ← (h0, h1, D)
  pk ← (G, s, r, w, t)
  return (pk, sk)
```

For `s = 3`, `H = [H0 | H1 | H2]` and the same construction applies with three sparse
blocks. The public key is a systematic generator; the secret is the sparse
parity-check description and the decoder.

**Invariant:** `G H^T = 0` over `F_2`, and `H` has column weight `w`.

### 2.4 Encryption (PKE component)

```
Encrypt(pk, m; ρ):
  e ←$ {0,1}^n with wt(e) = t      // deterministic from ρ in the KEM
  c ← m G + e
  return c
```

`m ∈ {0,1}^k`. The error vector is the only source of randomization in the PKE; the
KEM derives it deterministically from a seed so that re-encryption is possible.

### 2.5 Decryption

```
Decrypt(sk, c):
  m ← D(H, c)                       // decode to the nearest codeword
  if decoding fails: return ⊥
  return m
```

`D` is a probabilistic bit-flipping-style decoder with a bounded number of iterations.
Its failure probability is `δ`, which depends on `r, w, t` and the decoder.

### 2.6 KEM (FO-style)

```
Encaps(pk):
  m ←$ {0,1}^k
  (K, ρ) ← G(m || H(pk))            // G is a domain-separated hash/XOF
  c ← Encrypt(pk, m; ρ)
  return (ct = c, K)

Decaps(sk, pk, ct):
  m' ← Decrypt(sk, ct)
  if m' = ⊥: return ⊥
  (K', ρ') ← G(m' || H(pk))
  c' ← Encrypt(pk, m'; ρ')
  if c' ≠ ct: return ⊥
  return K'
```

This is the standard Fujisaki–Okamoto shape. It is not a new transform.

## 3. Correctness argument

**Lemma 1 (decoding correctness).** If `wt(e) ≤ t` and `D` corrects every error
pattern of weight at most `t`, then `Decrypt(sk, mG + e) = m`.

**Lemma 2 (KEM correctness).** If `Decrypt` succeeds and `G` is deterministic, then
`Decaps(sk, pk, Encaps(pk)) = K` except with probability `δ`, the DFR.

*Proof.* On success, `m' = m`, so `(K', ρ') = (K, ρ)`, the re-encryption matches, and
the same key is returned. ∎

**Status.** Lemma 1 is conditional on the decoder's correction radius. For a
probabilistic decoder, the relevant quantity is not a fixed radius but the DFR `δ`,
which must be measured or bounded. This document does not bound `δ` for any parameter
set, and the rate-adaptive variant has no DFR analysis at all.

## 4. Security assumptions

| ID | Assumption | Status |
|---|---|---|
| A1 | The QC syndrome-decoding problem is hard for the chosen `(r, s, w, t)` | Standard-style; parameter-specific |
| A2 | The public systematic generator hides the QC structure (code indistinguishability) | **Not proven** for this family |
| A3 | The FO transform yields IND-CCA from IND-CPA plus DFR `δ ≤ 2^-λ` | Standard result for appropriate KEMs; applicability must be checked |
| A4 | `G` and `H` are domain-separated and collision-resistant | Standard |
| A5 | The decoder is constant-time and does not leak failure information | Implementation assumption |
| A6 | Error vectors are independent and have exactly weight `t` | Implementation assumption |

A2 and A5 are the weak points. Code indistinguishability for QC-MDPC is an assumption,
not a theorem, and decoder behaviour is a known attack surface.

## 5. Security games

### 5.1 PKE IND-CPA

1. `(pk, sk) ← KeyGen(1^λ, s)`.
2. `(m0, m1) ← A(pk)` with `|m0| = |m1|`.
3. `b ←$ {0,1}`; `c* ← Encrypt(pk, m_b)`.
4. `b' ← A(pk, c*)`; win if `b' = b`.

### 5.2 KEM IND-CCA

1. `(pk, sk) ← KeyGen(1^λ, s)`.
2. `(ct*, K0*) ← Encaps(pk)`; `K1* ←$`; `b ←$`.
3. `b' ← A^{Decaps(sk, pk, ·)}(pk, ct*, Kb*)`, with `ct*` forbidden.
4. Win if `b' = b`.

The decapsulation oracle must return a single `⊥` for all failures, including decoding
failure and re-encryption mismatch, and must not leak timing.

### 5.3 Reaction game (informal)

`A` can submit malformed ciphertexts and observe whether decapsulation succeeds. The
goal is to learn the secret code or the decoding behaviour. This is not a standard
game with a clean advantage definition; it models the reaction-attack literature.

## 6. Reduction analysis

**Theorem status: none for this candidate.**

*Standard path.* The FO transform gives an IND-CCA KEM from an IND-CPA PKE plus a
DFR bound. The IND-CPA reduction for a code-based PKE typically goes through a
decision problem (distinguishing the public code from random) and a decoding problem.
For QC-MDPC, neither step is tight, and the public key is not a random code.

*Where it fails for AC-Code-1.* The rate parameter `s` changes the code length and
the decoder. A reduction for one rate does not automatically cover the other. A
hybrid argument over rates would need a DFR bound and a structural assumption for
each rate. Neither exists here.

*What a proof would need:*

1. a formal definition of the QC-MDPC decision problem for each `s`;
2. a reduction from that problem to the PKE's IND-CPA security;
3. a DFR bound `δ ≤ 2^-λ` for each parameter set, with a verified decoder model;
4. a proof that the FO transform applies to the exact KEM and failure behaviour.

## 7. Complexity and parameter analysis

Cyclic convolution in `R` costs `O(r log r)` with FFT/NTT-style methods, or `O(r^2)`
naively. Encoding is a matrix-vector product; for a systematic QC code it is `s-1`
cyclic convolutions.

| Object | Size (rate 1/s) |
|---|---|
| Public key `G` | `(s-1)·r` bits (systematic representation) |
| Ciphertext | `s·r` bits |
| Secret key | `2` or `3` sparse circulants + decoder state |
| Error weight | `t` |

For `s = 3`, the public key and ciphertext grow relative to `s = 2`; the decoding
threshold and DFR change. There is no free lunch: a higher rate reduces ciphertext
expansion but makes decoding harder and the DFR analysis more delicate.

## 8. Known-attack analysis

| Attack class | Relevance | Notes |
|---|---|---|
| Information-set decoding (Prange, Stern, MMT, BJMM) | Applies to the code | Improves with code length; parameters need margin |
| Distance-spectrum / GJS attack | Applies to QC-MDPC | Exploits the sparse parity-check structure (P09) |
| Weak-key recovery | Applies | Some QC-MDPC keys are weaker than average (P09) |
| Reaction attacks | Applies | Decoding failures leak information; the KEM must not expose them |
| Fault injection on decoding | Applies | Faults during decoding can reveal the secret (P07/P08 context) |
| Side-channel timing | Applies | Bit-flipping loops are data-dependent; constant-time decoding is hard |
| Structural attacks on new code families | Applies to any rate-adaptive variant | Historical breaks of compact McEliece variants (B100) are a warning |
| Quantum attacks | Applies | Code-based problems are believed post-quantum; no claim is made here |

The `s = 3` variant has no dedicated cryptanalysis. A new code rate changes the
decoding landscape and can invalidate parameters that are safe at `s = 2`.

## 9. Comparison with established constructions

| Scheme | Code family | Public key | Ciphertext | DFR analysis | Standard |
|---|---|---|---|---|---|
| Classic McEliece | Binary Goppa | ~261 KB (mceliece348864) | 96 B | Conservative | NIST submission |
| HQC | QC-MDPC-like | Compact | Compact | Active analysis (P07, P08) | NIST selection 2025 |
| BIKE | QC-MDPC | Compact | Compact | Active analysis; weak keys (P09) | NIST round 4 |
| AC-Code-1 | Rate-adaptive QC-MDPC | Compact | Grows with `s` | **None for this variant** | None |

AC-Code-1 has no size advantage over HQC/BIKE and no conservative security advantage
over Classic McEliece. Its only claimed difference — a selectable rate — is a
parameter knob that makes analysis harder, not a cryptographic advance.

## 10. Novelty assessment

- "AC-code" is an established term in statistics (auto-censoring code, P17); the label
  collides.
- QC-MDPC KEMs are represented by BIKE and HQC, with published specifications and
  active cryptanalysis (P07–P10).
- Rate selection in coding theory is standard; changing `s` is a parameter choice.
- No new decoding hardness result, structural assumption, or reduction was found or
  produced.

**Novelty verdict:** non-novel. The candidate is a parameter family around known
code-based KEMs.

## 11. Verdict and what would revive it

**Rejected.** Reasons:

- **RJ1:** no new assumption or reduction.
- **RJ2:** no size or security advantage over HQC/BIKE/McEliece.
- **RJ3:** no DFR analysis; code indistinguishability is assumed, not proven.
- **RJ4:** QC-MDPC KEMs and rate selection are known.
- **RJ5:** constant-time decoding and failure behaviour are unresolved.
- **RJ7:** label collision.

**Would revive if:** a new code family or decoder is proposed with a concrete
decoding-hardness argument, a measured DFR bound, and resistance to structural and
reaction attacks — and it beats HQC/BIKE on size or confidence. That is a multi-year
research program, not a Phase 2 sketch.

## 12. Uncertainties

See [`UNCERTAINTIES.md`](UNCERTAINTIES.md): U03 (DFR), U04 (structural attacks), U10
(side channels), U11 (quantum margins), U13 (no implementation), U14 (no review), U15
(search limits).

## 13. References

- B97–B103 code-based foundations and NIST selections.
- P07 HQC specification, P08 HQC DFR, P09 QC-MDPC weak keys, P10 NIST IR 8545,
  P17 AC-code name collision.
- Phase 1 [`REPORT.md`](../literature_review/REPORT.md) Section 11.
