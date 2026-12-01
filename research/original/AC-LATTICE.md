# AC-Lattice-1 — Dual-Instance Rank-Heterogeneous MLWE KEM

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This construction is unproven, unaudited,
> and **rejected** as a production or novel research candidate. Do not implement it
> for real data.

- **Stream:** AC-Lattice
- **Candidate:** AC-Lattice-1
- **Date:** 2026-12-01
- **Verdict:** **Rejected** (RJ1, RJ2, RJ3, RJ4, RJ7)
- **Related:** [`METHOD.md`](METHOD.md), [`PRIOR_ART.md`](PRIOR_ART.md),
  [`UNCERTAINTIES.md`](UNCERTAINTIES.md)

## 1. Novelty hypothesis

**Claimed idea.** Derive one key from two independent MLWE instances with different
module ranks (`k1 = 2`, `k2 = 3`), hoping to hedge against a parameter-selection
error in a single rank and to make a single-instance break insufficient.

**Exact novelty claim.** The scheme is a *composition* of two ML-KEM-like KEMs with a
KDF, not a new hardness assumption. The only differences from ML-KEM are:

1. two instances with different ranks are carried in one ciphertext, and
2. the shared secret is derived from both instance secrets and the full transcript.

No new reduction, tightness result, or hardness assumption is claimed. The hypothesis
is therefore an engineering-composition hypothesis, not a mathematical one.

## 2. Formal definitions

### 2.1 Ring and distributions

Let `n = 256`, `q = 3329`, and

```
R_q = Z_q[X] / (X^n + 1).
```

For `η ≥ 1`, let `χ_η` be the centered binomial distribution on `R` obtained by
sampling `2η` bits per coefficient and subtracting the number of ones from `η`.
For a vector `v`, `v ← χ_η^k` means each coordinate is sampled independently.

**Definition 1 (MLWE).** For parameters `(n, q, k, χ)`, the module-learning-with-errors
distribution `MLWE_{n,q,k,χ}` is the output of

```
A ←$ R_q^{k×k};  s ← χ^k;  e ← χ^k;  return (A, A^T s + e).
```

The decisional problem is to distinguish this from `(A, u)` with `u ←$ R_q^k`.

### 2.2 Encoding and compression

For `d ≤ ⌈log2 q⌉`, define

```
Compress_q(x, d) = ⌊(2^d / q) · x⌉ mod 2^d
Decompress_q(y, d) = ⌊(q / 2^d) · y⌉
```

with rounding to nearest and reduction into `[0, q)`. Let `Encode_1: {0,1}^256 → R_q`
map each bit to `0` or `⌈q/2⌉`, and let `Decode_1: R_q → {0,1}^256` recover a bit by
comparing each coefficient to `q/4`.

### 2.3 Parameters

| Parameter | Value | Source / rationale |
|---|---|---|
| `n` | 256 | ML-KEM ring dimension |
| `q` | 3329 | ML-KEM modulus |
| `k1` | 2 | ML-KEM-512 rank |
| `k2` | 3 | ML-KEM-768 rank |
| `η1`, `η2` | 2 | Illustrative; ML-KEM uses different η per parameter set |
| `du` | 10 | ML-KEM compression |
| `dv` | 4 | ML-KEM compression |
| `|ss|` | 32 bytes | Shared-secret length |
| `KDF` | HKDF-SHA-256 | Chosen for this candidate; not proven a dual-PRF |
| `label` | `"AC-Lattice-1"` | Domain separation |

The parameter values are borrowed to make the analysis concrete. They are **not** an
endorsement of a new parameter set, and the combination is not covered by FIPS 203.

### 2.4 Algorithms

**KeyGen(1^λ):**

```
seed_A, seed_B ←$ {0,1}^256
A ← Gen(seed_A) ∈ R_q^{k1×k1}
B ← Gen(seed_B) ∈ R_q^{k2×k2}
s1, e1 ← χ_η1^{k1}
t1 ← A^T s1 + e1
s2, e2 ← χ_η2^{k2}
t2 ← B^T s2 + e2
pk ← (t1, t2, seed_A, seed_B)
sk ← (s1, e1, s2, e2)
return (pk, sk)
```

**Encaps(pk):**

```
for i in {1,2}:
    m_i ←$ {0,1}^256
    (K_i, ρ_i) ← G(m_i || H(pk_i))          // G outputs 256 + 256 bits
    (r_i, e_i', e_i'') ← Expand(ρ_i)         // PRF-derived noise
    u_i ← A_i r_i + e_i'
    v_i ← t_i^T r_i + e_i'' + Encode_1(m_i)
    c_i ← (Compress_q(u_i, du), Compress_q(v_i, dv))
    ss_i ← K_i
τ ← label || pk || c1 || c2
K ← HKDF-SHA-256(salt = SHA-256(τ),
                  ikm  = ss1 || ss2,
                  info = label || SHA-256(τ),
                  L    = 32)
return (ct = (c1, c2), K)
```

Here `G` is a domain-separated hash/XOF (for example SHA-512 with a fixed prefix),
`H(pk_i)` is a hash of the encoded component public key, and `Expand` is a
domain-separated PRF that produces the noise polynomials. The construction is
ML-KEM's encapsulation shape applied twice; the new part is only the final KDF.

**Decaps(sk, pk, ct):**

```
parse ct as (c1, c2); reject on non-canonical encoding
(u1, v1) ← Decompress(c1);  (u2, v2) ← Decompress(c2)
for i in {1,2}:
    m_i' ← Decode_1(v_i - s_i^T u_i)
    (K_i', ρ_i') ← G(m_i' || H(pk_i))
    (r_i', e_i'', e_i''') ← Expand(ρ_i')
    u_i* ← A_i r_i' + e_i''
    v_i* ← t_i^T r_i' + e_i''' + Encode_1(m_i')
    if (Compress_q(u_i*, du), Compress_q(v_i*, dv)) ≠ c_i: return ⊥
    ss_i ← K_i'
τ ← label || pk || c1 || c2
K ← HKDF-SHA-256(salt = SHA-256(τ),
                  ikm  = ss1 || ss2,
                  info = label || SHA-256(τ),
                  L    = 32)
return K
```

The re-encryption check is per component, but the shared secret is combined across
both. This avoids the impossible sender-side computation of `s_i^T u_i` and matches
the ML-KEM FO shape. It also makes the composition gap precise: the two FO checks are
independent, but the final KDF couples their outputs and the transcript.

## 3. Correctness argument

For component `i`, write `m_hat_i = Encode_1(m_i)`, `t_i = A_i^T s_i + e_i`, and
`u_i = A_i r_i + e_i'`. Then

```
v_i - s_i^T u_i
  = (s_i^T A_i r_i + e_i^T r_i + e_i'' + m_hat) - s_i^T (A_i r_i + e_i')
  = m_hat + (e_i^T r_i + e_i'' - s_i^T e_i').
```

Let `n_i = e_i^T r_i + e_i'' - s_i^T e_i'`. If every coefficient of `n_i` is strictly
less than `q/4` in absolute value, `Decode_1` recovers `m` exactly.

**Lemma 1 (component correctness).** If `||n_i||_∞ < q/4`, then component `i`
decrypts correctly.

**Lemma 2 (combined correctness).** If both components decrypt correctly and `KDF` is
deterministic, then `Decaps(sk, pk, Encaps(pk)) = K` except with probability at most
`δ1 + δ2`, where `δ_i` is the decryption-failure probability of component `i`.

*Proof.* Union bound over the two component failures; on the intersection of the
success events, both `m_i'` equal `m`, the re-encryption check passes, both `ss_i`
match, and the KDF input is identical. ∎

**Status.** Lemma 1 is the standard ML-KEM noise argument applied per component, but
the concrete bound for these parameters is **not derived here**. Lemma 2 is valid but
does not establish IND-CCA security; it only establishes correctness. The combined
re-encryption check and the KDF are new, so the standard's correctness analysis does
not transfer verbatim.

## 4. Security assumptions

| ID | Assumption | Status |
|---|---|---|
| A1 | `MLWE_{n,q,k1,χ1}` is hard for PPT adversaries | Standard-style; parameter-specific |
| A2 | `MLWE_{n,q,k2,χ2}` is hard for PPT adversaries | Standard-style; parameter-specific |
| A3 | `HKDF-SHA-256` is a dual-PRF when at least one input is uniformly random | **Not proven** in ROM or QROM |
| A4 | `SHA-256` is collision-resistant on the transcript encoding | Standard |
| A5 | The per-component FO transform yields IND-CCA KEMs | Relies on the standard analysis; composition not covered |
| A6 | All randomness is independent and unbiased | Implementation assumption |
| A7 | The combined re-encryption check is a valid FO-style validity check | **Not proven** for this composition |

A3 and A7 are the load-bearing unproven assumptions. Without them, the candidate has
no security argument beyond "each half looks like ML-KEM".

## 5. Security games

### 5.1 KEM IND-CPA

1. `(pk, sk) ← KeyGen(1^λ)`.
2. `(ct*, K0*) ← Encaps(pk)`; `K1* ←$ {0,1}^32`; `b ←$ {0,1}`.
3. `b' ← A(pk, ct*, Kb*)`.
4. `A` wins if `b' = b`.

### 5.2 KEM IND-CCA

As above, with a `Decaps(sk, pk, ·)` oracle that rejects `ct*` and returns `⊥` on
invalid ciphertexts without revealing the failure reason.

### 5.3 HEDGE (component-compromise) game

This game formalizes the claimed benefit of carrying two instances.

1. `(pk, sk) ← KeyGen(1^λ)`; split `sk = (sk1, sk2)`.
2. `A` receives `(pk, sk1)`.
3. `(ct*, K0*) ← Encaps(pk)`; `K1* ←$ {0,1}^32`; `b ←$ {0,1}`.
4. `b' ← A(ct*, Kb*)`.
5. `A` wins if `b' = b`.

If the construction worked as intended, HEDGE should be hard under A2 + A3 even when
`sk1` is known. No proof is established.

## 6. Reduction analysis

**Theorem status: none.** The following is a sketch of what a proof would attempt,
and where it fails.

*Sketch.* Let `H0` be the real IND-CCA game.

- `H0 ≈ H1`: replace `ss1` with a uniform random value. This would follow from A1
  and the FO transform for component 1. **Gap:** the combined re-encryption check uses
  `m' = m1' || m2'` and one `G` output for both components; changing `ss1` can change
  `m1'` and therefore `ρ2`, so the component-2 simulation is entangled.
- `H1 ≈ H2`: replace `ss2` with uniform. Same entanglement in the other direction.
- `H2 ≈ H3`: replace `K` with uniform. This would follow from A3 (dual-PRF) because
  both inputs are now uniform. **Gap:** A3 is not a standard theorem for HKDF, and the
  QROM behaviour is not established.
- `H3` is the random-key game, so the advantage is zero.

The sketch fails at the composition of the FO checks and at the dual-PRF assumption.
A valid proof would need:

1. a composition lemma for two FO-transformed KEMs sharing one validity check;
2. a dual-PRF theorem for HKDF-SHA-256 in the relevant model;
3. a treatment of malformed ciphertexts and implicit rejection;
4. a tightness analysis for the two-instance hybrid.

## 7. Complexity and parameter analysis

Let `NTT(n)` be the cost of one negacyclic NTT multiplication in `R_q`, `O(n log n)`.

| Operation | Dominant cost |
|---|---|
| KeyGen | `(k1^2 + k2^2) · NTT(n)` |
| Encaps | `(k1^2 + k2^2 + k1 + k2) · NTT(n)` + KDF |
| Decaps | same as Encaps + re-encryption |

| Object | Size |
|---|---|
| `pk` | 800 + 1184 = **1984 bytes** |
| `ct` | 768 + 1088 = **1856 bytes** |
| `ss` | 32 bytes |
| ML-KEM-768 comparison | `pk` 1184, `ct` 1088, `ss` 32 |

The candidate is about **67.6% larger in public key** and **70.6% larger in
ciphertext** than ML-KEM-768, before any metadata. It performs two key generations and
two encapsulations. There is no benchmark in this phase; the operation count is
enough to show there is no performance advantage.

## 8. Known-attack analysis

| Attack class | Relevance | Notes |
|---|---|---|
| Primal/dual lattice reduction, BKZ, sieving | Applies to each MLWE instance | No practical break of ML-KEM parameters is known; concrete estimates move over time (B95) |
| Side-channel decapsulation | Applies to each instance | Timing/division leaks such as KyberSlash (B146); constant-time review required |
| FO/validity-check attacks | Applies to the combined check | A malformed ciphertext that passes one component but not the other must not create an oracle |
| Combiner attacks | Applies to the KDF | If the transcript is not bound, ciphertext substitution can mix components |
| Component compromise | The claimed hedge | If `ss1` leaks, security rests on A2 + A3; this is the HEDGE game, unproven |
| Multi-instance correlation | New surface | Two instances under one key are not automatically as hard as the harder instance |
| Quantum attacks | Applies | Shor does not break MLWE, but quantum lattice algorithms reduce margins; Grover is not the main issue |

## 9. Comparison with established constructions

| Scheme | Assumption | `pk` | `ct` | Proof | Notes |
|---|---|---|---|---|---|
| ML-KEM-768 (FIPS 203) | MLWE rank 3 | 1184 B | 1088 B | Standard analysis | One instance, standardized |
| X-Wing | X25519 + ML-KEM-768 | 1216 B | 1120 B | Proven combiner | Diversifies assumptions |
| AC-Lattice-1 | MLWE rank 2 + rank 3 | 1984 B | 1856 B | **None** | Larger, no diversification |

AC-Lattice-1 is strictly dominated by X-Wing: X-Wing is smaller, diversifies the
assumption (classical DH plus lattice), and has a published proof. AC-Lattice-1
diversifies only the rank inside one assumption family, which is not the threat that
hybrid cryptography is meant to address.

## 10. Novelty assessment

- No prior cryptographic construction named "AC-Lattice" was found; the name is an
  established order-theory term (P16), so the label is unusable externally.
- Dual-instance KEMs are a form of KEM combiner; the combiner literature is mature
  (P04, P05, P18).
- ML-KEM parameter variants are an active space (P06); rank heterogeneity is a
  parameter choice, not a new hardness result.
- No new reduction, tightness result, or attack was found or produced.

**Novelty verdict:** the exact byte-level composition may be unpublished, but the
cryptographic idea is an obvious composition of known components. That is not enough
for a research contribution.

## 11. Verdict and what would revive it

**Rejected.** Reasons:

- **RJ1:** no new assumption or reduction.
- **RJ2:** larger and slower than X-Wing with no security advantage.
- **RJ3:** no proof; the composition gaps are explicit.
- **RJ4:** the idea is a known combiner pattern.
- **RJ7:** the label collides with an established mathematical term.

**Would revive if:** someone proves a multi-instance MLWE theorem that gives a real
advantage (for example, tighter security or resistance to a specific parameter attack
at lower cost), or demonstrates a concrete failure of single-instance ML-KEM that the
second rank prevents. Neither exists in this review.

## 12. Uncertainties

See [`UNCERTAINTIES.md`](UNCERTAINTIES.md): U01 (composition proof), U02 (HKDF
dual-PRF), U10 (side channels), U11 (quantum parameter margins), U13 (no
implementation), U14 (no independent review), U15 (search limits).

## 13. References

- B19 FIPS 203 (ML-KEM), B93 Kyber, B95 lattice attacks, B146 KyberSlash.
- P04 split-key PRFs, P05 KEM combiners, P06 KyFrog, P16 AC-lattice name collision,
  P18 SP 800-227.
- Phase 1 [`REPORT.md`](../literature_review/REPORT.md) Sections 10 and 14.
