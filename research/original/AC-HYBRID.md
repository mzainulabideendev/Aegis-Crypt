# AC-Hybrid-1 — Transcript-Bound Split-Key KEM Combiner

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This construction is unproven and
> **rejected as novel research**. It closely matches X-Wing and the 2026
> transcript-bound combiner literature. Do not present it as a new hybrid KEM.

- **Stream:** AC-Hybrid
- **Candidate:** AC-Hybrid-1
- **Date:** 2026-12-01
- **Verdict:** **Rejected as novel research** (RJ1, RJ2, RJ4); it is a plausible
  engineering instantiation of known combiners
- **Related:** [`METHOD.md`](METHOD.md), [`PRIOR_ART.md`](PRIOR_ART.md),
  [`UNCERTAINTIES.md`](UNCERTAINTIES.md)

## 1. Novelty hypothesis

**Claimed idea.** Combine X25519 and ML-KEM-768 with a split-key KDF that binds the
full transcript (both public keys and both ciphertexts) into the salt and info
parameters, so that a downgrade or ciphertext substitution changes the derived key.

**Exact novelty claim.** The construction is a split-key/dual-PRF KEM combiner with
transcript binding. Both ingredients are already in the literature:

- split-key PRF combiners (P04, P05),
- X-Wing's proven X25519 + ML-KEM-768 combiner (P01, P02),
- transcript-bound combiners with a downgrade-resilience definition and proof (P03).

The candidate adds no new definition, theorem, or attack. Its only possible
contribution is an engineering choice of HKDF parameters, which is not a research
contribution.

## 2. Formal definitions

### 2.1 Component KEMs

**KEM1 = X25519-DH KEM.** Let `G` be the X25519 base point and `q` the group order.

```
KeyGen1():
  x ←$ Z_q;  pk1 ← xG;  sk1 ← x
  return (pk1, sk1)

Encaps1(pk1):
  y ←$ Z_q;  ct1 ← yG;  ss1 ← X25519(y, pk1)
  if ss1 = 0: resample
  return (ct1, ss1)

Decaps1(sk1, ct1):
  ss1 ← X25519(sk1, ct1)
  if ss1 = 0: return ⊥
  return ss1
```

**KEM2 = ML-KEM-768.** `KeyGen2`, `Encaps2`, `Decaps2` are the FIPS 203 algorithms
with the standard parameter set.

### 2.2 Combiner

```
KeyGen(1^λ):
  (pk1, sk1) ← KeyGen1()
  (pk2, sk2) ← KeyGen2()
  pk ← (pk1, pk2);  sk ← (sk1, sk2)
  return (pk, sk)

Encaps(pk):
  (ct1, ss1) ← Encaps1(pk1)
  (ct2, ss2) ← Encaps2(pk2)
  τ ← label || len(pk1) || pk1 || len(pk2) || pk2
            || len(ct1) || ct1 || len(ct2) || ct2
  K ← HKDF-SHA-256(salt = SHA-256(τ),
                    ikm  = ss1 || ss2,
                    info = label || SHA-256(τ),
                    L    = 32)
  return (ct = (ct1, ct2), K)

Decaps(sk, pk, ct):
  parse pk as (pk1, pk2); parse ct as (ct1, ct2)
  ss1 ← Decaps1(sk1, ct1);  if ss1 = ⊥: return ⊥
  ss2 ← Decaps2(sk2, ct2);  if ss2 = ⊥: return ⊥
  τ ← label || len(pk1) || pk1 || len(pk2) || pk2
            || len(ct1) || ct1 || len(ct2) || ct2
  K ← HKDF-SHA-256(salt = SHA-256(τ),
                    ikm  = ss1 || ss2,
                    info = label || SHA-256(τ),
                    L    = 32)
  return K
```

`len(·)` is a fixed-width length encoding, and `label` is a fixed domain string. The
encoding of `τ` must be injective; otherwise two different transcripts could produce
the same hash.

### 2.3 Parameters

| Parameter | Value |
|---|---|
| Classical KEM | X25519 |
| Post-quantum KEM | ML-KEM-768 |
| Hash | SHA-256 for transcript; SHA-512 for HKDF-Extract/Expand as specified |
| KDF | HKDF with HMAC-SHA-256 (extract and expand), `L = 32` |
| `pk` size | 32 + 1184 = **1216 bytes** |
| `ct` size | 32 + 1088 = **1120 bytes** |
| `ss` size | 32 bytes |

These are the same sizes as X-Wing. That is not a coincidence: the construction is
essentially X-Wing with a different KDF layout.

## 3. Correctness argument

**Lemma 1 (component correctness).** On honest inputs, `Decaps1` recovers `ss1` and
`Decaps2` recovers `ss2` except with the component failure probabilities.

**Lemma 2 (combiner correctness).** If both components recover their shared secrets
and `τ` is encoded identically, both parties compute the same `K`.

*Proof.* Deterministic HKDF with identical salt, `ikm`, and info. ∎

**Failure probability.** At most the sum of the component failure probabilities, plus
the probability that the transcript encoding differs (zero for a correct
implementation). The X25519 all-zero check and ML-KEM's implicit rejection must be
handled consistently; otherwise one party may reject where the other accepts.

## 4. Security assumptions

| ID | Assumption | Status |
|---|---|---|
| A1 | X25519 satisfies the strong Diffie–Hellman assumption / KEM1 is IND-CCA | Standard-style, with model caveats |
| A2 | ML-KEM-768 is IND-CCA under MLWE | Standard analysis |
| A3 | HKDF-SHA-256 is a dual-PRF when at least one input is uniform | **Not proven** in ROM/QROM |
| A4 | SHA-256 is collision-resistant | Standard |
| A5 | The transcript encoding is injective | Implementation/specification |
| A6 | At least one component KEM is secure | The hybrid premise |
| A7 | The two components use independent randomness | Implementation |

A3 is the main gap. X-Wing avoids it by using a specific QSF construction and proving
security under a PRF assumption for SHA3-256, rather than assuming HKDF is a dual-PRF.

## 5. Security games

### 5.1 KEM IND-CCA

1. `(pk, sk) ← KeyGen(1^λ)`.
2. `(ct*, K0*) ← Encaps(pk)`; `K1* ←$ {0,1}^32`; `b ←$ {0,1}`.
3. `b' ← A^{Decaps(sk, pk, ·)}(pk, ct*, Kb*)`, with `ct*` forbidden.
4. Win if `b' = b`.

### 5.2 Transcript binding / downgrade game

The goal is to formalize the claim that a changed transcript changes the key.

1. `(pk, sk) ← KeyGen(1^λ)`.
2. `A(pk)` outputs `(ct, τ')` where `τ'` is a transcript that differs from the honest
   transcript for `ct` (for example, it omits the post-quantum component or changes a
   public key).
3. The challenger computes `K = Decaps(sk, pk, ct)` and `K' = KDF(ss(ct), τ')`.
4. `A` wins if `K = K'` and `τ' ≠ τ`.

If `H` is collision-resistant and HKDF is injective in its salt/info, `A`'s win
probability is negligible. This is a *local* binding property; it does not by itself
prove that a full protocol cannot be downgraded, because the protocol may accept a
transcript that was never offered.

### 5.3 Key-compromise impersonation (informational)

If `sk1` leaks, an adversary can impersonate the classical component to a party that
does not authenticate `pk1`. Hybrid KEMs do not solve authentication; that is a
protocol property. No formal game is defined here.

## 6. Reduction analysis

**Theorem status: none for this exact construction.**

*Sketch.* Suppose `A` breaks IND-CCA.

- **Case 1: KEM1 is secure.** Replace `ss1` with uniform. Then `ikm = U || ss2`. If
  HKDF is a dual-PRF, `K` is pseudorandom even if `ss2` is known. This would prove
  security when KEM1 holds.
- **Case 2: KEM2 is secure.** Symmetrically, replace `ss2` with uniform; `K` is
  pseudorandom if HKDF is a dual-PRF.
- Since at least one component is secure, one case applies.

*Where it fails.*

1. **Dual-PRF assumption.** HKDF-Extract is HMAC-based; a dual-PRF proof for HMAC in
   the standard model is not available, and the QROM case is worse. X-Wing's proof
   uses a different, explicitly analyzed construction.
2. **Decapsulation oracle.** Simulating `Decaps` when one component's secret is
   replaced by a challenge requires handling malformed ciphertexts and the other
   component's rejection behaviour. A naive simulation can leak which component
   failed.
3. **Transcript binding.** The game hop needs collision resistance on `τ`; a
   length-extension or encoding ambiguity would break binding, not the KDF.
4. **Model mismatch.** X25519 is usually analyzed in the random-oracle model for the
   KDF, while ML-KEM has a QROM analysis. A combined proof needs a common model.

*What a proof would need:* a dual-PRF theorem for the exact KDF, a composition lemma
for the two KEMs' decapsulation oracles, an injective transcript encoding, and a
tightness analysis. P01 and P03 provide templates, but they prove their own
constructions, not this one.

## 7. Complexity and parameter analysis

| Operation | Cost |
|---|---|
| KeyGen | one X25519 keygen + one ML-KEM keygen |
| Encaps | one X25519 scalar mult + one ML-KEM encaps + HKDF |
| Decaps | one X25519 scalar mult + one ML-KEM decaps + HKDF |
| `pk` | 1216 B |
| `ct` | 1120 B |
| `ss` | 32 B |

This is the same order as X-Wing and RFC 9954 hybrid designs. There is no performance
advantage, and the KDF adds a hash of the transcript.

## 8. Known-attack analysis

| Attack class | Relevance | Notes |
|---|---|---|
| Downgrade / negotiation attack | High | If the protocol accepts a transcript without the PQ component, the combiner cannot help; transcript binding is necessary but not sufficient |
| Ciphertext substitution | High | Binding `ct1, ct2` and both public keys prevents mixing |
| Key-compromise impersonation | Medium | Hybrid KEMs do not authenticate parties |
| X25519 low-order points | High | Reject all-zero shared secrets; validate public keys |
| ML-KEM implicit rejection | Medium | Failure behaviour must be uniform and must not distinguish components |
| KDF salt collision | Low if SHA-256 is collision-resistant | Length-extension/encoding ambiguity is the real risk |
| Side-channel | Medium | X25519 and ML-KEM decapsulation both need constant-time review |
| Quantum attacks | Addressed in part | The PQ half protects against Shor; the classical half protects against a lattice break |

## 9. Comparison with established constructions

| Scheme | Components | `pk` | `ct` | Proof | Notes |
|---|---|---|---|---|---|
| X-Wing (P01) | X25519 + ML-KEM-768 | 1216 B | 1120 B | Yes, with a specific QSF | Standardization draft (P02) |
| GHP18 combiner (P05) | generic KEMs + split-key PRF | variable | variable | Yes, under PRF assumptions | Foundational |
| Transcript-bound combiner (P03) | generic hybrid | variable | variable | Yes, for its definition | Overlaps AC-Hybrid-1 |
| AC-Hybrid-1 | X25519 + ML-KEM-768 | 1216 B | 1120 B | **None** | Same size as X-Wing, weaker evidence |

AC-Hybrid-1 is strictly dominated by X-Wing: same sizes, same components, but X-Wing
has a proof and a standardization path.

## 10. Novelty assessment

- X-Wing already defines and proves an X25519 + ML-KEM-768 hybrid (P01, P02).
- Split-key PRF combiners are formalized in P04/P05.
- Transcript-bound combiners with a downgrade-resilience definition and proof appear in
  P03 (2026).
- RFC 9954 standardizes hybrid key exchange for TLS 1.3 (P19).
- The candidate's only difference is the use of HKDF with `salt = SHA-256(τ)` and
  `info = label || SHA-256(τ)`; this is an engineering choice, not a new theorem.

**Novelty verdict:** non-novel. The idea is already covered, and the exact KDF variant
has no proof.

## 11. Verdict and what would revive it

**Rejected as novel research.** Reasons:

- **RJ1:** no new assumption or reduction.
- **RJ2:** same size as X-Wing with weaker evidence.
- **RJ4:** direct prior art (P01–P05, P19).

It is **not** rejected because the construction is obviously broken; it is rejected
because it adds no research value and should not be used in place of a standardized,
proven combiner.

**Would revive if:** someone proves a new property for this exact KDF layout (for
example, a tighter dual-PRF bound in the QROM, or a new anonymity/deniability result)
that X-Wing does not provide, and the result survives peer review. Absent that, use
X-Wing or the RFC 9954 design.

## 12. Uncertainties

See [`UNCERTAINTIES.md`](UNCERTAINTIES.md): U02 (dual-PRF), U09 (transcript binding in
the QROM), U10 (side channels), U12 (naming), U13 (no implementation), U14 (no review),
U15 (search limits).

## 13. References

- B15 SP 800-227, B19 FIPS 203, B41 RFC 9954, B113 KEM combiners, B115 X-Wing.
- P01 X-Wing, P02 CFRG draft, P03 transcript-bound combiners, P04 split-key PRFs,
  P05 GHP18, P18 SP 800-227, P19 RFC 9954.
- Phase 1 [`REPORT.md`](../literature_review/REPORT.md) Section 14.
