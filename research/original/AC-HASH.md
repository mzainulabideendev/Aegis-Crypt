# AC-Hash-1 — Domain-Separated Dual-Hash Combiner

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This construction is unproven as a new
> primitive and **rejected as an original research contribution**. It is a known
> concatenation combiner. Do not present it as a new hash function.

- **Stream:** AC-Hash
- **Candidate:** AC-Hash-1
- **Date:** 2026-12-01
- **Verdict:** **Rejected as an original primitive** (RJ1, RJ2, RJ4); the security
  argument is a standard folklore reduction
- **Related:** [`METHOD.md`](METHOD.md), [`PRIOR_ART.md`](PRIOR_ART.md),
  [`UNCERTAINTIES.md`](UNCERTAINTIES.md)

## 1. Novelty hypothesis

**Claimed idea.** Combine two independent hash functions with domain-separated tags
and an injective length encoding, so that a break in one hash does not break the
combined function.

**Exact novelty claim.** None. The construction is the classical concatenation
combiner `H0(x) || H1(x)` with explicit domain tags and a length prefix. The tags and
length prefix are hygiene, not a new cryptographic idea.

## 2. Formal definitions

Let `H0 = SHA-256` and `H1 = SHA-512`. Let `enc: {0,1}^* → {0,1}^*` be

```
enc(x) = le64(|x|) || x
```

where `|x|` is the byte length encoded as a 64-bit little-endian integer. Define

```
H_AC(x) = H0(0x01 || enc(x)) || H1(0x02 || enc(x))    // 64-byte output
```

The tags `0x01` and `0x02` domain-separate the two calls. `enc` is injective: the
length prefix makes the parsing unambiguous.

### Variant

`H_AC-256(x)` is the first 32 bytes of `H_AC(x)`. This variant has at most 128-bit
collision resistance (birthday bound on 256 bits) and is **not** recommended; it is
recorded only to show the truncation trade-off.

## 3. Key generation

Not applicable. `H_AC` is an unkeyed hash. A keyed variant would need a MAC or PRF
construction, which is a different object and is not defined here.

## 4. Hash definition

```
H_AC(x):
    p ← enc(x)
    return H0(0x01 || p) || H1(0x02 || p)
```

No encryption/decryption or signing/verification is defined for this stream.

## 5. Correctness argument

`H_AC` is deterministic and total: every byte string has a unique encoding and both
hash calls are defined. Equal inputs produce equal outputs. There is no decryption or
verification correctness condition.

**Lemma 1 (injectivity of enc).** If `enc(x) = enc(y)`, then `|x| = |y|` and `x = y`.

*Proof.* The first eight bytes encode the length uniquely; the remainder is `x` or
`y`. ∎

## 6. Security assumptions

| ID | Assumption | Status |
|---|---|---|
| A1 | `SHA-256` is collision-resistant | Standard assumption |
| A2 | `SHA-512` is collision-resistant | Standard assumption |
| A3 | `SHA-256` and `SHA-512` are preimage-resistant | Standard assumption |
| A4 | The implementation encodes lengths and tags canonically | Implementation assumption |
| A5 | At least one component remains unbroken | The entire point of the combiner |

`H_AC` is only as strong as its components. It does not create security if both are
broken, and it does not protect against a flaw in the surrounding protocol.

## 7. Security games

### 7.1 Collision resistance (CR)

1. `A(1^λ) → (m0, m1)`.
2. `A` wins if `m0 ≠ m1` and `H_AC(m0) = H_AC(m1)`.

### 7.2 Preimage resistance (PRE)

1. `x* ←$ D`; `y ← H_AC(x*)`.
2. `A(1^λ, y) → x`.
3. `A` wins if `H_AC(x) = y`.

### 7.3 Second-preimage resistance (SPR)

1. `x* ←$ D`; `A(1^λ, x*) → x`.
2. `A` wins if `x ≠ x*` and `H_AC(x) = H_AC(x*)`.

## 8. Reduction analysis

### Theorem 1 (CR of the concatenation combiner)

If `H0` is collision-resistant, then `H_AC` is collision-resistant.

*Proof.* Suppose `A` outputs `m0 ≠ m1` with `H_AC(m0) = H_AC(m1)`. Then the first 32
bytes agree:

```
H0(0x01 || enc(m0)) = H0(0x01 || enc(m1)).
```

By Lemma 1, `enc(m0) ≠ enc(m1)`, so the two inputs to `H0` differ. Thus `A` has found
a collision in `H0`, contradicting A1. The same argument applies to `H1`. ∎

**Tightness.** The reduction is tight: one collision on `H_AC` yields one collision on
`H0` (and one on `H1`). This is the standard concatenation-combiner argument.

### Theorem 2 (PRE of the concatenation combiner)

If `H0` is preimage-resistant, then `H_AC` is preimage-resistant.

*Proof.* A preimage `x` of `y = (y0, y1)` under `H_AC` satisfies
`H0(0x01 || enc(x)) = y0`. Therefore `x` is a preimage of `y0` under `H0`. ∎

**Caveat.** The theorem is about the ideal primitive, not about deployed SHA-256 or
SHA-512. It also says nothing about length-extension, keyed use, or protocol misuse.

### What is *not* proven

- That `H_AC` is a PRF or MAC. It is not keyed.
- That `H_AC` is safe for password hashing. It is fast by design.
- That the combiner helps if both components share a structural flaw (for example, a
  common implementation bug or a common prefix construction).
- That truncating to 32 bytes preserves the 64-byte security level.

## 9. Complexity and parameter analysis

| Function | Output | Relative cost (qualitative) | Collision security |
|---|---|---|---|
| SHA-256 | 32 B | 1× | 128-bit |
| SHA-512 | 64 B | ~1× on 64-bit; more on 32-bit | 256-bit |
| SHA-3-256 | 32 B | ~1× | 128-bit |
| `H_AC` | 64 B | ~2× hash cost | At least the stronger component |

`H_AC` doubles the hash cost and the digest size. For a 64-byte digest, SHA-512 alone
is cheaper and already has 256-bit collision resistance. The combiner's only benefit
is hedging against an algorithm-specific break, at the cost of size and speed.

## 10. Known-attack analysis

| Attack class | Relevance | Notes |
|---|---|---|
| Collision attacks | Applies to each component | SHA-256/SHA-512 have no practical collisions; SHA-1/MD5 do (B62, B63) |
| Length-extension | Not applicable to `H_AC` as defined | The combiner is not used as a MAC; if it were, length-extension would matter |
| Joux multicollisions | Applies to iterated hashes | They do not break the concatenation combiner's CR reduction, but they matter for other composition modes |
| Generic birthday | Applies | 64-byte output gives 256-bit collision resistance |
| Implementation ambiguity | Applies | Length prefix and canonical encoding are essential |
| Both components broken | Applies | No combiner can help if every component falls |

## 11. Comparison with established constructions

| Scheme | Type | Standard | Novelty | Advantage for AegisCrypt |
|---|---|---|---|---|
| SHA-256 | Hash | FIPS 180-4 | Established | Fast, 128-bit collision |
| SHA-512 | Hash | FIPS 180-4 | Established | Fast on 64-bit, 256-bit collision |
| SHA-3-256 | Hash | FIPS 202 | Established | Different design family |
| `H_AC` | Concatenation combiner | None | **None** | 2× cost; hedges algorithm break |

If algorithm diversity is a requirement, use SHA-256 and SHA-3-256 in a documented
protocol, not a new primitive. If a 256-bit collision level is required, use SHA-512
or SHA3-512.

## 12. Novelty assessment

- The concatenation combiner is a classical construction with a standard proof
  (P14, P15).
- The domain tags and length prefix are good hygiene, not a new idea.
- No new hash function, compression function, or hardness assumption is proposed.
- The candidate is not a hash design; it is a composition pattern.

**Novelty verdict:** non-novel. It may be a useful *protocol pattern* under a specific
requirement, but it is not an original cryptographic primitive.

## 13. Verdict and what would revive it

**Rejected as an original primitive.** Reasons:

- **RJ1:** no new assumption or reduction; the reduction is folklore.
- **RJ2:** slower and larger than a single standardized hash with the same security.
- **RJ4:** the construction is known.

**Would revive as engineering, not research:** if a compliance requirement mandates
algorithm diversity, define `H_AC` as a documented *combiner* with test vectors and
domain separation, and review the surrounding protocol. That is protocol engineering,
not a Phase 2 research result.

## 14. Uncertainties

See [`UNCERTAINTIES.md`](UNCERTAINTIES.md): U07 (combiner proof scope), U08
(regulatory benefit), U13 (no test vectors), U14 (no review), U15 (search limits).

## 15. References

- B02 FIPS 180-4, B03 FIPS 202, B62/B63 hash breaks, B42 BLAKE2.
- P14 random-oracle combiners, P15 impossibility of short black-box combiners.
- Phase 1 [`REPORT.md`](../literature_review/REPORT.md) Section 6.
