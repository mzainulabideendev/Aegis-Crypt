# Prior Art and Novelty Search

> **EXPERIMENTAL — NOT FOR PRODUCTION.** This is a good-faith search log, not an
> exhaustive prior-art or patent search. Absence of a match is not evidence of
> novelty.

- **Search date:** 2026-12-01
- **Method:** web search for each label and for the underlying idea; official
  standards, IACR ePrint, CFRG, NIST, and peer-reviewed venues prioritized.
- **Limits:** search-engine coverage, no patent database, no trademark search, no
  full-text reading of every result. Preprints are marked as such.

## 1. Search log

| # | Query | What was found | Implication |
|---|---|---|---|
| 1 | `"AC-Lattice" cryptography` | "AC-lattice" is an established order-theory term (atomistic lattice with the covering property); no cryptographic construction under that name | **Name collision.** The label is unusable externally; the underlying idea still needs its own check |
| 2 | `"AC-Code" cryptography OR "AC-Hash" OR "AC-Nonlinear"` | "AC-code" is an auto-censoring code in statistics; other uses in watermarking and coding theory; no cryptographic candidate | **Name collisions / no prior crypto use** |
| 3 | `module-LWE KEM combining two instances dual-PRF combiner security` | KEM-combiner literature, split-key PRFs, ePrint 2025/1416, transcript-bound combiners | The *combination* idea is well studied; a dual-instance MLWE KEM is a combiner, not a new assumption |
| 4 | `rank-adaptive module-LWE parameters KEM variant` | ML-KEM rank explanation; KyFrog (2025), an LWE KEM "inspired by ML-KEM" | Parameter/rank variants are common; no new hardness result found |
| 5 | `X-Wing hybrid KEM combiner security proof split-key PRF` | X-Wing paper and proof; Starfighters analysis of QSF; CFRG draft | A transcript-bound X25519 + ML-KEM combiner is already specified and proven |
| 6 | `transcript-bound hybrid KEM combiner downgrade resilience 2026` | arXiv:2609.21273, "Transcript-Bound Combiners for Downgrade-Resilient Hybrid Post-Quantum Key Establishment" (2026) | **Direct overlap** with AC-Hybrid's intended novelty |
| 7 | `quasi-cyclic MDPC KEM BIKE HQC decoding failure attack` | HQC specification (2025); DFR analysis; weak-key recovery for QC-MDPC; fault attacks | Mature attack surface; a new rate-adaptive variant would need its own DFR and structural analysis |
| 8 | `new code-based KEM variant quasi-cyclic code family security analysis 2025` | HQC, BIKE, NIST IR 8545 Round 4 status, unified QC frameworks | New code families are expensive to justify; standards already cover the space |
| 9 | `arithmetization-oriented hash cryptanalysis 2025 Poseidon MiMC security margin` | Poseidon/Neptune (ToSC 2025), Poseidonb/Poseidon2b (2025), algebraic/CICO attacks | Active cryptanalysis; no product need in AegisCrypt |
| 10 | `concatenation hash combiner collision resistance proof` | Standard concatenation-combiner proofs; impossibility results for short black-box combiners; random-oracle combiners | Dual-hash concatenation is a known folklore construction, not novel |

## 2. Closest prior work

| ID | Work | Date | Status | Why it matters |
|---|---|---|---|---|
| P01 | Barbosa et al., *X-Wing: general-purpose hybrid post-quantum KEM* (IACR ePrint 2024/039) | 2024 | Verified abstract | X25519 + ML-KEM-768 with a proven combiner; directly dominates AC-Hybrid |
| P02 | IETF CFRG, `draft-connolly-cfrg-xwing-kem` | Active | Verified | Standardization path for X-Wing |
| P03 | *Transcript-Bound Combiners for Downgrade-Resilient Hybrid Post-Quantum Key Establishment* (arXiv:2609.21273) | 2026 | Verified abstract; preprint | Proves transcript binding and downgrade separation at the combiner layer; overlaps AC-Hybrid |
| P04 | *Split-key PRFs and Extended Hybrid Security for KEM Combiners* (CIC 2/4/17) | 2026 | Verified | Formal basis for split-key/dual-PRF combiners |
| P05 | Giacon, Heuer, Poettering, *KEM Combiners* (PKC 2018) | 2018 | Citation (B113) | Foundational combiner definitions and proofs |
| P06 | *KyFrog: A High-Security LWE-Based KEM Inspired by ML-KEM* (arXiv:2512.06411) | 2025 | Verified abstract | Shows ML-KEM parameter variants are an active, crowded space |
| P07 | Gaborit et al., *HQC specification* | 2025-08-22 | Verified | Current code-based KEM with DFR and security analysis |
| P08 | *On the Decoding Failure Rate of HQC* (ePrint 2026/795) | 2026 | Verified abstract | DFR is still an active analysis target |
| P09 | *Efficient Weak Key Recovery for QC-MDPC Codes like BIKE* (CIC 2/3/37) | 2025 | Verified | Concrete structural weakness class for QC-MDPC |
| P10 | NIST, *IR 8545: Status Report on the Fourth Round* | 2025 | Verified | HQC selected as backup; standards context |
| P11 | *Poseidon and Neptune* (IACR ToSC 2025) | 2025 | Verified | Current AO cryptanalysis and security margins |
| P12 | *Poseidonb and Poseidon2b* (ePrint 2025/1893) | 2025 | Verified abstract | AO designs continue to change; margins are not settled |
| P13 | Bariant et al., algebraic attacks on AO modes | 2022 | Citation (B112) | Gröbner/algebraic attack template |
| P14 | Dodis et al., *Random Oracle Combiners* (ePrint 2023/1041) | 2023 | Verified | Hash combiners are a studied area with impossibility barriers |
| P15 | *On the Impossibility of Efficiently Combining Collision Resistant Hash Functions* | 2006 | Verified PDF | A short black-box combiner cannot beat concatenation in general |
| P16 | *AC-lattice* (order theory), arXiv:math/0211461 | 2002 | Verified | Name collision only |
| P17 | *About adaptive coding on countable alphabets* (AC-code), arXiv:1202.0258 | 2012 | Verified | Name collision only |
| P18 | NIST, *SP 800-227* | 2025 | Verified (B15) | KEM combiner guidance |
| P19 | IETF, *RFC 9954: Hybrid Key Exchange in TLS 1.3* | 2026 | Citation (B41) | Standard hybrid design |
| P20 | NIST, *FIPS 203* | 2024 | Verified (B19) | ML-KEM definition and parameters |

## 3. Name collisions

| Project label | Established meaning | Consequence |
|---|---|---|
| AC-Lattice | Atomistic lattice with the covering property (order theory) | Do not use externally; rename if the work ever leaves `research/` |
| AC-Code | Auto-censoring code (statistics); other coding uses | Do not use externally |
| AC-Hash | No established crypto meaning found, but "AC" is overloaded | Internal label only |
| AC-Nonlinear | No established meaning found | Internal label only |
| AC-Hybrid | No established meaning found | Internal label only |

This is a documentation and communications problem, not a cryptographic one. It is
recorded because a name that implies a standard or an established object can mislead
readers.

## 4. What the search does and does not establish

**Establishes:** the five ideas are close to known constructions; the closest prior
work is identifiable; several labels collide with existing terms.

**Does not establish:** that no prior work exists; that the candidates are secure;
that the candidates are insecure; that a patent or trademark is clear.

A negative search result is not a security proof, and a positive search result is not
a rejection by itself. The rejection decisions in the stream documents rest on the
combination of prior art, missing proofs, and absence of advantage.
