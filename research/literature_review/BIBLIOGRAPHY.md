# Bibliography

- **Compiled:** 2026-12-01
- **Evidence grades:** E1 (official standard/guidance), E2 (peer-reviewed),
  E3 (technical report/preprint/maintained spec), E4 (maintained library docs),
  E5 (this review's synthesis)
- **Access column:** "Verified" means the official landing page, index entry, or
  abstract was checked on 2026-12-01. "Citation" means the reference is an
  established work cited from knowledge, **not** re-fetched in this phase. No
  source is summarized beyond what its title/abstract/standard status supports.

> This bibliography is not a reading list of full texts. See the access honesty
> statement in [`README.md`](README.md).

## A. Standards, regulators, and official guidance

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B01 | NIST, *FIPS 197-upd1: Advanced Encryption Standard (AES)* | 2001-11-26; updated 2023-05-09 | E1 | Verified | AES block cipher and key schedules; 128-bit block, 128/192/256-bit keys |
| B02 | NIST, *FIPS 180-4: Secure Hash Standard (SHS)* | 2015-08 | E1 | Citation | SHA-1/SHA-2 family definitions |
| B03 | NIST, *FIPS 202: SHA-3 Standard* | 2015-08 | E1 | Citation | Keccak-based SHA-3 and SHAKE |
| B04 | NIST, *SP 800-38A: Recommendation for Block Cipher Modes of Operation* | 2001-12 | E1 | Citation | ECB/CBC/CFB/OFB/CTR modes |
| B05 | NIST, *SP 800-38D: GCM and GMAC* | 2007-11; Rev. 1 in progress | E1 | Verified | Rev. 1 second pre-draft call open through 2026-07-31; proposal removes tags shorter than 96 bits |
| B06 | NIST, *SP 800-56A Rev. 3: Pair-Wise Key-Establishment Using Discrete Logarithm Cryptography* | 2018-04 | E1 | Citation | Classical DH/ECDH key establishment |
| B07 | NIST, *SP 800-56C Rev. 2: Key-Derivation Methods in Key-Establishment Schemes* | 2020-08 | E1 | Citation | KDFs for shared secrets, including hybrid inputs |
| B08 | NIST, *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management* | 2020-05 | E1 | Citation | Key lifecycle and cryptoperiods |
| B09 | NIST, *SP 800-90A Rev. 1: Recommendation for Random Number Generation Using Deterministic RBGs* | 2015-06 | E1 | Citation | Hash/HMAC/CTR DRBGs |
| B10 | NIST, *SP 800-90B: Entropy Sources* | 2018-01 | E1 | Citation | Entropy source validation |
| B11 | NIST, *SP 800-90C: Random Bit Generator (RBG) Constructions* | Final per CSRC; exact date not re-verified | E1 | Verified | Composes entropy sources (90B) and DRBGs (90A) into RBG1/2/3/C |
| B12 | NIST, *SP 800-131A Rev. 2: Transitioning the Use of Cryptographic Algorithms and Key Lengths* | 2019-03 | E1 | Citation | Deprecation/disallowance guidance |
| B13 | NIST, *SP 800-185: SHA-3 Derived Functions (cSHAKE, KMAC, TupleHash, ParallelHash)* | 2016-12 | E1 | Citation | Domain-separated XOF/MAC constructions |
| B14 | NIST, *SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes* | 2020-10 | E1 | Verified | Profiles LMS/HSS and XMSS/XMSS^MT; state-management requirements |
| B15 | NIST, *SP 800-227: Recommendations for Key-Encapsulation Mechanisms* | 2025-09-18 | E1 | Verified | KEM selection, combiner and security-strength guidance |
| B16 | NIST, *SP 800-232: Ascon-Based Lightweight Cryptography Standards* | 2025-08-13 | E1 | Verified | Ascon AEAD, hash, XOF for constrained devices |
| B17 | NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards* | Initial public draft 2024-11-12; final status not re-verified | E1 | Verified (draft page) | NIST transition targets; deprecation/disallowance dates |
| B18 | NIST, *IR 8105: Report on Post-Quantum Cryptography* | 2016-04 | E1 | Citation | Early NIST framing of the quantum threat |
| B19 | NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* | 2024-08-13 | E1 | Verified | ML-KEM-512/768/1024; CSRC lists an errata/potential-updates spreadsheet (see Section 1 of the report) |
| B20 | NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)* | 2024-08-13 | E1 | Verified | ML-DSA-44/65/87; a possible signing-failure-rate erratum was under NIST review (see Section 1) |
| B21 | NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)* | 2024-08-13 | E1 | Verified | SLH-DSA parameter sets; SP 800-230 ipd proposes additional limited-signature sets |
| B22 | NIST, *FIPS 206: FN-DSA (Falcon)* | In development | E1 | Verified | Not published as of 2026; draft status only |
| B23 | NIST, *FIPS 186-5: Digital Signature Standard* | 2023-02 | E1 | Citation | Classical signature standards |
| B24 | NSA, *Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)* | 2022-09 | E1 | Citation | US national-security PQC migration guidance |
| B25 | White House, *NSM-10: National Security Memorandum on Promoting United States Leadership in Quantum Computing* | 2022-05 | E1 | Citation | Policy context for PQC migration |
| B26 | NIST, *Post-Quantum Cryptography standardization project* | Ongoing | E1 | Verified | HQC selected 2025-03-11 as a backup KEM |

## B. IETF RFCs and specifications

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B27 | Krawczyk, Bellare, Canetti, *RFC 2104: HMAC* | 1997-02 | E1 | Citation | Hash-based MAC construction |
| B28 | McGrew, *RFC 5116: An Interface and Algorithms for Authenticated Encryption* | 2008-01 | E1 | Citation | AEAD API contract; nonce/AAD semantics |
| B29 | Krawczyk, Eronen, *RFC 5869: HKDF* | 2010-05 | E1 | Citation | Extract-then-expand KDF |
| B30 | Nir, Langley, *RFC 7539: ChaCha20 and Poly1305 for IETF Protocols* | 2015-05 | E1 | Citation | Obsoleted by RFC 8439 |
| B31 | Nir, Langley, *RFC 8439: ChaCha20 and Poly1305 for IETF Protocols* | 2018-06 | E1 | Citation | 96-bit nonce construction; AEAD usage |
| B32 | Langley, Hamburg, Turner, *RFC 7748: Elliptic Curves for Security (X25519/X448)* | 2016-01 | E1 | Citation | Classical ECDH |
| B33 | Josefsson, Liusvaara, *RFC 8032: EdDSA (Ed25519/Ed448)* | 2017-01 | E1 | Citation | Classical signatures |
| B34 | Moriarty et al., *RFC 8017: PKCS #1 v2.2 (RSA)* | 2017-01 | E1 | Citation | RSA-OAEP and RSA-PSS |
| B35 | Moriarty et al., *RFC 8018: PKCS #5 v2.1 (PBKDF2)* | 2017-01 | E1 | Citation | Iterated password KDF |
| B36 | Biryukov, Dinu, Khovratovich, Josefsson, *RFC 9106: Argon2* | 2021-09 | E1 | Citation | Memory-hard password hashing; Argon2id recommended |
| B37 | Rescorla, *RFC 8446: TLS 1.3* | 2018-08 | E1 | Citation | Modern handshake and transcript design |
| B38 | Barnes, Bhargavan, Lipp, Wood, *RFC 9180: Hybrid Public Key Encryption (HPKE)* | 2022-02 | E1 | Citation | KEM/DEM composition and context binding |
| B39 | Taubert, Wood, *RFC 9382: SPAKE2+* | 2023-08 | E1 | Citation | Balanced PAKE |
| B40 | Bourdrez, Krawczyk, Lewi, Wood, *RFC 9807: OPAQUE aPAKE* | 2025-07 | E1 | Verified | Asymmetric PAKE; no plaintext password at server |
| B41 | Stebila, Fluhrer, Gueron, *RFC 9954: Hybrid Key Exchange in TLS 1.3* | 2026 | E1 | Citation (RFC number per author publication list) | Standardized hybrid key-exchange design for TLS 1.3 |
| B42 | Aumasson, Neves, Wilcox-O'Hearn, Winnerlein, *RFC 7693: BLAKE2* | 2015-11 | E1 | Citation | Fast hash/MAC |
| B43 | Eastlake, Schiller, Crocker, *RFC 4086: Randomness Requirements for Security* | 2005-06 | E1 | Citation | Entropy and RNG guidance |
| B44 | Bellovin, Schiller, Kaufman, *RFC 3552: Guidelines for Writing RFC Text on Security Considerations* | 2003-07 | E1 | Citation | Threat-model discipline for protocol specs |

## C. Symmetric encryption, AEAD, and cryptanalysis

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B45 | Shannon, *Communication Theory of Secrecy Systems* | 1949 | E2 | Citation | Information-theoretic security foundations |
| B46 | Bellare, Rogaway, *Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm* (ASIACRYPT) | 2000 | E2 | Citation | IND-CPA/CCA, INT-CTXT; composition pitfalls |
| B47 | Rogaway, *Authenticated-Encryption with Associated-Data* (CCS) | 2002 | E2 | Citation | Formalizes AEAD |
| B48 | Rogaway, *Nonce-Based Symmetric Encryption* (FSE) | 2004 | E2 | Citation | Nonce-based security definitions; misuse models |
| B49 | Bernstein, *ChaCha, a Variant of Salsa20* (INDOCRYPT) | 2008 | E2 | Citation | ARX stream cipher design |
| B50 | Daemen, Rijmen, *The Design of Rijndael* (Springer) | 2002 | E2 | Citation | AES design rationale and wide-trail strategy |
| B51 | McGrew, Viega, *The Security and Performance of GCM* (INDOCRYPT) | 2004 | E2 | Citation | GCM security analysis and performance |
| B52 | Ferguson, *Authentication Weaknesses in GCM* (NIST comment) | 2005 | E3 | Citation | Short-tag forgery concerns |
| B53 | Joux, *Authentication Failures in NIST Version of GCM* | 2006 | E3 | Citation | Nonce reuse and tag issues |
| B54 | Biham, Shamir, *Differential Cryptanalysis of DES-like Cryptosystems* (CRYPTO) | 1991 | E2 | Citation | Differential cryptanalysis |
| B55 | Matsui, *Linear Cryptanalysis Method for DES Cipher* (EUROCRYPT) | 1993 | E2 | Citation | Linear cryptanalysis |
| B56 | Nyberg, *Differentially Uniform Mappings for Cryptography* (EUROCRYPT) | 1994 | E2 | Citation | S-box design criteria |
| B57 | Courtois, Pieprzyk, *Cryptanalysis of Block Ciphers with Overdefined Systems of Equations* (EUROCRYPT) | 2002 | E2 | Citation | Algebraic attacks |
| B58 | Namprempre, Rogaway, Shrimpton, *Reconsidering Generic Composition* (EUROCRYPT) | 2014 | E2 | Citation | Which AEAD compositions are actually secure |
| B59 | Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg, *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security) | 2022 | E2 | Verified | Key-commitment failures and fixes |
| B60 | Dobraunig, Eichlseder, Mendel, Schläffer, *Ascon* (IACR ToSC) | 2016 | E2 | Citation | Sponge-based lightweight AEAD/hash; basis of SP 800-232 |
| B61 | Knudsen, *Truncated and Higher Order Differentials* (FSE) | 1994 | E2 | Citation | Higher-order differential attacks |

## D. Hashes, KDFs, and password-based cryptography

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B62 | Wang, Yu, *How to Break MD5 and Other Hash Functions* (EUROCRYPT) | 2005 | E2 | Citation | MD5 collisions; migration lesson |
| B63 | Stevens, Bursztein, Karpman, Albertini, Markov, *The First Collision for Full SHA-1* (CRYPTO) | 2017 | E2 | Citation | Practical SHA-1 collision |
| B64 | Bellare, Canetti, Krawczyk, *Keying Hash Functions for Message Authentication* (CRYPTO) | 1996 | E2 | Citation | HMAC construction and proof |
| B65 | Krawczyk, *Cryptographic Extraction and Key Derivation: The HKDF Scheme* (CRYPTO) | 2010 | E2 | Citation | HKDF extract/expand analysis |
| B66 | Biryukov, Dinu, Khovratovich, *Argon2: New Generation of Memory-Hard Functions* (IEEE EuroS&P) | 2016 | E2 | Citation | Argon2 design; PHC winner |
| B67 | Provos, Mazières, *A Future-Adaptable Password Scheme* (USENIX ATC) | 1999 | E2 | Citation | bcrypt |
| B68 | Percival, *Stronger Key Derivation via Sequential Memory-Hard Functions* | 2009 | E3 | Citation | scrypt |
| B69 | Morris, Thompson, *Password Security: A Case History* (CACM) | 1979 | E2 | Citation | Salting and guessing cost |
| B70 | Bertoni, Daemen, Peeters, Van Assche, *The Keccak Reference* | 2011 | E3 | Citation | Sponge construction underlying SHA-3 |
| B71 | Aumasson, Neves, Wilcox-O'Hearn, Winnerlein, *BLAKE2 specification* | 2013–2015 | E3 | Citation | Fast hash; standardized in RFC 7693 |

## E. Public-key encryption, KEM/DEM, and protocol design

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B72 | Diffie, Hellman, *New Directions in Cryptography* (IEEE Trans. IT) | 1976 | E2 | Citation | Public-key foundations |
| B73 | Rivest, Shamir, Adleman, *A Method for Obtaining Digital Signatures and Public-Key Cryptosystems* (CACM) | 1978 | E2 | Citation | RSA |
| B74 | Goldwasser, Micali, *Probabilistic Encryption* (JCSS) | 1984 | E2 | Citation | Semantic security |
| B75 | ElGamal, *A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms* (IEEE Trans. IT) | 1985 | E2 | Citation | ElGamal encryption/signatures |
| B76 | Shoup, *A Proposal for an ISO Standard for Public Key Encryption (KEM/DEM)* | 2001 | E3 | Citation | KEM/DEM framework |
| B77 | Cramer, Shoup, *Design and Analysis of Practical Public-Key Encryption Schemes Secure against Adaptive Chosen Ciphertext Attack* (SIAM J. Comput.) | 2003 | E2 | Citation | CCA security and hash proofs |
| B78 | Fujisaki, Okamoto, *Secure Integration of Asymmetric and Symmetric Encryption Schemes* (CRYPTO) | 1999 | E2 | Citation | FO transform |
| B79 | Hofheinz, Hövelmanns, Kiltz, *A Modular Analysis of the Fujisaki–Okamoto Transformation* (TCC) | 2017 | E2 | Citation | Modern FO analysis |
| B80 | Bleichenbacher, *Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard PKCS #1* (CRYPTO) | 1998 | E2 | Citation | Padding-oracle class |
| B81 | AlFardan, Paterson, *Lucky Thirteen: Breaking the TLS and DTLS Record Protocols* (IEEE S&P) | 2013 | E2 | Citation | MAC-then-encrypt timing |
| B82 | Abadi, Needham, *Prudent Engineering Practice for Cryptographic Protocols* (IEEE S&P) | 1996 | E2 | Citation | Protocol-design pitfalls |
| B83 | Anderson, Needham, *Programming Satan's Computer* | 1995 | E2 | Citation | Adversarial protocol reasoning |
| B84 | Bellare, Rogaway, *Entity Authentication and Key Distribution* (CRYPTO) | 1993 | E2 | Citation | Model-based key exchange analysis |
| B85 | Canetti, Krawczyk, *Analysis of Key-Exchange Protocols and Their Use for Building Secure Channels* (EUROCRYPT) | 2001 | E2 | Citation | CK model |
| B86 | Krawczyk, *HMQV: A High-Performance Secure Diffie–Hellman Protocol* (CRYPTO) | 2005 | E2 | Citation | Efficient AKE with proofs |
| B87 | Perrin, Marlinspike, *The Double Ratchet Algorithm* | 2016 | E3 | Citation | Forward secrecy and post-compromise security |
| B88 | Perrin, *The Noise Protocol Framework* | 2018 | E3 | Citation | Composable handshake patterns |

## F. Lattice-based cryptography

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B89 | Ajtai, *Generating Hard Instances of Lattice Problems* (STOC) | 1996 | E2 | Citation | Worst-case/average-case connections |
| B90 | Regev, *On Lattices, Learning with Errors, Random Linear Codes, and Cryptography* (STOC) | 2005 | E2 | Citation | LWE |
| B91 | Micciancio, Regev, *Lattice-Based Cryptography* (chapter) | 2009 | E2 | Citation | Survey of assumptions and constructions |
| B92 | Hoffstein, Pipher, Silverman, *NTRU: A Ring-Based Public Key Cryptosystem* (ANTS) | 1998 | E2 | Citation | NTRU |
| B93 | Bos, Ducas, Kiltz, Lepoint, Lyubashevsky, Schanck, Schwabe, Stehlé, *CRYSTALS-Kyber: A CCA-Secure Module-Lattice-Based KEM* (IEEE EuroS&P) | 2018 | E2 | Verified | Basis for ML-KEM |
| B94 | Ducas, Kiltz, Lepoint, Lyubashevsky, Schwabe, Seiler, Stehlé, *CRYSTALS-Dilithium* (CRYPTO) | 2018 | E2 | Citation | Basis for ML-DSA |
| B95 | Becker, Ducas, Gama, Laarhoven, *New Directions in Nearest Neighbor Searching with Applications to Lattice Sieving* (SODA) | 2016 | E2 | Citation | Concrete lattice attack costs |
| B96 | Alkim, Ducas, Pöppelmann, Schwabe, *Post-Quantum Key Exchange — A New Hope* (USENIX Security) | 2016 | E2 | Citation | Early ring-LWE deployment experience |

## G. Code-based cryptography

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B97 | McEliece, *A Public-Key Cryptosystem Based on Algebraic Coding Theory* | 1978 | E2 | Citation | Original code-based PKE |
| B98 | Niederreiter, *Knapsack-Type Cryptosystems and Algebraic Coding Theory* | 1986 | E2 | Citation | Dual formulation |
| B99 | Sidelnikov, Shestakov, *On Insecurity of Cryptosystems Based on Generalized Reed–Solomon Codes* | 1992 | E2 | Citation | Structural attack on a code family |
| B100 | Faugère, Otmani, Perret, Tillich, *Algebraic Cryptanalysis of McEliece Variants with Compact Keys* (EUROCRYPT) | 2010 | E2 | Citation | Structural attacks on compact variants |
| B101 | Bernstein, Chou, Cid, Gilcher, Lange, et al., *Classic McEliece: Conservative Code-Based Cryptography* (NIST submission) | 2020-10 | E3 | Verified | Conservative KEM; large public keys |
| B102 | Melchor, Aragon, Bettaieb, Bidoux, Blazy, et al., *HQC: Hamming Quasi-Cyclic* (NIST submission) | 2018– | E3 | Citation | Code-based KEM; NIST backup selection |
| B103 | NIST, *HQC selected as backup KEM* | 2025-03-11 | E1 | Verified | Second PQC KEM family in the NIST process |

## H. Hash-based signatures

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B104 | Lamport, *Constructing Digital Signatures from a One-Way Function* | 1979 | E3 | Citation | One-time signatures |
| B105 | Merkle, *A Certified Digital Signature* (CRYPTO) | 1989 | E2 | Citation | Merkle trees for many-time signatures |
| B106 | Buchmann, Dahmen, Hülsing, *XMSS — A Practical Forward Secure Signature Scheme Based on Minimal Security Assumptions* (PQCrypto) | 2011 | E2 | Citation | Stateful hash-based signatures |
| B107 | Hülsing, *W-OTS+ — Shorter Signatures for Hash-Based Signature Schemes* (Africacrypt) | 2013 | E2 | Citation | Winternitz one-time signatures |
| B108 | Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld, Schwabe, *The SPHINCS+ Signature Framework* (CCS) | 2019 | E2 | Verified | Stateless hash-based signatures; basis for SLH-DSA |

## I. Nonlinear and arithmetization-oriented constructions

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B109 | Grassi, Khovratovich, Rechberger, Roy, Schofnegger, *Poseidon: A New Hash Function for Zero-Knowledge Proof Systems* (USENIX Security) | 2021 | E2 | Verified | Prime-field AO hash; active cryptanalysis |
| B110 | Albrecht, Grassi, Rechberger, Roy, Tiessen, *MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity* (ASIACRYPT) | 2016 | E2 | Citation | Low-multiplicative-complexity design |
| B111 | Kovalchuk, Rodinko, Oliynykov, *Security of the Poseidon Hash Function Against Non-Binary Differential and Linear Attacks* | 2021 | E2 | Citation | Example of AO-specific cryptanalysis |
| B112 | Bariant, Bouvier, Leurent, Perrin, *Algebraic Attacks against Some Arithmetization-Oriented Modes of Operation* (IACR ToSC) | 2022 | E2 | Citation | Algebraic cryptanalysis of AO designs |

## J. Hybrid post-quantum cryptography

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B113 | Giacon, Heuer, Poettering, *KEM Combiners* (PKC) | 2018 | E2 | Verified | Formal KEM combiners; split-key PRF core |
| B114 | Bindel, Brendel, Fischlin, Goncalves, Stebila, *Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange* (PQCrypto) | 2019 | E2 | Citation | Hybrid KEM/AKE security analysis |
| B115 | Connolly, Komlo, Wiggers, *X-Wing: General-Purpose Hybrid Post-Quantum KEM* (IACR ePrint 2024/039) | 2024 | E3 | Verified | X25519 + ML-KEM-768 combiner; CFRG draft |
| B116 | IETF CFRG, *draft-connolly-cfrg-xwing-kem* | Active draft | E3 | Verified | Standardization in progress; revision numbers change |
| B117 | NIST, *SP 800-227* (see B15) | 2025 | E1 | Verified | Includes KEM combiner guidance |
| B118 | IETF, *RFC 9954* (see B41) | 2026 | E1 | Verified | Hybrid key exchange in TLS 1.3 |

## K. Formal verification and high-assurance implementation

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B119 | Zinzindohoué, Bhargavan, Protzenko, Beurdouche, *HACL*: A Verified Modern Cryptographic Library* (CCS) | 2017 | E2 | Citation | F*-verified C crypto library |
| B120 | Protzenko, Pornin, Merigoux, Beurdouche, et al., *EverCrypt: A Fast, Verified, Cross-Platform Cryptographic Provider* (IEEE S&P) | 2020 | E2 | Citation | Verified provider with agility |
| B121 | Almeida, Barbosa, Barthe, Blot, Grégoire, Laporte, Oliveira, Pacheco, Schmidt, Strub, *Jasmin: High-Assurance and High-Speed Cryptography* (CCS) | 2017 | E2 | Verified | Verified assembly-level crypto |
| B122 | Barthe, Grégoire, Heraud, Béguelin, *Computer-Aided Security Proofs for the Working Cryptographer* (CRYPTO) | 2011 | E2 | Citation | EasyCrypt |
| B123 | Blanchet, *A Computationally Sound Mechanized Prover for Security Protocols* (IEEE S&P) | 2006 | E2 | Citation | CryptoVerif |
| B124 | Meier, Schmidt, Cremers, Basin, *The TAMARIN Prover for the Symbolic Analysis of Security Protocols* (CAV) | 2013 | E2 | Citation | Symbolic protocol verification |
| B125 | Bond, Hawblitzel, Kapritsos, Leino, Lorch, Parno, Rane, Setty, Thompson, *Vale: Verifying High-Performance Cryptographic Assembly Code* (USENIX Security) | 2017 | E2 | Citation | Verified assembly |
| B126 | Swamy, Hriţcu, Keller, Rastogi, Delignat-Lavaud, Forest, Bhargavan, Fournet, Strub, Kohlweiss, Zinzindohoué, Zanella-Béguelin, *Dependent Types and Multi-Monadic Effects in F** (POPL) | 2016 | E2 | Citation | F* language |

## L. Side-channel and implementation attacks

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B127 | Kocher, *Timing Attacks on Implementations of Diffie–Hellman, RSA, DSS, and Other Systems* (CRYPTO) | 1996 | E2 | Citation | Timing side channels |
| B128 | Kocher, Jaffe, Jun, *Differential Power Analysis* (CRYPTO) | 1999 | E2 | Citation | Power analysis |
| B129 | Bernstein, *Cache-Timing Attacks on AES* | 2005 | E3 | Citation | Cache-based key recovery |
| B130 | Yarom, Falkner, *FLUSH+RELOAD: A High Resolution, Low Noise, L3 Cache Side-Channel Attack* (USENIX Security) | 2014 | E2 | Citation | Cross-process cache attack |
| B131 | Kocher, Horn, Fogh, Genkin, Gruss, Haas, Hamburg, Lipp, Mangard, Prescher, Schwarz, Yarom, *Spectre Attacks* (IEEE S&P) | 2019 | E2 | Citation | Speculative execution |
| B132 | Van Bulck, Minkin, Weisse, Genkin, Kasikci, Piessens, Silberstein, Wenisch, Yarom, Strackx, *Foreshadow* (USENIX Security) | 2018 | E2 | Citation | L1TF/SGX attack |
| B133 | Wang, Paccagnella, He, Shacham, Fletcher, Kohlbrenner, *Hertzbleed: Turning Power Side-Channel Attacks into Remote Timing Attacks on x86* (USENIX Security) | 2022 | E2 | Verified | Frequency side channel |
| B134 | Yarom, Genkin, Heninger, *CacheBleed* (IEEE S&P) | 2017 | E2 | Citation | Cache timing on OpenSSL RSA |

## M. Quantum threat and migration

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B135 | Shor, *Algorithms for Quantum Computation: Discrete Logarithms and Factoring* (FOCS) | 1994 | E2 | Citation | Breaks RSA/DH/ECC in polynomial time on a CRQC |
| B136 | Grover, *A Fast Quantum Mechanical Algorithm for Database Search* (STOC) | 1996 | E2 | Citation | Quadratic speedup; symmetric key sizes doubled |
| B137 | Mosca, *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?* (IEEE Security & Privacy) | 2018 | E2 | Citation | Migration timeline reasoning |
| B138 | NIST, *IR 8547* (see B17) | Draft 2024; final not re-verified | E1 | Verified (draft page) | Transition targets and deprecation dates |
| B139 | NSA, *CNSA 2.0* (see B24) | 2022 | E1 | Citation | National-security migration deadlines |

## N. Maintained implementation documentation (not security proofs)

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B140 | RustCrypto project, crate documentation (`aes-gcm`, `chacha20poly1305`, `hkdf`, `argon2`, `sha2`, `zeroize`) | Ongoing | E4 | Citation | Intended backing libraries; audit status varies by crate |
| B141 | libsodium documentation | Ongoing | E4 | Citation | Mature misuse-resistant API design |
| B142 | libcrux (Cryspen), formally verified crypto in Rust | Ongoing | E4 | Citation | Potential high-assurance backend |
| B143 | PQClean, clean implementations of PQC schemes | Ongoing | E4 | Citation | Reference for portable PQC code |
| B144 | Open Quantum Safe (liboqs) project | Ongoing | E4 | Citation | Interoperability and experimentation |
| B145 | IETF CFRG drafts and mailing-list review | Ongoing | E3 | Citation | Standards-in-progress; not final |
| B146 | KyberSlash project, *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations* | 2024 | E3 | Citation | Concrete timing vulnerability class in ML-KEM implementations |
| B147 | NIST, *Errata for FIPS and SP publications* | Ongoing | E1 | Citation | Authoritative corrections; must be checked before freezing a format |

## O. Additional RFCs referenced (not reviewed in depth)

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B148 | Harkins, *RFC 5297: Synthetic Initialization Vector (SIV) Authenticated Encryption* | 2008-10 | E1 | Citation | Nonce-misuse-resistant AEAD |
| B149 | Pornin, *RFC 6979: Deterministic Usage of DSA and ECDSA* | 2013-08 | E1 | Citation | Removes per-signature randomness failure mode |
| B150 | Percival, Josefsson, *RFC 7914: scrypt Password-Based Key Derivation Function* | 2016-08 | E1 | Citation | Memory-hard password KDF |

## P. Errata and in-progress supplements

| ID | Reference | Date | Grade | Access | Notes |
|---|---|---|---|---|---|
| B151 | NIST, *SP 800-230 ipd: Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases* | Initial public draft | E1 | Verified | Proposed supplement to FIPS 205; not final |

## Referencing rules for this project

- Cite the standard or paper, never a blog, when a primary source exists.
- Do not cite a preprint as if it were peer-reviewed; use grade E3.
- Do not cite a library as evidence of security; use grade E4 and state that it is
  implementation evidence only.
- Date every reference; cryptography ages.
- If a source cannot be accessed, say so instead of paraphrasing an abstract from
  memory.
