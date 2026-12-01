# Phase 1 — Cryptographic Literature Review

> **RESEARCH / INFORMATIONAL.** This report does not approve, implement, or certify
> any algorithm. It records what the literature says so that later decisions can be
> made from evidence rather than enthusiasm.

- **Phase:** 1
- **Status:** Complete (review only)
- **Date:** 2026-12-01
- **Companion documents:** [`BIBLIOGRAPHY.md`](BIBLIOGRAPHY.md),
  [`COMPARISON_MATRIX.md`](COMPARISON_MATRIX.md),
  [`OPEN_QUESTIONS.md`](OPEN_QUESTIONS.md),
  [`RECOMMENDATIONS.md`](RECOMMENDATIONS.md)
- **Reference IDs:** `B01`–`B151` refer to entries in the bibliography.

## 0. Executive summary

1. **The primitives AegisCrypt needs are standardized and well studied.** AES-256-GCM
   (FIPS 197, SP 800-38D), XChaCha20-Poly1305 (RFC 8439 plus the extended-nonce
   construction), SHA-2/SHA-3 (FIPS 180-4, FIPS 202), HKDF (RFC 5869), Argon2id
   (RFC 9106), X25519 (RFC 7748), ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA
   (FIPS 205) all have public specifications. None of them requires AegisCrypt to
   invent a construction.
2. **Most failures in this space are composition and implementation failures, not
   broken primitives.** Nonce reuse, missing key commitment, unauthenticated
   metadata, padding oracles, timing leaks, and state reuse in hash-based signatures
   account for a large share of published breaks. The literature supports a
   "boring, narrow, well-tested composition" strategy.
3. **Post-quantum migration is a hybrid problem, not a replacement problem.**
   NIST guidance (SP 800-227, IR 8547) and the CFRG work on hybrid key exchange
   support combining a classical and a post-quantum KEM. A combiner must be specified
   and argued, not improvised by concatenating bytes and hoping.
4. **Code-based and hash-based schemes are credible but have different costs.**
   Classic McEliece has very large public keys; HQC is NIST's backup KEM; SLH-DSA
   has large signatures; LMS/XMSS are stateful and catastrophic on state reuse.
   None is a drop-in default for a general file-encryption product.
5. **Nonlinear/arithmetization-oriented designs are research tools, not production
   choices for this project.** Poseidon and MiMC solve a zero-knowledge-circuit
   problem AegisCrypt does not currently have, and they are under active
   cryptanalysis.
6. **Formal verification raises assurance but does not replace review, testing, or
   audits.** HACL*, EverCrypt, Jasmin, and Vale show what is achievable; they also
   show the cost and the trusted-computing-base caveats.
7. **Side channels are a first-order design constraint.** Constant-time code,
   secret-independent memory access, and careful use of compiler barriers are
   requirements, not hardening extras.
8. **The quantum timeline is uncertain; the migration obligation is not.** Shor's
   algorithm breaks RSA, DH, and ECC on a cryptographically relevant quantum computer
   (CRQC). Grover reduces symmetric security margins. Data encrypted today may be
   decrypted later.

**Bottom line for AegisCrypt:** the literature supports a conservative design built
from standardized primitives, with hybrid post-quantum key establishment, strict
nonce and key management, authenticated metadata, key commitment, and a large
implementation-assurance budget. It does **not** support inventing a cipher.

## 1. Standards and guidance reviewed

The table records status as of 2026-12-01. Where an errata page was not fetched, the
report says so rather than implying a check that did not happen.

| Document | ID | Status recorded | Notes |
|---|---|---|---|
| FIPS 197-upd1 (AES) | B01 | Final; updated 2023-05-09 | Editorial update; algorithm unchanged |
| FIPS 180-4 (SHS) | B02 | Final | SHA-1/SHA-2 |
| FIPS 202 (SHA-3/SHAKE) | B03 | Final | Keccak sponge |
| FIPS 203 (ML-KEM) | B19 | Final 2024-08-13 | Derived from CRYSTALS-Kyber |
| FIPS 204 (ML-DSA) | B20 | Final 2024-08-13 | Derived from CRYSTALS-Dilithium |
| FIPS 205 (SLH-DSA) | B21 | Final 2024-08-13 | Derived from SPHINCS+ |
| FIPS 206 (FN-DSA) | B22 | In development | Draft submitted 2025; not final |
| FIPS 186-5 (DSS) | B23 | Final 2023-02 | Classical signatures |
| SP 800-38A / 38D | B04, B05 | Final; 38D under revision | CBC/CTR; GCM/GMAC |
| SP 800-56A / 56C | B06, B07 | Final | DH/ECDH; KDFs for shared secrets |
| SP 800-57 Pt 1 | B08 | Final | Key management |
| SP 800-90A/B/C | B09–B11 | Final | DRBGs, entropy, RBG constructions |
| SP 800-131A Rev. 2 | B12 | Final | Algorithm transitions |
| SP 800-185 | B13 | Final | cSHAKE/KMAC/TupleHash/ParallelHash |
| SP 800-208 | B14 | Final 2020-10 | LMS/HSS, XMSS/XMSS^MT |
| SP 800-227 | B15 | Final 2025-09-18 | KEM recommendations and combiners |
| SP 800-232 | B16 | Final 2025-08-13 | Ascon AEAD/hash/XOF |
| NIST IR 8547 | B17 | Draft 2024-11-12; final not re-verified | PQC transition targets |
| NIST IR 8105 | B18 | Final 2016 | Early PQC framing |
| NSA CNSA 2.0 | B24 | 2022-09 | National-security migration |
| RFC 8439, 7748, 8032, 8017, 8018, 9106, 8446, 9180, 9807 | B31, B32, B33, B34, B35, B36, B37, B38, B40 | Final | Core algorithms and protocols |
| RFC 9954 (hybrid TLS 1.3) | B41 | 2026 | Cited; RFC number per author list |

**Errata and in-progress revisions (checked 2026-12-01).**

- **FIPS 197** was editorially updated on 2023-05-09; the algorithm is unchanged (B01).
- **SP 800-38D** is being revised. The second pre-draft call for comments was open
  through 2026-07-31, and NIST's proposal removes authentication tags shorter than
  96 bits and clarifies nonce/key-generation guidance (B05). AegisCrypt's "full-length
  tags only" position is aligned with the direction of travel, but the final revision
  must be re-checked before the format is frozen.
- **FIPS 203** is final, but the CSRC page lists an errata/potential-updates
  spreadsheet. A secondary report dated 2025-11-17 says NIST identified an issue to be
  corrected in a future update. This review did **not** open the spreadsheet, so the
  technical detail is unverified here; it must be checked before implementing ML-KEM.
- **FIPS 204**: a public discussion of ML-DSA signing-failure rates records that NIST
  would re-check the rates and update the errata if needed. No confirmed erratum was
  found in this review; treat the failure-rate analysis as something to re-verify.
- **FIPS 205**: no erratum was found; NIST has published an initial public draft of
  **SP 800-230** proposing additional parameter sets for limited-signature use cases
  (B151). This does not change the SLH-DSA sets used in this report.

This review did not fetch every NIST errata notice individually. Implementers must
check the current errata and revision status before freezing a format; this is an open
action in [`RECOMMENDATIONS.md`](RECOMMENDATIONS.md) (R10).

## 2. Modern symmetric encryption

**Position.** Symmetric encryption is mature. The real design question is not which
core cipher, but which mode, nonce discipline, and authentication envelope. The
literature distinguishes stream-cipher constructions (ChaCha20), block-cipher modes
(CTR, CBC, GCM), and misuse-resistant AEAD (SIV-style). Nonce-based security
definitions (B48) make the nonce contract explicit; ignoring it is the most common
real-world failure.

**Assumptions.**
- The key is uniformly random and secret, and is never reused across incompatible
  domains.
- Nonces are unique per key as required by the mode. "Random 96-bit nonce" is a
  probabilistic uniqueness argument, not a guarantee.
- The implementation is constant-time with respect to secret data.

**Known weaknesses.**
- Nonce reuse in CTR-family modes leaks plaintext XOR and, for GCM, can expose the
  authentication key.
- CBC requires padding and is vulnerable to padding oracles if errors are observable
  (B80, B81).
- Stream ciphers provide no integrity on their own; unauthenticated encryption is a
  building block, not a product.
- SIV-style modes avoid nonce-misuse catastrophes but are not universally available
  and have their own key-derivation requirements.

**Implication for AegisCrypt.** Use AEAD only. Do not expose raw CTR/CBC. Prefer
constructions with a clear, testable nonce contract, and define a per-key invocation
budget in the format specification.

**Evidence quality.** High for the primitives (E1/E2); medium for operational
nonce-management guidance, which depends on deployment.

## 3. Authenticated encryption (AEAD)

**Position.** AEAD binds ciphertext, associated data, and a nonce under one key. The
security notions are IND-CPA/IND-CCA for confidentiality and INT-CTXT for integrity
(B46, B47). Generic composition is subtle: Encrypt-then-MAC is generally the safe
composition, MAC-then-Encrypt is not (B58). AEAD APIs are only as safe as their
nonce, tag, and error handling.

**Assumptions.**
- The tag is verified in constant time before any plaintext is released.
- The associated data is actually authenticated and reconstructed identically by
  sender and receiver.
- The nonce is unique per key; the tag length is not truncated without analysis.

**Known weaknesses.**
- **Key commitment.** Standard AEADs such as AES-GCM and ChaCha20-Poly1305 are not
  key-committing: a ciphertext can decrypt validly under more than one key, enabling
  partitioning or invisible-salamander style attacks in some protocols (B59).
  AegisCrypt's multi-recipient or password-based flows must address this explicitly.
- **Nonce misuse.** Reuse breaks confidentiality and often integrity.
- **Release of unverified plaintext.** Streaming APIs that emit plaintext before tag
  verification create an oracle.
- **Short tags.** Truncation weakens forgery resistance and interacts badly with
  large numbers of decryption attempts.
- **Error oracles.** Distinguishable failure reasons leak information (B80, B81).

**Implication for AegisCrypt.** Define one AEAD interface with mandatory
authenticate-then-decrypt semantics, full-length tags, explicit AAD, and a
key-commitment strategy for any flow where a ciphertext could be attributed to
multiple keys. This is a format-level requirement, not a library detail.

**Evidence quality.** High (E1/E2), with key commitment being a newer but
well-documented result (E2).

## 4. AES family

**Position.** AES is a 128-bit block cipher with 128/192/256-bit keys (B01). It is the
most studied symmetric primitive in use. In software, AES-256-GCM is widely
accelerated (AES-NI, ARMv8 crypto extensions); without hardware support, constant-time
software implementations are slower and harder to get right.

**Assumptions.**
- The key schedule and rounds are implemented without secret-dependent table lookups,
  or table-based implementations are protected.
- GCM's nonce and invocation limits are respected (B05).
- Side-channel protections match the threat model; a local attacker with cache access
  is a different problem from a remote attacker.

**Known weaknesses.**
- Cache-timing attacks on table-based AES are classic (B129, B134).
- GCM has a 96-bit nonce recommendation and per-key invocation limits; nonce reuse is
  catastrophic.
- GCM's authentication is over GF(2^128); implementation errors in GHASH are a known
  source of bugs.
- Related-key and biclique results exist for AES-256, but they do not break AES-256 in
  the single-key model. They are relevant mainly as a reminder that "no attack" means
  "no published practical attack under standard assumptions".

**Implication for AegisCrypt.** AES-256-GCM is a defensible default where hardware
acceleration is available and the platform's crypto library is trusted. The project
must not implement AES itself.

**Evidence quality.** Very high (E1/E2).

## 5. ChaCha20 family

**Position.** ChaCha20 is an ARX stream cipher (B49), standardized for TLS in
RFC 8439 with Poly1305 as an AEAD (B31). It is fast in software and naturally
constant-time because it uses only add, rotate, and XOR. XChaCha20 extends the nonce
to 192 bits by deriving a subkey with HChaCha20, which makes random nonces safer at
scale; it is widely deployed (libsodium, B141) but is not itself a NIST standard.

**Assumptions.**
- The 96-bit IETF nonce is unique per key, or the 192-bit extended nonce is used with
  a sound random-nonce argument.
- Poly1305's one-time key is derived correctly and never reused.
- The implementation clears keys and does not leak through memory access patterns.

**Known weaknesses.**
- Nonce reuse is as catastrophic as with any stream cipher.
- Poly1305 verification must be constant-time and must not release plaintext first.
- "Constant-time by construction" is a property of the algorithm, not automatically of
  the compiled code; compiler transformations and CPU behaviour still matter.
- The extended-nonce construction is a composition (HChaCha20 + ChaCha20-Poly1305) and
  must be implemented exactly, not approximated.

**Implication for AegisCrypt.** XChaCha20-Poly1305 is attractive for software-only
platforms and for large random-nonce workloads. It should be one of the two approved
AEADs, behind the same interface as AES-256-GCM.

**Evidence quality.** High (E1 for RFC 8439; E2 for the design; E4 for library
practice).

## 6. Hash functions

**Position.** SHA-2 (B02) and SHA-3 (B03) are standardized. SHA-256/512 remain sound
for collision resistance at their intended security levels; SHA-1 and MD5 are broken
for collision resistance (B62, B63) and must not be used. BLAKE2/BLAKE3 are fast
alternatives; BLAKE2 is standardized in RFC 7693 (B42). SHAKE and cSHAKE provide
extendable output and domain separation (B03, B13).

**Assumptions.**
- Collision resistance, preimage resistance, and length-extension behaviour are
  matched to the use: a hash used as a MAC needs HMAC or a keyed mode, not raw
  `H(key || message)`.
- Domain separation is explicit when one hash serves multiple purposes.
- Output length is chosen for the target security level, including quantum margins.

**Known weaknesses.**
- Length-extension on Merkle–Damgård hashes if used naively.
- Truncation reduces collision resistance quadratically in the output length.
- Hash functions do not provide authentication by themselves.
- Grover's algorithm motivates larger outputs for long-lived confidentiality, though
  the practical quantum cost is debated.

**Implication for AegisCrypt.** Use SHA-256/SHA-512 and SHA-3/SHAKE from vetted
libraries. Never use SHA-1 or MD5 for new security functionality. Use HKDF or HMAC,
never ad-hoc keyed hashing.

**Evidence quality.** Very high (E1).

## 7. Key derivation functions

**Position.** HKDF (RFC 5869, B29; analysis in B65) is the standard extract-then-expand
KDF for combining and expanding high-entropy secrets. SP 800-56C (B07) covers KDFs in
key-establishment schemes. Domain separation via info strings is essential when one
root secret feeds multiple keys.

**Assumptions.**
- The input has sufficient entropy, or is itself the output of a KEM/DH operation.
- Salt and info are unambiguous and versioned.
- The derived keys are bound to context (protocol, version, purpose, identities).

**Known weaknesses.**
- HKDF does not add entropy; a low-entropy input remains low-entropy.
- Omitting or colliding info strings causes cross-protocol key reuse.
- Using HKDF for password storage is wrong; passwords need a slow KDF (Section 8).
- Implementations that ignore the salt or truncate incorrectly are a known bug class.

**Implication for AegisCrypt.** A single, documented key schedule with explicit
labels is a Phase 3 deliverable. The hybrid combiner output must go through a KDF with
the full transcript bound in.

**Evidence quality.** High (E1/E2).

## 8. Password-based encryption

**Position.** Passwords are low-entropy. The literature converged on memory-hard,
CPU-hard functions: PBKDF2 (RFC 8018, B35), bcrypt (B67), scrypt (B68), and Argon2
(RFC 9106, B36; design B66). Argon2id is the recommended variant because it combines
data-independent and data-dependent memory access to resist both side-channel and
GPU/ASIC attacks.

**Assumptions.**
- The password is the only secret; the salt is unique per stored value.
- The work factor is calibrated to the deployment, not copied from a blog post.
- The derived key is used with an AEAD that provides integrity, and the KDF parameters
  are authenticated as part of the container metadata.
- Online guessing is rate-limited by the application; offline guessing is made
  expensive by the KDF.

**Known weaknesses.**
- Weak passwords remain weak; no KDF makes `password123` safe against a determined
  attacker.
- Parameter choice is a denial-of-service lever: too high blocks low-end devices, too
  low weakens resistance.
- Side-channel resistance depends on the variant and implementation; Argon2i is
  weaker against some trade-off attacks, Argon2d is weaker against side channels.
- Password-based encryption cannot provide forward secrecy after the password is
  compromised.
- Key commitment matters: a password-derived ciphertext should not be decryptable
  under a different password/key without detection.

**Implication for AegisCrypt.** Argon2id with documented, versioned parameters and a
recorded calibration procedure. Store parameters in authenticated metadata. Provide a
clear warning that password loss means data loss.

**Evidence quality.** High (E1/E2), with parameter selection remaining deployment
specific (E5).

## 9. Public-key encryption, KEM/DEM, and key encapsulation

**Position.** Public-key encryption is best expressed as KEM/DEM (B76): a KEM
establishes a shared secret, and a DEM (typically an AEAD) encrypts the payload. CCA
security is obtained with the Fujisaki–Okamoto transform (B78, B79) or an equivalent.
HPKE (RFC 9180, B38) standardizes this composition for hybrid public-key encryption.

**Assumptions.**
- The KEM's decapsulation is CCA-secure and rejects malformed ciphertexts
  consistently.
- The DEM key is derived from the KEM secret with context binding.
- Public keys are authenticated out of band; encryption alone does not authenticate
  the sender.
- The recipient's secret key is protected at rest and in memory.

**Known weaknesses.**
- Bleichenbacher-style padding oracles (B80) and their timing variants (B81) remain a
  template for KEM/DEM mistakes.
- Implicit rejection vs. explicit rejection in KEMs changes the error surface.
- Key-compromise impersonation and unknown-key-share attacks in poorly bound
  protocols.
- RSA-OAEP is sound when implemented correctly but is large, slow, and
  quantum-vulnerable; it is not a strategic choice for a new design.
- "Encrypt with the recipient's key" does not provide sender authentication.

**Implication for AegisCrypt.** Use KEM/DEM with an authenticated, versioned context.
Do not expose a raw RSA or raw ECDH API. Recipient authenticity is a separate
signature or pre-shared-authentication problem.

**Evidence quality.** High (E1/E2).

## 10. Lattice-based cryptography

**Position.** Lattice cryptography is the most mature post-quantum family for both
KEMs and signatures. LWE (B90) and its ring/module variants underpin ML-KEM (B19,
B93); ML-DSA (B20, B94) is module-lattice based. NTRU (B92) is a related, older
family. Security rests on worst-case-to-average-case reductions and on concrete
lattice-reduction estimates (B95).

**Assumptions.**
- Parameters are chosen from the standard, not tuned ad hoc.
- The implementation's sampling, compression, and rejection logic are correct and
  constant-time; these are the parts that break in practice.
- The concrete security estimate is current; lattice estimates move as algorithms
  improve.

**Known weaknesses.**
- Lattice reduction and sieving improve over time; parameter sets have been revised
  before.
- Implementation bugs (timing in decapsulation, incorrect rejection sampling,
  non-constant-time compression) have produced real vulnerabilities. The KyberSlash
  family (B146) is a concrete example of secret-dependent division timing.
- Side-channel leakage during decapsulation can enable key recovery.
- Large keys/ciphertexts compared with classical ECC.
- Security proofs are in idealized models; concrete parameter confidence relies on
  cryptanalysis, not proof alone.

**Implication for AegisCrypt.** Use FIPS 203 ML-KEM-768 (or -1024 for higher margins)
from a vetted implementation. Do not write lattice arithmetic. Budget for larger
ciphertexts and for constant-time review of decapsulation.

**Evidence quality.** High for standards (E1) and the core hardness literature (E2);
medium for long-horizon concrete security (E5).

## 11. Code-based cryptography

**Position.** McEliece (B97) and Niederreiter (B98) are the oldest post-quantum
public-key family. Classic McEliece (B101) is the conservative reference; HQC (B102)
was selected by NIST in 2025 as a backup KEM (B103, B26). Security rests on decoding
random linear codes, a problem with a long study history.

**Assumptions.**
- The code is used with the exact parameters and key-generation procedure of the
  specification; "McEliece-like" variants are not equivalent.
- The decoder is constant-time and does not leak through failure behaviour.
- The large public key is acceptable for the deployment.

**Known weaknesses.**
- **Key size.** Classic McEliece public keys are on the order of hundreds of kilobytes
  to a megabyte, which is a poor fit for per-message or per-recipient storage.
- **Structural attacks.** History includes breaks of generalized Reed–Solomon variants
  (B99) and algebraic attacks on compact McEliece variants (B100). This is a warning
  against inventing new code families.
- **Decoding attacks.** Information-set decoding improves steadily; parameters carry
  a security margin for that.
- **Implementation complexity.** Constant-time decoding is nontrivial.
- HQC is newer than Classic McEliece and still accumulating analysis.

**Implication for AegisCrypt.** Code-based KEMs are a research direction and a
possible diversification, not a default for a file format where keys are stored per
recipient. Monitor HQC standardization; do not deploy a home-grown variant.

**Evidence quality.** High for Classic McEliece's conservative standing (E2/E3);
medium for HQC until its standard is final.

## 12. Hash-based signatures

**Position.** Hash-based signatures rely only on hash-function properties. Lamport
one-time signatures (B104) and Merkle trees (B105) are the foundation. Stateful
schemes (LMS/HSS, XMSS/XMSS^MT) are standardized in SP 800-208 (B14); stateless
SPHINCS+ (B108) is standardized as SLH-DSA in FIPS 205 (B21). W-OTS+ (B107) is a
widely used few-time signature component.

**Assumptions.**
- For stateful schemes, the private-key state is never rolled back, cloned, or
  restored from an old backup. State reuse reveals the key.
- The hash function and parameter set match the standard.
- Signature size and verification cost are acceptable.

**Known weaknesses.**
- **State management is the hard part.** Virtual machines, snapshots, crash
  recovery, and multi-device use can all cause state reuse. This is an operational
  failure mode, not a cryptographic break.
- SLH-DSA signatures are large (kilobytes), and signing is relatively slow.
- Hash-based signatures provide no confidentiality.
- The security level is bounded by the hash output and the parameter set; Grover
  reduces the effective margin.

**Implication for AegisCrypt.** SLH-DSA is a reasonable conservative signature option
for firmware or release signing where signature size is tolerable. Stateful LMS/XMSS
should be avoided unless the key-state problem can be solved operationally. Neither is
needed for the core file-encryption path in the near term.

**Evidence quality.** High (E1/E2).

## 13. Nonlinear and arithmetization-oriented constructions

**Position.** MiMC (B110) and Poseidon (B109) minimize multiplicative complexity for
zero-knowledge circuits. They are not general-purpose replacements for SHA-2/SHA-3.
Their security analysis is younger and more parameter-sensitive, and algebraic attacks
have been productive against reduced and some full variants (B111, B112).

**Assumptions.**
- The construction is used inside the proof system it was designed for, with the
  exact round constants and parameter generation.
- The security argument covers the specific field, round function, and number of
  rounds.

**Known weaknesses.**
- Algebraic and Gröbner-basis attacks improve; round counts have been increased after
  analysis.
- Parameter generation and domain separation are easy to get wrong.
- The security margin is less mature than for AES/SHA.
- Performance in software outside a proof system is unremarkable.

**Implication for AegisCrypt.** Do not use Poseidon/MiMC in the file-encryption path.
They are out of scope unless the project later adds zero-knowledge functionality, and
even then only with a specific, reviewed design.

**Evidence quality.** Medium (E2 for the designs, E3/E2 for ongoing cryptanalysis).

## 14. Hybrid post-quantum cryptography

**Position.** Hybrid schemes combine a classical and a post-quantum primitive so that
security holds if either is unbroken. KEM combiners have formal treatments (B113,
B114); X-Wing (B115, B116) is a concrete X25519 + ML-KEM-768 combiner; SP 800-227
(B15) gives NIST guidance; RFC 9954 (B41) standardizes hybrid key exchange for TLS 1.3.

**Assumptions.**
- The combiner is domain-separated and binds both ciphertexts and the full transcript.
- The KDF input is unambiguous; a simple concatenation of shared secrets without
  context is not automatically a secure combiner.
- Both component KEMs are implemented correctly; the hybrid does not fix a broken
  implementation.
- The classical component is still included; "post-quantum only" is a different risk
  posture.

**Known weaknesses.**
- A poorly specified combiner can lose the security of one component.
- Mismatched security levels between components can create a weakest-link effect.
- Larger ciphertexts and public keys.
- Hybrid authentication (signatures) is less standardized than hybrid KEMs.
- Downgrade and negotiation attacks if the protocol allows falling back to a single
  component.

**Implication for AegisCrypt.** Specify X25519 + ML-KEM-768 with an explicit combiner
and transcript binding, following SP 800-227 and the X-Wing design where applicable.
Treat the combiner as security-critical code with its own test vectors.

**Evidence quality.** High for the component standards (E1); medium-high for the
combiner designs (E2/E3); evolving for the CFRG draft (E3).

## 15. Formal verification

**Position.** Verified cryptography is practical. HACL* (B119) and EverCrypt (B120)
provide F*-verified C implementations; Jasmin (B121) compiles verified assembly-level
code; Vale (B125) verifies assembly; EasyCrypt (B122), CryptoVerif (B123), and Tamarin
(B124) support protocol and game-based proofs. F* (B126) is the underlying language for
several of these.

**Assumptions.**
- The specification being verified is the right one; verification proves conformance,
  not suitability.
- The toolchain, compiler, and hardware are trusted or independently validated.
- Functional correctness and constant-time properties are stated explicitly; they are
  not automatic.

**Known weaknesses.**
- Verified code can still be misused by callers.
- The trusted computing base includes the proof assistant, compiler, and runtime.
- Protocol proofs depend on the model; a missing capability in the model can hide an
  attack.
- Verification is expensive and requires specialist skills.
- Side-channel proofs are harder than functional proofs and often partial.

**Implication for AegisCrypt.** Prefer verified or widely reviewed implementations
where available (for example, a verified ML-KEM or the RustCrypto ecosystem with its
audit status understood). Do not claim "verified" unless the exact property and scope
are stated. Plan for verification of the combiner and format parser, not of everything.

**Evidence quality.** High (E2), with practical maturity varying by tool.

## 16. Side-channel attacks

**Position.** Side channels are a large, active field: timing (B127), power (B128),
cache (B129, B130, B134), speculative execution (B131, B132), and frequency/thermal
effects (B133). Remote timing attacks make some of these practical against network
services; local cache attacks matter for shared hardware and sandboxes.

**Assumptions.**
- "Constant-time" means no secret-dependent branches and no secret-dependent memory
  addresses at the machine-code level.
- The compiler and CPU do not reintroduce leakage; this must be checked, not assumed.
- The attacker's observation capability matches the threat model (remote vs. local vs.
  physical).

**Known weaknesses.**
- Table-based AES leaks through cache; bitsliced or hardware AES is preferred.
- Secret-dependent division and modulo (as in some Kyber implementations, B146) leak
  timing.
- Memory comparison that short-circuits leaks the position of the first difference.
- Zeroization can be optimized away without compiler barriers.
- Speculative execution can leak even correct constant-time code.
- Frequency scaling turns power effects into remote timing (B133).

**Implication for AegisCrypt.** Use vetted constant-time primitives (`subtle`,
`zeroize`, hardware AES where possible), forbid secret-dependent indexing in review,
and test with timing analysis. Do not write the primitive arithmetic.

**Evidence quality.** High (E2), with exploitability depending on deployment (E5).

## 17. Quantum threat models

**Position.** Shor's algorithm (B135) solves factoring and discrete logarithms in
polynomial time on a CRQC, breaking RSA, finite-field DH, and ECC. Grover's algorithm
(B136) gives a quadratic speedup for search, so symmetric keys and hash outputs need
larger margins for equivalent quantum security. Mosca's inequality (B137) frames the
migration deadline: data must remain confidential for (X + Y) years, where X is
migration time and Y is retention time. NIST IR 8547 (B17) proposes transition targets;
CNSA 2.0 (B24) sets national-security deadlines.

**Assumptions.**
- A CRQC will eventually exist; the timeline is uncertain.
- "Harvest now, decrypt later" is a real threat for long-lived data.
- Quantum adversaries have bounded error rates and circuit depth; resource estimates
  vary widely.
- Symmetric security is roughly halved, not eliminated.

**Known weaknesses.**
- Predicting quantum hardware timelines is unreliable in both directions.
- Resource estimates for breaking RSA/ECC vary by orders of magnitude.
- Migration is slowed by protocol debt, hardware lifetimes, and certification.
- Hybrid schemes add complexity and size, which can cause deployment shortcuts.

**Implication for AegisCrypt.** Design for hybrid key establishment now, keep
symmetric margins at 256-bit keys and 256-bit hash outputs for long-lived data, and
document the migration assumptions. Do not claim a specific CRQC date.

**Evidence quality.** High for the algorithms (E2); low-to-medium for timelines (E5).

## 18. Cryptographic protocol design

**Position.** Protocols fail at the seams: missing binding, replay, reflection,
downgrade, key-compromise impersonation, and error oracles. The literature provides
models (B84, B85) and design principles (B82, B83). Modern protocols use explicit
transcripts, domain separation, and authenticated key exchange. The Double Ratchet
(B87) and Noise (B88) show how to compose primitives with state.

**Assumptions.**
- Every message is bound to its context: protocol, version, sender, receiver, and
  purpose.
- Long-term keys, ephemeral keys, and derived keys are separated.
- Errors are indistinguishable to the attacker.
- The protocol has a written security goal and a threat model.

**Known weaknesses.**
- AEAD without key commitment (B59).
- Nonce reuse across devices or restored backups.
- Missing transcript binding enables unknown-key-share and cross-protocol attacks.
- Negotiation and downgrade paths that accept weaker algorithms.
- Replay and reordering in streaming or multi-recipient designs.
- Side channels in error handling.

**Implication for AegisCrypt.** The container format and any recipient/message flow
need a written protocol description, transcript binding, downgrade resistance, and
negative tests. "It uses AES-GCM" is not a protocol.

**Evidence quality.** High (E2), with formal coverage depending on the model.

## 19. Cross-cutting assumptions

1. Randomness is real. DRBGs (SP 800-90A) and entropy sources (SP 800-90B) are only as
   good as their seeding; virtual machines and early boot are weak points.
2. Keys are protected at rest by the OS, not by the application alone.
3. Memory is not a safe place for long-lived secrets without zeroization and, where
   available, locked pages.
4. Metadata is sensitive even when content is encrypted.
5. Users can lose keys, and the design must fail safely rather than silently.
6. Dependencies are part of the trusted computing base; supply-chain compromise is in
   scope even though it is not cryptographic.
7. The implementation language's safety guarantees are necessary but not sufficient;
   `unsafe`, FFI, and build scripts break them.

## 20. Evidence-quality assessment

| Area | Best evidence | Confidence | Main caveat |
|---|---|---|---|
| AES, SHA-2/3, HMAC, HKDF | E1 standards + decades of E2 | Very high | Implementation and mode misuse |
| GCM, ChaCha20-Poly1305 | E1/E2 | Very high | Nonce discipline, key commitment |
| Argon2id | E1 (RFC) + E2 | High | Parameter calibration is local |
| X25519, Ed25519 | E1/E2 | Very high | Quantum-vulnerable |
| ML-KEM, ML-DSA, SLH-DSA | E1 (FIPS) + E2 | High | Young deployment history |
| Hybrid combiners | E2/E3 + E1 guidance | Medium-high | Standardization still moving |
| Classic McEliece | E2/E3 | High for security, low for convenience | Key size |
| HQC | E3 | Medium | Not yet a final standard |
| Poseidon/MiMC | E2 design + active E2/E3 attacks | Medium-low for production | Immature margin |
| Formal verification | E2 | High for the verified property | TCB and scope |
| Side channels | E2 | High | Deployment dependent |
| Quantum timelines | E5 | Low | Genuinely uncertain |

## 21. Limitations of this review

- Not every full text was read. The bibliography records "Verified" (landing page,
  index entry, or abstract checked on 2026-12-01) separately from "Citation" (standard
  reference cited from established knowledge, not re-fetched).
- No implementation was benchmarked, fuzzed, or audited in this phase.
- No claim is made that any algorithm is secure for AegisCrypt's use beyond the stated
  assumptions.
- NIST errata were not exhaustively fetched; this is an action item.
- The review is dated. Cryptography and standards change; re-verify before freezing a
  format.

## 22. Summary of recommendations

The detailed, prioritized list is in [`RECOMMENDATIONS.md`](RECOMMENDATIONS.md). In
short:

1. Build only on standardized primitives; do not design a cipher.
2. Approve AES-256-GCM and XChaCha20-Poly1305 behind one strict AEAD interface.
3. Use SHA-256/SHA-512, SHA-3, HKDF, and Argon2id; never SHA-1/MD5 or ad-hoc KDFs.
4. Adopt hybrid X25519 + ML-KEM-768 with a specified combiner and transcript binding.
5. Address key commitment explicitly in any multi-key or password-based flow.
6. Treat constant-time implementation and zeroization as requirements.
7. Keep code-based, hash-based, and nonlinear designs in research until a concrete
   need and a review justify them.
8. Re-verify standards and errata at each phase gate.
