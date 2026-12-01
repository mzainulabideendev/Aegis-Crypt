# Open Questions

- **Date:** 2026-12-01
- **Status:** unresolved after the Phase 1 literature review
- **Rule:** an open question is not a licence to guess. Each one names the evidence
  that would settle it and the phase where the decision is due.

The project-level question list is in
[`../RESEARCH_QUESTIONS.md`](../RESEARCH_QUESTIONS.md). This file records the
questions that the *literature* does not settle, even though the sources are sound.

## A. Post-quantum migration

**Q1. When should hybrid key establishment become the only option?**
The literature agrees on eventually replacing RSA/ECC; it does not agree on a date.
NIST IR 8547 is still draft-era guidance in this review, and CNSA 2.0 is a
national-security timeline, not a general one.
- *Evidence needed:* final NIST IR 8547, updated CNSA guidance, and a deployment
  survey of the platforms AegisCrypt targets.
- *Decision phase:* Phase 3, revisited at every gate.

**Q2. Is X25519 + ML-KEM-768 the right hybrid, or should the classical half be
P-256?**
X-Wing and RFC 9954 favour X25519; some regulated environments prefer NIST curves.
- *Evidence needed:* platform crypto-availability data and an interoperability test
  plan.
- *Decision phase:* Phase 3.

**Q3. Which combiner construction will be standardized, and does it match X-Wing?**
The CFRG draft is active; SP 800-227 gives guidance but not a single mandatory
combiner.
- *Evidence needed:* the final CFRG document and any NIST profile that references it.
- *Decision phase:* Phase 3.

**Q4. What is the right hybrid signature story?**
Hybrid KEMs are well studied; hybrid signatures are less standardized. ML-DSA and
SLH-DSA are alternatives rather than components of one hybrid.
- *Evidence needed:* NIST/CFRG guidance on dual signatures and the cost of carrying
  two signatures in a container.
- *Decision phase:* Phase 6/7, if signatures are needed at all.

**Q5. How large a quantum security margin do long-lived archives need?**
Grover's quadratic speedup suggests 256-bit symmetric keys; resource estimates for
Shor vary by orders of magnitude.
- *Evidence needed:* retention requirements and a documented risk tolerance.
- *Decision phase:* Phase 4 (format) and Phase 9 (release).

## B. Symmetric design and format

**Q6. Which AEAD is the default: AES-256-GCM or XChaCha20-Poly1305?**
Both are sound. The choice depends on hardware AES availability, constant-time
software behavior, and platform policy.
- *Evidence needed:* benchmarks and crypto-provider availability on target platforms.
- *Decision phase:* Phase 2.

**Q7. Does the format need key commitment, and at what cost?**
Standard AEADs are not key-committing (B59). A commitment tag or a committed AEAD
adds bytes and complexity.
- *Evidence needed:* a concrete attack scenario for AegisCrypt's recipient and
  password flows, and a cost comparison.
- *Decision phase:* Phase 4.

**Q8. How should nonces be generated across devices, restores, and cloned VMs?**
Random 96-bit nonces have a birthday bound; extended nonces help but do not eliminate
the need for a per-key budget.
- *Evidence needed:* a written nonce policy and tests that simulate restore/clone.
- *Decision phase:* Phase 4.

**Q9. Is a per-file key plus a per-chunk key schedule necessary, or is one key with
unique nonces enough?**
Both designs appear in the literature; the trade-off is key-management complexity vs.
nonce-budget safety.
- *Evidence needed:* a format threat analysis and a streaming design review.
- *Decision phase:* Phase 4/5.

**Q10. How should metadata be authenticated without leaking it?**
AAD protects integrity but not confidentiality; encrypting metadata changes the
format and the recipient model.
- *Evidence needed:* a metadata sensitivity analysis against the threat model.
- *Decision phase:* Phase 4.

## C. Passwords and key management

**Q11. What Argon2id parameters are defensible across desktop and mobile?**
RFC 9106 gives recommendations, but the right memory/time trade-off depends on the
lowest supported device and the acceptable unlock latency.
- *Evidence needed:* measured calibration on the minimum supported hardware.
- *Decision phase:* Phase 3.

**Q12. How should password-based encryption resist offline guessing without a
server?**
The literature offers KDF hardness and high-entropy recovery keys, not a way to make
weak passwords strong.
- *Evidence needed:* a product decision on recovery keys and user warnings.
- *Decision phase:* Phase 3/4.

**Q13. What is the key-recovery and backup story?**
Cryptography cannot recover a lost key; the options are recovery keys, secret
sharing, or explicit data loss.
- *Evidence needed:* a product/security decision and a threat-model update.
- *Decision phase:* Phase 6.

**Q14. Which OS key stores are trustworthy enough, and under what threat model?**
DPAPI, Keychain, Secret Service, Keystore, and Keychain differ in isolation and
attacker model.
- *Evidence needed:* platform-specific threat analysis and integration tests.
- *Decision phase:* Phase 6.

## D. Implementation assurance

**Q15. Which Rust crypto crates are acceptable, given their audit status?**
RustCrypto is widely used but audit coverage varies by crate; libcrux and HACL* offer
verified alternatives with different APIs.
- *Evidence needed:* a per-crate review against the dependency policy and a documented
  audit status.
- *Decision phase:* Phase 2.

**Q16. Can constant-time behaviour be validated in Rust, or must the primitives live in
verified C/assembly?**
Compilers and CPUs can reintroduce leakage; Rust has no stable constant-time type.
- *Evidence needed:* a survey of `subtle`, compiler barriers, and verified backends,
  plus timing tests on target hardware.
- *Decision phase:* Phase 2.

**Q17. What is the trusted computing base for a "verified" claim?**
HACL*/EverCrypt/Jasmin rely on F*, a compiler, and the runtime. The scope of any
verification claim must be stated.
- *Evidence needed:* a written assurance case per component.
- *Decision phase:* Phase 2/9.

**Q18. Is formal verification of the format parser worth the cost?**
Parsers are a common bug source; verified parsing is possible but expensive.
- *Evidence needed:* a cost/benefit analysis and a fuzzing baseline.
- *Decision phase:* Phase 4.

## E. Research directions

**Q19. Is there a concrete product need that justifies code-based cryptography?**
Classic McEliece's key size is a poor fit for per-recipient storage; HQC is still
maturing.
- *Evidence needed:* a use case (for example, long-term archive root keys) where the
  size is acceptable.
- *Decision phase:* post-1.0 research.

**Q20. Should AegisCrypt ever use a nonlinear/AO construction?**
Only if zero-knowledge functionality is added; the current product has no such need.
- *Evidence needed:* a product requirement and a dedicated cryptanalysis review.
- *Decision phase:* none planned.

**Q21. How should the project respond to a future break of a deployed primitive?**
The literature describes migration, but not the operational playbook for a file
format with long-lived data.
- *Evidence needed:* a crypto-agility design (algorithm identifiers, versioned
  parameters) and a migration rehearsal.
- *Decision phase:* Phase 4, exercised in Phase 9.

## F. Standards hygiene

**Q22. What errata apply to the standards AegisCrypt will cite?**
This review did not fetch every errata notice (B147).
- *Evidence needed:* a checked errata list per standard, recorded with dates.
- *Decision phase:* before the format is frozen (Phase 4).

**Q23. Which NIST transition dates are final?**
IR 8547 was still draft-era in this review; dates may change.
- *Evidence needed:* the final IR and any superseding guidance.
- *Decision phase:* every gate.

## How to close a question

A question is closed only when:
1. the evidence is cited with a date;
2. the decision is recorded in an ADR or specification;
3. the threat model is updated if the decision changes an assumption;
4. tests or review criteria exist to keep the decision honest.
