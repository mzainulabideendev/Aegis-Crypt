# Recommendations

- **Date:** 2026-12-01
- **Status:** proposed. Nothing here is approved until it is recorded in an ADR and,
  where relevant, a specification.
- **Basis:** [`REPORT.md`](REPORT.md), [`BIBLIOGRAPHY.md`](BIBLIOGRAPHY.md), and the
  Phase 0 documents in [`../../specifications/`](../../specifications/).

Priority: **P0** = before any primitive code; **P1** = before the format is frozen;
**P2** = before audit/release; **P3** = research / post-1.0.

## P0 — Foundations

### R1. Do not design or implement an original cipher or mode

**Evidence:** the entire reviewed literature; ADR-0003.
**Action:** production code may only wrap standardized primitives from reviewed
libraries. Research constructions stay in `research/` and cannot be imported.
**Risk if ignored:** unanalyzed constructions fail in ways no review will catch.
**Phase:** 2 onward. **Owner:** crypto lead.

### R2. Approve exactly two AEAD families for v1

**Evidence:** FIPS 197 / SP 800-38D (B01, B05); RFC 8439 (B31); B46–B48.
**Action:** AES-256-GCM where hardware AES exists; XChaCha20-Poly1305 otherwise.
One internal AEAD interface with mandatory tag verification before release.
**Risk if ignored:** algorithm sprawl multiplies implementation and test surface.
**Phase:** 2. **Owner:** primitives.

### R3. Make constant-time behaviour and zeroization requirements

**Evidence:** B127–B134, B146.
**Action:** forbid secret-dependent branches and indexing in review; use `subtle` for
comparison; use `zeroize` with compiler barriers; prefer hardware AES or vetted
constant-time implementations; add timing tests on target hardware.
**Risk if ignored:** key recovery from timing or memory leakage.
**Phase:** 2. **Owner:** primitives + security review.

### R4. Use HKDF with an explicit, versioned key schedule

**Evidence:** RFC 5869 (B29), B65, SP 800-56C (B07).
**Action:** one key schedule, labelled inputs, transcript binding, no ad-hoc keyed
hashing.
**Risk if ignored:** cross-purpose key reuse and protocol confusion.
**Phase:** 3. **Owner:** KDF.

### R5. Use Argon2id for passwords, with a calibration procedure

**Evidence:** RFC 9106 (B36), B66.
**Action:** versioned parameters stored in authenticated metadata; documented minimum
hardware and unlock-latency budget; no PBKDF2 except compatibility.
**Risk if ignored:** weak offline-guessing resistance or denial of service on low-end
devices.
**Phase:** 3. **Owner:** KDF.

## P1 — Format and hybrid establishment

### R6. Adopt hybrid X25519 + ML-KEM-768 with a specified combiner

**Evidence:** FIPS 203 (B19), SP 800-227 (B15), X-Wing (B115, B116), RFC 9954 (B41),
KEM combiners (B113, B114).
**Action:** adopt a published combiner (X-Wing where it fits), bind both ciphertexts
and the full transcript, derive keys through HKDF, and write the security argument.
**Risk if ignored:** a home-made concatenation can lose the security of a component.
**Phase:** 3. **Owner:** KEM.

### R7. Address key commitment explicitly

**Evidence:** B59 (key-commitment failures).
**Action:** decide per flow whether a commitment tag, a committed AEAD, or a
protocol-level binding is required; test the decision.
**Risk if ignored:** ciphertext substitution and partitioning attacks in multi-key or
password flows.
**Phase:** 4. **Owner:** format.

### R8. Write a nonce and key-invocation policy

**Evidence:** B05, B48, B59.
**Action:** per-key nonce construction, invocation limits, device/restore/clone rules,
and tests that simulate state rollback.
**Risk if ignored:** nonce reuse, which is catastrophic for GCM and ChaCha20-Poly1305.
**Phase:** 4. **Owner:** format.

### R9. Authenticate all metadata and bind the transcript

**Evidence:** B46, B47, B82, B84, B85.
**Action:** version, algorithm IDs, parameters, recipient records, and chunk indices
are authenticated; errors are indistinguishable.
**Risk if ignored:** downgrade, reordering, and cross-protocol attacks.
**Phase:** 4/5. **Owner:** format/protocol.

### R10. Freeze the format only after errata and standards are re-checked

**Evidence:** B147, B17.
**Action:** record a dated errata check for every cited standard before v1 freeze.
**Risk if ignored:** implementing a superseded detail.
**Phase:** 4. **Owner:** maintainers.

## P2 — Assurance and release

### R11. Prefer verified or well-reviewed implementations and state the claim scope

**Evidence:** HACL*/EverCrypt (B119, B120), Jasmin (B121), Vale (B125).
**Action:** per-component assurance case; do not write "verified" without naming the
property, tool, and trusted computing base.
**Risk if ignored:** overclaiming assurance.
**Phase:** 2/9. **Owner:** security review.

### R12. Fuzz parsers and negative paths, not just happy paths

**Evidence:** B80, B81 and the general parser-bug record.
**Action:** fuzz the container parser, recipient records, and decapsulation; assert
constant failure behaviour.
**Risk if ignored:** crashes and oracles in the most exposed code.
**Phase:** 4/5. **Owner:** QA.

### R13. Plan crypto agility and a migration rehearsal

**Evidence:** B17, B24, B137.
**Action:** algorithm identifiers and parameter versions in the format; a documented
migration path; a rehearsal that swaps a KEM without breaking old data.
**Risk if ignored:** a future primitive break becomes a data-loss event.
**Phase:** 4, exercised in 9. **Owner:** architecture.

### R14. Keep the audit gate and do not ship before it

**Evidence:** ADR-0007; Phase 0 policy.
**Action:** independent audit of format, KEM combiner, and FFI before any production
claim.
**Risk if ignored:** unknown critical defects in shipped code.
**Phase:** 9. **Owner:** maintainers.

## P3 — Research

### R15. Keep code-based cryptography as a research diversification

**Evidence:** Classic McEliece (B101), HQC (B102, B103), structural attacks (B99,
B100).
**Action:** monitor HQC standardization; evaluate Classic McEliece only for a niche
where large keys are acceptable.
**Risk if ignored:** opportunity cost, not a security failure.
**Phase:** post-1.0. **Owner:** research.

### R16. Use SLH-DSA for conservative signing where size is acceptable

**Evidence:** FIPS 205 (B21), SP 800-208 (B14), SPHINCS+ (B108).
**Action:** consider for release/firmware signing; avoid stateful LMS/XMSS unless key
state can be guaranteed.
**Risk if ignored:** none immediate; ML-DSA remains the general choice.
**Phase:** 6/9. **Owner:** release engineering.

### R17. Do not use Poseidon/MiMC in the product

**Evidence:** B109–B112.
**Action:** no AO construction in the file path; revisit only with a zero-knowledge
requirement and a dedicated review.
**Risk if ignored:** immature security margin in a critical path.
**Phase:** none planned. **Owner:** architecture.

## Explicit non-recommendations

- **Do not** use SHA-1, MD5, raw RSA, raw ECDH, ECB, CBC without a MAC, or a
  hand-rolled KDF.
- **Do not** claim FIPS 140-3, Common Criteria, or any certification that has not been
  obtained.
- **Do not** describe the design as impossible to break or as suitable for
  life-critical use.
- **Do not** add a backdoor, key escrow, or lawful-intercept mechanism.
- **Do not** treat this review as an audit.

## Suggested order of work

1. R1–R3 (primitives boundary and constant-time rules) — Phase 2.
2. R4–R6 (key schedule, passwords, hybrid KEM) — Phase 3.
3. R7–R10 (format binding, commitment, nonces, errata) — Phase 4.
4. R11–R14 (assurance, fuzzing, agility, audit) — Phase 4–9.
5. R15–R17 (research) — post-1.0.
