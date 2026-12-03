# Release Blockers

- **Status:** In force. **Every blocker below is currently unsatisfied.** No release
  may be described as production-ready.
- **Date:** 2026-12-03
- **Related:** [`SIGNOFF.md`](SIGNOFF.md),
  [`REMEDIATION_AND_VERIFICATION.md`](REMEDIATION_AND_VERIFICATION.md),
  [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md),
  [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md)

> A blocker is cleared only by recorded evidence plus the sign-off required in
> [`SIGNOFF.md`](SIGNOFF.md). Passing internal tests does not clear a blocker.
> Removing a line from this file without evidence is a process violation.

## 1. Blocker table

| ID | Blocker | State | Evidence required to clear |
|---|---|---|---|
| RB-01 | Independent cryptographic review of every original construction (hybrid combiner, managed AEAD context/nonces, v1 format, key envelopes, Noise profile) has not been performed | **Open** | Signed reviewer report covering [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) §2–4 |
| RB-02 | Independent application-security review of the file engine, C ABI, parsers, and platform key paths has not been performed | **Open** | Signed reviewer report; FFI/parser findings tracked |
| RB-03 | No external audit finding has been remediated and independently verified, because none exists | **Open** | [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md) shows every external finding closed with independent verification |
| RB-04 | Critical findings open | **None known — cannot be confirmed until RB-01/RB-02 occur** | Register shows zero open Critical |
| RB-05 | High findings open | **None known — cannot be confirmed until RB-01/RB-02 occur** | Register shows zero open High, or approved mitigation |
| RB-06 | Medium findings open or risk-accepted without approval | **None known — cannot be confirmed until RB-01/RB-02 occur** | Register shows zero open Medium, or signed risk acceptance |
| RB-07 | No completed coverage-guided fuzzing campaign | **Open** | Campaign records per [`FUZZING_RESULTS.md`](FUZZING_RESULTS.md) §5 |
| RB-08 | No dynamic memory-safety run (Miri/ASan/TSan) | **Open** | Tool versions, targets, commands, results recorded |
| RB-09 | `cargo-audit` and `cargo-deny` have not passed on the release commit | **Open** | Advisory DB timestamp + clean result, or documented exceptions with expiry |
| RB-10 | Reproducible build is same-host only; no independent reproduction or signed provenance | **Open** | Two independent builds agree; artifact signed; hash published |
| RB-11 | Hybrid X25519 + ML-KEM-768 combiner remains an unreviewed AegisCrypt construction | **Open** | RB-01 specifically covers and clears it |
| RB-12 | Counter-nonce nonce-reuse protection depends on an unspecified, rollback-resistant store | **Open** | Design review plus a concrete reservation design, or the feature is disabled in the production profile |
| RB-13 | ML-DSA provider is pre-1.0, optional, and has no external KAT in this workspace | **Open** | Either independently reviewed with external KATs, or removed from all production feature sets |
| RB-14 | Messaging handshake has no post-quantum component | **Open** | Documented as accepted product limitation with sign-off, or a reviewed PQ handshake is added; must not be silently claimed PQ |
| RB-15 | SLH-DSA has no provider and no fallback | **Open** | Implement and review, or explicitly document as unavailable in the release notes |
| RB-16 | Platform key stores other than Windows DPAPI are untested at runtime on this host | **Open** | Per-platform runtime test evidence or documented unsupported status |
| RB-17 | Language SDK wrappers (Kotlin, Swift, C++, Python, .NET) are source drafts with no built artifacts | **Open** | Built, tested artifacts per platform, or documented unsupported status |
| RB-18 | No experimental or research construction may enter a production profile because internal tests passed | **Permanent rule** | Cannot be waived by testing; requires independent review and explicit promotion decision |
| RB-19 | No certification (FIPS, Common Criteria, ISO) exists | **Open** | Actual certificate, or release notes state none is claimed |
| RB-20 | Documentation must not claim audit, approval, or production readiness that does not exist | **Permanent rule** | Verified by doc checks and sign-off |

## 2. Release decision rule

A release candidate may proceed only when:

1. RB-01 and RB-02 are cleared with signed reports;
2. RB-03 through RB-06 show no unresolved Critical/High and no unapproved Medium;
3. RB-07 through RB-10 are cleared with recorded evidence;
4. every remaining blocker is either cleared or carries an approved, time-bounded
   risk acceptance signed by the roles in [`SIGNOFF.md`](SIGNOFF.md);
5. permanent rules RB-18 and RB-20 are satisfied; and
6. [`SIGNOFF.md`](SIGNOFF.md) is complete.

If any condition is unmet, the correct status is **unreleased, unaudited, not
production-ready**.

## 3. Current overall state

| Question | Answer |
|---|---|
| May this be released as production-ready today? | **No** |
| Has any blocker been waived? | **No** |
| Has an independent audit occurred? | **No** |
| Is any certification claimed? | **No** |
| Are experimental algorithms enabled in production? | **No** |
| Is it safe to protect real data with this build? | **No** |

## 4. Waiver template

```markdown
### Waiver for RB-NN

- **Finding/blocker:**
- **Release and commit:**
- **Justification:**
- **Residual risk and compensating controls:**
- **Owner:**
- **Expiry date:**
- **Approvals:** <roles from SIGNOFF.md>
- **Independent concurrence (required for High):**
```

Critical blockers and RB-18/RB-20 cannot be waived.
