# Phase 11 — Independent Audit Preparation Package

- **Status:** Preparation package complete for the current workspace snapshot;
  **no independent auditor has been engaged and no audit has occurred**.
- **Date:** 2026-12-03
- **Purpose:** give qualified cryptographers and application security auditors a
  self-contained, accurate, reproducible basis for review, and give maintainers a
  traceable path from findings to independently verified remediation.
- **Top-level report:** [`../../docs/PHASE_11_AUDIT_PREPARATION_REPORT.md`](../../docs/PHASE_11_AUDIT_PREPARATION_REPORT.md)

> **No audit result, certification, or approval is claimed anywhere in this
> package.** The workspace is unreleased and unaudited. Nothing here is evidence
> that AegisCrypt is secure or ready to protect real data. The presence of an
> audit package is not an audit.

## 1. Package contents

| Artifact | File | Purpose |
|---|---|---|
| Scope | [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) | Components, boundaries, review questions, and exclusions |
| Engagement | [`ENGAGEMENT_PACKAGE.md`](ENGAGEMENT_PACKAGE.md) | Qualifications, access, logistics, rules of engagement |
| Review request | [`REVIEW_REQUEST.md`](REVIEW_REQUEST.md) | Formal request text for original constructions |
| Request log | [`REQUEST_LOG.md`](REQUEST_LOG.md) | Honest record of whether a request was sent or answered |
| Cryptographic package | [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md) | Algorithms, constructions, parameters, and canonical specs |
| Protocol documentation | [`PROTOCOL_DOCUMENTATION.md`](PROTOCOL_DOCUMENTATION.md) | Noise profile, state machine, framing, and audit focus |
| Security assumptions | [`SECURITY_ASSUMPTIONS.md`](SECURITY_ASSUMPTIONS.md) | Consolidated assumptions and failure consequences |
| Key management | [`KEY_MANAGEMENT_DOCUMENTATION.md`](KEY_MANAGEMENT_DOCUMENTATION.md) | Lifecycle, envelopes, protection, recovery, and audit focus |
| File format | [`FILE_FORMAT_SPECIFICATION.md`](FILE_FORMAT_SPECIFICATION.md) | v1 layout index, invariants, vectors, and audit focus |
| Test vectors | [`TEST_VECTORS.md`](TEST_VECTORS.md) | Inventory, provenance, reproduction, and gaps |
| Reproducible builds | [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md) | Commands, provenance, current verification status |
| Dependency inventory | [`DEPENDENCY_INVENTORY.md`](DEPENDENCY_INVENTORY.md) | Generated 205-package inventory with lockfile hashes |
| SBOM | [`SBOM.md`](SBOM.md) | CycloneDX 1.5 artifact and regeneration |
| Generated SBOM | [`sbom/aegis.cdx.json`](sbom/aegis.cdx.json) | Machine-readable component and dependency graph |
| Fuzzing results | [`FUZZING_RESULTS.md`](FUZZING_RESULTS.md) | Harnesses, campaign status, and reporting template |
| Vulnerability history | [`VULNERABILITY_HISTORY.md`](VULNERABILITY_HISTORY.md) | Known findings and remediation history |
| Known limitations | [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) | Consolidated product and assurance limits |
| Findings register | [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md) | Audit and pre-audit findings, remediation, verification |
| Remediation process | [`REMEDIATION_AND_VERIFICATION.md`](REMEDIATION_AND_VERIFICATION.md) | Fix, independent verification, and closure rules |
| Release blockers | [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md) | Explicit blockers and current status |
| Sign-off | [`SIGNOFF.md`](SIGNOFF.md) | Required roles, evidence, and signature table |

Canonical specifications remain in `specifications/`; this package indexes them
and adds audit-specific analysis. Where a package document and a canonical
specification disagree, the canonical specification is authoritative and the
disagreement must be recorded as a finding.

## 2. Current honest status

| Item | Status |
|---|---|
| Independent cryptographic review | **Not requested of an external reviewer; not performed** |
| Independent application security review | **Not requested of an external reviewer; not performed** |
| External audit findings received | **None** |
| Audit findings remediated and independently verified | **None — no external findings exist yet** |
| Fuzzing campaign completed | **No local campaign; CI harness exists** |
| Dynamic memory-safety run (Miri/ASan) | **Not run on the preparation host** |
| Dependency advisory scan | **Not run on the preparation host; configured in CI** |
| SBOM / dependency inventory | **Generated from the locked graph** |
| Reproducible-build verification | **Procedure defined; byte-for-byte verification not completed** |
| Production release | **Blocked** |
| Certification (FIPS, Common Criteria, ISO) | **None; not claimed** |
| Experimental algorithms enabled in production | **No** |

## 3. How to use this package

1. Read [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md) and confirm the commit and components.
2. Read the canonical specifications linked from
   [`CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md`](CRYPTOGRAPHIC_SPECIFICATION_PACKAGE.md).
3. Re-run the evidence commands in [`TEST_VECTORS.md`](TEST_VECTORS.md) and
   [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md).
4. Verify the dependency set with
   [`sbom/aegis.cdx.json`](sbom/aegis.cdx.json) and the lockfile.
5. Record every finding in [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md); do not
   close a finding without independent verification.
6. Check [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md) and
   [`SIGNOFF.md`](SIGNOFF.md) before any release decision.

## 4. Non-negotiable honesty rules

- Do not write an audit result, certificate, or reviewer opinion that does not
  exist.
- Do not describe internal test passes as cryptanalysis or audit evidence.
- Do not enable an experimental algorithm or research construction in a production
  profile because internal tests passed.
- Do not mark a finding fixed because the author believes it is fixed; require
  independent verification.
- Do not remove a release blocker without recorded evidence and sign-off.
