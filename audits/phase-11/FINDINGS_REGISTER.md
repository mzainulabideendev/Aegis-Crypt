# Findings Register

- **Status:** Tracking register. Contains internal pre-audit findings and internal
  Phase 10 validation findings only. **No external audit finding exists.**
- **Date opened:** 2026-12-03
- **Related:** [`REMEDIATION_AND_VERIFICATION.md`](REMEDIATION_AND_VERIFICATION.md),
  [`VULNERABILITY_HISTORY.md`](VULNERABILITY_HISTORY.md),
  [`../../docs/PHASE_10_VULNERABILITY_REGISTER.md`](../../docs/PHASE_10_VULNERABILITY_REGISTER.md),
  [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md)

> There are no `AUD-*` entries because no independent reviewer has reported
> anything. Do not pre-create audit findings, severities, or verdicts. When a real
> report arrives, add it here with the reviewer's evidence and leave the closure
> state `Open` until an independent verifier signs off.

## 1. Severity summary

| Severity | Open | Fixed | Risk accepted | Total |
|---|---:|---:|---:|---:|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 1 (retest pending) | 6 | 0 | 7 |
| Informational | 5 | 0 | 0 | 5 |
| **External audit findings** | **0** | **0** | **0** | **0** |

## 2. Pre-audit findings (Phase 11 preparation)

These are documentation and packaging defects found while assembling the audit
package. They are not cryptographic findings and were not found by a reviewer.

### PRE-11-001 — Architecture doc contradicted the implemented C ABI and format

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; rechecked by author** |
| Component | `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md` |
| Class | Documentation accuracy |

**Description.** The document stated `aegis-ffi` was "Not implemented" and that
container format v1 was "Requirements only; not specified byte-for-byte", which
contradicted the implemented FFI crate and the v1 format specification.

**Evidence.** Table rows at the end of the architecture document; implemented
crates `aegis-ffi` and `specifications/AEGISCRYPT_FILE_FORMAT_V1.md`.

**Remediation.** Updated the table to describe the implementation draft and its
unaudited status.

**Retest.** `python scripts/ci/check_docs.py` passes; manual re-read confirms the
text no longer claims the crates are unimplemented. Independent verification
pending.

### PRE-11-002 — Roadmap said the C ABI was not implemented

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; rechecked by author** |
| Component | `docs/ROADMAP.md` |
| Class | Documentation accuracy |

**Description.** The key-management milestone text said the C ABI "is not part of
this requested milestone and is not implemented", contradicting the Phase 8 FFI
draft.

**Evidence.** Roadmap text versus `crates/aegis-ffi`.

**Remediation.** Corrected the roadmap to state the C ABI is an implementation
draft and not production-ready.

**Retest.** Manual re-read; doc checks pass. Independent verification pending.

### PRE-11-003 — No dependency inventory or SBOM existed

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; artifacts generated and `--check` passes** |
| Component | `audits/phase-11/DEPENDENCY_INVENTORY.md`, `audits/phase-11/sbom/aegis.cdx.json` |
| Class | Supply-chain assurance gap |

**Description.** Reviewers had no machine-readable dependency inventory or SBOM.

**Remediation.** Added `scripts/audit/generate_sbom.py` and generated artifacts
from `cargo metadata --locked --all-features` plus `Cargo.lock`.

**Retest.** `python scripts/audit/generate_sbom.py --check` reports the artifacts
are up to date. Independent verification pending.

### PRE-11-004 — No consolidated release-blocker or sign-off artifact

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; added** |
| Component | `audits/phase-11/RELEASE_BLOCKERS.md`, `audits/phase-11/SIGNOFF.md` |
| Class | Process gap |

**Description.** Release criteria and required sign-off roles were scattered or
implicit.

**Remediation.** Added explicit blocker and sign-off documents.

**Retest.** Documents exist and are linked from the package index. Independent
verification pending.

### PRE-11-005 — Test-vector manifest lacked an authoritative inventory

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; inventory added** |
| Component | `audits/phase-11/TEST_VECTORS.md` |
| Class | Documentation gap |

**Description.** Vector files existed but had no hashes, provenance, or coverage
gaps recorded for a reviewer.

**Remediation.** Added a hashed inventory, reproduction commands, and an explicit
gap list.

**Retest.** Hashes were computed from the committed files and recorded. Independent
verification pending.

### PRE-11-006 — Stale documentation in the architecture table

| Field | Value |
|---|---|
| Severity | Low |
| Status | **Fixed; rechecked by author** |
| Component | `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md` |
| Class | Documentation accuracy |

**Description.** Follow-up to PRE-11-001: the surrounding text still described
format v1 as requirements-only.

**Remediation.** Reworded to point at the implemented v1 draft and its unreviewed
status.

**Retest.** Doc checks pass; manual re-read. Independent verification pending.

## 3. Internal Phase 10 findings (carried forward)

Full detail, evidence, and original remediation text are in
[`../../docs/PHASE_10_VULNERABILITY_REGISTER.md`](../../docs/PHASE_10_VULNERABILITY_REGISTER.md).
This register tracks their **verification** state, which is the part Phase 11 must
not overstate.

| ID | Summary | Severity | Fix | Independent verification |
|---|---|---|---|---|
| AC-10-001 | `aegis-kem` lacked `#![forbid(unsafe_code)]` | Low | Added | **Not independently verified** |
| AC-10-002 | `aead_open` fuzz target used a non-public API | Low | Rewritten; `key_recovery` added | **Fuzz build retest pending** |
| AC-10-003 | Timing coverage limited to one algorithm/host | Informational | None yet | Open — no constant-time claim |
| AC-10-004 | No coverage-guided fuzzing campaign | Informational | CI smoke job added | Open — no campaign result |
| AC-10-005 | No dynamic memory-safety tooling run | Informational | None yet | Open — tools unavailable |
| AC-10-006 | No local advisory/license scan | Informational | CI jobs configured | Open — no local result |
| AC-10-007 | No independent crypto/protocol review | Informational | This package | Open — review not performed |

## 4. External audit findings

**None.** No reviewer has been engaged, no report has been received, and no
external finding ID exists. This section must stay empty until a real report is
received through the process in
[`REMEDIATION_AND_VERIFICATION.md`](REMEDIATION_AND_VERIFICATION.md).

## 5. Entry template

```markdown
### AUD-YYYY-NNN — <title>

| Field | Value |
|---|---|
| Severity | Critical / High / Medium / Low / Informational |
| CVSS | CVSS:3.1/... |
| Status | Open / Fixed / Mitigated / Risk accepted / False positive / Out of scope |
| Component | |
| Commit | |
| Source | <reviewer / report hash / date> |
| Class | |

**Description.**

**Preconditions and impact.**

**Evidence.** <commands, PoC, logs>

**Remediation and regression test.**

**Fix commit.**

**Independent verification.** <verifier, role, independence statement, date,
method, commands, output>

**Retest result.** <Verified fixed / Partially fixed / Fix not effective /
Cannot verify>

**Closure approval.**
```

## 6. Rules

- Never close a finding on author self-assessment alone.
- Never downgrade severity without a written rationale tied to the threat model.
- Never delete a finding; mark it false positive or out of scope with a reason.
- Reopen a finding if a later change invalidates the fix.
- Critical findings cannot be risk-accepted for production.
