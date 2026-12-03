# Release Sign-off

- **Status:** Template and required roles defined. **No sign-off has been given.**
- **Date:** 2026-12-03
- **Related:** [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md),
  [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md),
  [`REMEDIATION_AND_VERIFICATION.md`](REMEDIATION_AND_VERIFICATION.md)

> An empty or partial table means the release is **not approved**. A signature
> block must contain a real identity, role, date, and evidence reference. Do not
> fill this in with placeholders and call it complete.

## 1. Required roles

| Role | Responsibility | Independence requirement |
|---|---|---|
| Lead cryptographer (external) | Confirms construction review coverage and retest of crypto findings | Must not have authored AegisCrypt code or specifications |
| Application security lead (external) | Confirms file engine, FFI, parser, platform, and supply-chain review | Must not have authored the reviewed components |
| Fix verifier (external or separate internal) | Independently verifies each fix | Must not be the fix author |
| Release manager | Confirms blockers, artifacts, SBOM, and reproducibility | Maintainer role, may be internal |
| Security maintainer | Confirms disclosure, vulnerability history, and policy | Maintainer role, may be internal |
| Project owner | Final release authorization and risk acceptance | Maintainer role |

At least two external reviewers are required for original constructions. One
person may not hold both external roles for the same construction unless the
engagement documents why and the conflict is recorded.

## 2. Sign-off conditions

Sign-off may be recorded only when:

- [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md) shows every non-waived blocker
  cleared with evidence;
- [`FINDINGS_REGISTER.md`](FINDINGS_REGISTER.md) shows no open Critical or High and
  no unapproved Medium;
- each fixed external finding has an independent verification entry;
- the release commit, `Cargo.lock` hash, SBOM hash, and artifact hashes are
  recorded and match;
- `cargo-audit`, `cargo-deny`, fuzzing, and dynamic-analysis results are attached;
- reproducible-build evidence from two independent environments is attached; and
- the release notes state the true audit and certification status.

## 3. Signature table

| Role | Name | Organization | Independence statement | Date | Evidence reference | Decision |
|---|---|---|---|---|---|---|
| Lead cryptographer (external) | — | — | — | — | — | **Not signed** |
| Application security lead (external) | — | — | — | — | — | **Not signed** |
| Fix verifier | — | — | — | — | — | **Not signed** |
| Release manager | — | — | — | — | — | **Not signed** |
| Security maintainer | — | — | — | — | — | **Not signed** |
| Project owner | — | — | — | — | — | **Not signed** |

## 4. Release record

| Field | Value |
|---|---|
| Version | Not assigned |
| Commit | Not frozen |
| `Cargo.lock` SHA-256 | Not recorded |
| SBOM SHA-256 | Not recorded |
| Artifact hashes | Not recorded |
| Audit report hash | None — no audit |
| Certification | None claimed |
| Decision | **No release approved** |
| Date | — |

## 5. Attestation text (to be completed only when true)

```text
We have reviewed the evidence referenced above. To the best of our knowledge:

- the independent reviews described were performed by the named parties;
- every external finding is recorded and its fix independently verified;
- no Critical or High finding remains open;
- the artifacts correspond to the recorded source and lockfile;
- the release notes state the true audit and certification status; and
- this sign-off is not a certification.

We approve / do not approve release <version> at commit <hash>.
```

## 6. Current state

No role has signed. No release is approved. The project remains **unreleased,
unaudited, and not production-ready**.
