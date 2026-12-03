# Audit Engagement Package

- **Status:** Ready to send; **no engagement has started**.
- **Related:** [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md),
  [`REVIEW_REQUEST.md`](REVIEW_REQUEST.md),
  [`REQUEST_LOG.md`](REQUEST_LOG.md),
  [`SIGNOFF.md`](SIGNOFF.md)

> This is a procurement and logistics document, not an audit report. It creates no
> engagement, warranty, certification, or claim of security.

## 1. Engagement objective

Obtain an independent review of the AegisCrypt workspace by qualified
cryptographers and application security auditors, sufficient to identify and
remediate security defects before any release decision.

The engagement has two workstreams that may be awarded together or separately:

1. **Cryptographic review** of the original constructions listed in
   [`REVIEW_REQUEST.md`](REVIEW_REQUEST.md) and defined in
   [`AUDIT_SCOPE.md`](AUDIT_SCOPE.md).
2. **Application security review** of the file engine, C ABI, key-management
   platform paths, parsers, build, and supply chain.

## 2. Required qualifications

The lead cryptographer should have:

- peer-reviewed publications or equivalent applied experience in AEAD, KEMs,
  hybrid combiners, key derivation, and protocol analysis;
- prior independent reviews of production cryptographic libraries or formats;
- demonstrated experience with Rust cryptographic code and constant-time
  analysis; and
- no authorship relationship with AegisCrypt.

The application security lead should have:

- experience reviewing memory-safe and FFI boundaries, file parsers, and
  key-storage integrations;
- experience with Rust, C ABI, and at least one of Windows DPAPI, Apple Keychain,
  Linux Secret Service, or Android Keystore; and
- a documented methodology for severity assignment and reproducible findings.

The engagement should include at least two reviewers for any original
construction, per
[`PRODUCTION_VS_EXPERIMENTAL.md`](../../specifications/PRODUCTION_VS_EXPERIMENTAL.md)
§5.

## 3. Independence and conflicts

- Reviewers must disclose financial, employment, authorship, and personal
  conflicts.
- A reviewer who contributed code, specifications, or test vectors to this
  workspace is not independent for those items.
- The author of a fix cannot be the sole verifier of that fix.
- The engagement must permit the reviewers to publish a summary or attestation
  letter after coordinated disclosure.

## 4. Access and materials

Provide read access to:

- the tagged review commit and its `Cargo.lock`;
- the Phase 11 package and all canonical specifications;
- the test suites, vectors, fuzz harnesses, and CI configuration;
- the generated SBOM and dependency inventory; and
- a build environment matching the declared toolchain.

Do **not** provide real user keys, production data, or third-party secrets.
Reviewers should generate their own test keys.

## 5. Build and environment baseline

| Item | Value |
|---|---|
| Default MSRV | Rust 1.75 |
| Preparation toolchain | `rustc 1.100.1`, `cargo 1.100.1` |
| Preparation host | Windows 10.0.26300, x86_64-pc-windows-gnu |
| Default feature set | no `ml-dsa-provider` |
| Optional feature under review | `ml-dsa-provider` (Rust 1.87+), **not production-approved** |
| Lockfile | committed; builds must use `--locked` |
| Unsupported research tree | `research/` — out of production scope |

Reviewers may use Linux, macOS, Windows, or a container, but must state the exact
toolchain, target, and features used.

## 6. Rules of engagement

- Test only repository code and locally generated data.
- Do not run denial-of-service tests against shared infrastructure.
- Do not exfiltrate secrets or personal data.
- Use the private reporting channel in [`../../SECURITY.md`](../../SECURITY.md) for
  vulnerabilities; do not open a public issue.
- Coordinate disclosure and fix verification before publication.
- Preserve evidence and note when a tool could not run.
- Do not describe internal test passes as an audit result.

## 7. Deliverables and acceptance

The engagement is complete only when:

1. a written report covers every in-scope component and review question;
2. every finding has a stable ID, severity, evidence, impact, and remediation;
3. coverage, methods, tools, and limitations are stated;
4. fixes are retested by the reviewer or another independent verifier;
5. the retest states whether each finding is resolved, mitigated, or accepted;
6. the report clearly separates confirmed findings from speculative concerns; and
7. the report does not claim certification.

Acceptance is a maintainer decision recorded in
[`SIGNOFF.md`](SIGNOFF.md). Payment terms, dates, and legal terms are intentionally
not fabricated here; they must be agreed in a separate contract.

## 8. Current engagement state

| Step | State |
|---|---|
| Package prepared | Yes |
| Reviewer shortlist | Not recorded |
| Request sent | **No** |
| Conflict disclosures received | **None** |
| Contract signed | **No** |
| Review started | **No** |
| Report received | **No** |
| Findings remediated | **None from an external reviewer** |
| Retest complete | **No** |

The authoritative log is [`REQUEST_LOG.md`](REQUEST_LOG.md). If this table and the
log disagree, the log wins and must be corrected.
