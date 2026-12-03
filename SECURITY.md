# Security Policy

AegisCrypt is an early-stage cryptographic project. It is **not production-ready**
and has **not been audited**. This policy explains how to report problems, what is
in scope, and what you can realistically expect.

## Supported versions

| Version | Supported | Notes |
|---|---|---|
| `main` (pre-release) | Best effort | Development branch; no stability or security guarantee |
| `1.0.0-rc.1` | **Not published** | Local release-preparation version only; no artifacts or packages exist |
| Any published release | **None** | No release has passed the gates in `release/RELEASE_GATES.md` |

There is no production-supported version. Security fixes are applied to `main`
until a release process exists.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security problems.**

Use GitHub's private vulnerability reporting:

1. Go to <https://github.com/mzainulabideendev/Aegis-Crypt/security/advisories/new>.
2. Describe the issue, the affected component, and the impact you believe it has.
3. Include a minimal reproduction (commands, inputs, container files) if possible.
4. State whether you intend to publish, and your preferred credit name.

A dedicated security mailbox is not yet operational. Until one exists, GitHub
Security Advisories are the only supported private channel. Do not send secrets or
private keys; a reproduction with freshly generated test keys is sufficient.

### What to include

- Affected version or commit hash
- Component (`crates/...`, a format version, an SDK, an application)
- Threat-model assumptions that the issue breaks
- Reproduction steps or a proof of concept
- Impact: confidentiality, integrity, availability, key material, downgrade,
  denial of service, or supply chain
- Any suggested fix or mitigation

### What not to do

- Do not test against systems or data you do not own or have permission to test.
- Do not exfiltrate, modify, or retain other people's data.
- Do not run denial-of-service tests against shared or third-party infrastructure.
- Do not use social engineering, phishing, or physical intrusion.
- Do not publish details before a fix or an agreed disclosure date.

## Our process

| Stage | Target |
|---|---|
| Acknowledgement of report | Within 3 business days |
| Initial triage and severity assessment | Within 7 business days |
| Status update | At least every 14 days while open |
| Fix or documented mitigation | Target 90 days, sooner for critical issues |
| Coordinated disclosure | By agreement, typically after a fix is available |

These are targets, not guarantees. This is a volunteer-driven project; delays are
possible, and we will say so rather than silently miss a date.

Severity is assessed with CVSS v3.1 as a starting point, adjusted for the threat
model. A finding that requires an already-compromised endpoint, or that depends on
an assumption the threat model explicitly excludes, may be closed as
out-of-scope — with an explanation.

## Scope

### In scope

- Cryptographic misuse in `crates/` (nonce reuse, key reuse, missing
  authentication, weak parameters, incorrect constant-time handling)
- Container format flaws: downgrade, truncation, chunk reordering, cross-protocol
  reuse, unauthenticated metadata, key-commitment failures
- Secret leakage through logs, errors, panics, core dumps, or `Debug` output
- Memory-safety issues in Rust or in the C ABI (`aegis-ffi`)
- Key-management and OS storage integration flaws
- Supply-chain issues in dependencies actually used by the project
- Vulnerabilities in SDKs and applications built from this repository, once they
  exist
- CI or release-process weaknesses that could let unreviewed code ship

### Out of scope

- Attacks that require a compromised OS, kernel, hypervisor, or firmware
- Keyloggers, screen capture, or physical access to an unlocked device
- A user voluntarily disclosing keys or plaintext
- Weak user passwords (we mitigate with Argon2id; we cannot make them strong)
- Denial of service through resource exhaustion with no security boundary crossed
- Theoretical weaknesses in standard primitives without a practical attack path
- Issues that exist only in `research/` code, which is explicitly unsupported —
  unless the issue also affects production code
- "The algorithm is new/unknown" — novelty is not itself a vulnerability, but it
  is also not an assurance; see `specifications/PRODUCTION_VS_EXPERIMENTAL.md`

## Safe harbor

We will not pursue legal action against researchers who:

- act in good faith and follow this policy,
- test only their own systems or data,
- avoid privacy violations and service disruption,
- report findings privately and allow reasonable time to fix them.

This is a statement of intent, not a legal contract or indemnity.

## Bug bounty

There is no bug bounty program and no payment is offered. We will credit
reporters who wish to be credited, once a fix or advisory is published.

## Cryptography-specific guidance

- Independent review is required before any new construction is used for real
  data. See `specifications/PRODUCTION_VS_EXPERIMENTAL.md`.
- Reports about original research constructions should state the threat model and
  the assumptions under which the attack applies.
- If you believe a dependency is compromised, report it privately first so users
  are not exposed while an update is prepared.
- Do not include live production keys, tokens, or personal data in a report.

## Security expectations for users

- Do not use AegisCrypt to protect data you cannot afford to lose.
- Keep offline backups; encryption does not replace backups.
- Assume that a lost key or password means lost data. Recovery features, when
  implemented, will be documented explicitly and are not a guarantee.
- Keep your operating system and dependencies patched.
- Use full-disk encryption and a locked screen; file encryption does not protect
  an unlocked, compromised machine.

## Related documents

- [`specifications/THREAT_MODEL.md`](specifications/THREAT_MODEL.md)
- [`specifications/SECURITY_OBJECTIVES.md`](specifications/SECURITY_OBJECTIVES.md)
- [`docs/SECURE_DEVELOPMENT_POLICY.md`](docs/SECURE_DEVELOPMENT_POLICY.md)
- [`docs/DEPENDENCY_POLICY.md`](docs/DEPENDENCY_POLICY.md)
