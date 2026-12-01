# License Decision

**Status:** Accepted (recorded 2026-12-01, Phase 0)
**Decision:** Dual-license the project under **MIT OR Apache-2.0**, at the user's
option.
**ADRs:** [`ADR-0002`](adr/ADR-0002-dual-license.md)
**License texts:** [`LICENSE-MIT`](../LICENSE-MIT), [`LICENSE-APACHE`](../LICENSE-APACHE)

## What was chosen

Every first-party source file, crate, specification, and document in this
repository is offered under either the MIT License or the Apache License 2.0. The
`Cargo.toml` workspace and all crate manifests declare `license = "MIT OR
Apache-2.0"`.

## Why this choice

- **Maximum compatibility for an ecosystem project.** MIT is simple and accepted
  almost everywhere; Apache-2.0 adds an express patent grant, which matters for
  cryptography and for corporate adopters.
- **The Rust ecosystem norm.** Dual MIT/Apache-2.0 is the dominant convention for
  Rust crates, which reduces friction with dependencies and downstream users.
- **Patent safety without locking out GPL users.** A purely Apache-2.0 project is
  incompatible with some downstream licenses; offering MIT as an alternative
  avoids that.
- **No copyleft obligation for applications.** AegisCrypt wants broad adoption in
  proprietary and open-source applications alike.

## Terms and obligations

- Both licenses require retaining copyright and license notices in redistributed
  source and, for Apache-2.0, in relevant distributions.
- Apache-2.0 grants a patent license and terminates it for patent litigants.
- Both licenses disclaim warranty and limit liability.
- The binding terms are the full license texts. This document is a record of the
  decision, not legal advice.

## What is not decided

- **Trademark policy.** The names "AegisCrypt" and any logos are not licensed for
  promotional use by the licenses (Apache-2.0 §6). A separate trademark policy has
  not been written.
- **Copyright holder identity.** The texts currently say
  "AegisCrypt contributors". If a legal entity is formed, the copyright line may
  need updating. This should be reviewed before the first public release.
- **Research publications.** Papers or datasets derived from `research/` may use a
  different license (for example CC BY 4.0) if a venue requires it. That would be
  recorded per artifact; it does not change the code license.
- **Third-party content.** Dependencies and vendored material keep their own
  licenses. No third-party code may be relicensed by this decision.

## Release blocker

Before any tagged release, maintainers must:

1. Confirm the copyright line and the `LICENSE-MIT` / `LICENSE-APACHE` texts are
   current and identical in substance to the canonical texts.
2. Ensure `deny.toml` license allowlist covers every dependency actually shipped.
3. Verify no third-party code has been copied into the repository without its
   license and attribution.
4. Have a human with authority to license the work confirm the choice.

Until then, the license declaration in `Cargo.toml` is the project's stated
intent, and the license texts in the repository are the operative terms.

## Changing this decision

A license change requires an ADR that supersedes
[`ADR-0002`](adr/ADR-0002-dual-license.md), approval by all maintainers who hold
copyright in a substantial portion of the code, and a review of the impact on
existing contributors and users. Contributions already merged cannot be
unilaterally relicensed without the contributors' permission.
