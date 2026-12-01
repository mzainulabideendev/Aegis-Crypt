# Contributing to AegisCrypt

Thank you for considering a contribution. AegisCrypt handles sensitive data, so
the contribution process is deliberately conservative. Please read this document
and the security policies before writing code.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

1. **Do not implement production cryptography from scratch.** Production
   primitives come from reviewed libraries (see
   `specifications/PRODUCTION_VS_EXPERIMENTAL.md`).
2. **Do not add original algorithms to production code.** New constructions go to
   `research/` and stay there until the promotion gate is met.
3. **Do not claim the project is secure.** Avoid absolute marketing language in
   code, docs, commit messages, and issues.
4. **Never commit secrets.** No keys, tokens, passwords, private certificates, or
   real user data — not even in tests. Use generated test fixtures.
5. **No silent breaking changes.** Formats and algorithm identifiers are versioned.
6. **Security issues go through [SECURITY.md](SECURITY.md)**, never a public issue.

## Development setup

Requirements:

- Rust 1.75+ (stable toolchain; `rustup` recommended)
- `rustfmt` and `clippy` components
- Python 3.9+ for documentation checks
- Optional: `cargo-audit`, `cargo-deny` for the full local gate

```bash
git clone https://github.com/mzainulabideendev/Aegis-Crypt.git
cd Aegis-Crypt
cargo build --workspace
cargo test --workspace
```

If `cargo` is installed but not on your `PATH`, add `~/.cargo/bin` to it.

## Before opening a pull request

Run the full local gate:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
python3 scripts/ci/check_docs.py
```

Optional, if installed:

```bash
cargo audit
cargo deny check
```

CI runs the same checks. A pull request that fails CI is not reviewed until it is
green, unless a maintainer explicitly asks for early feedback.

## Pull request requirements

- Keep changes focused; one logical change per pull request.
- Include tests for behavior changes. Cryptographic code requires known-answer
  tests and negative tests.
- Update documentation and, when relevant, add or amend an ADR.
- Describe the security impact: what changes, what could go wrong, and which
  threat-model assumptions are affected.
- Do not disable, skip, or weaken existing tests or lints without justification.
- Do not reformat unrelated files.

### Commit messages

Use the imperative mood and a short scope prefix, for example:

```
core: reject zero-length format versions
docs: clarify truncation requirement in FILE_FORMAT_REQUIREMENTS
ci: add documentation link check
```

Reference issues with `Refs: #123` or `Fixes: #123` in the body.

### Sign-off (DCO)

This project uses the Developer Certificate of Origin, not a CLA. Sign off every
commit:

```bash
git commit -s -m "core: reject zero-length format versions"
```

The sign-off certifies that you have the right to submit the contribution under
the project license. See <https://developercertificate.org/>.

### Licensing of contributions

Contributions are dual-licensed under **MIT OR Apache-2.0**, matching the project.
See [`docs/LICENSE_DECISION.md`](docs/LICENSE_DECISION.md). By submitting a
contribution you agree to these terms unless you state otherwise in writing.

## Review process

| Change type | Reviewers required |
|---|---|
| Documentation, comments, formatting | 1 maintainer |
| Non-cryptographic code | 1 maintainer |
| Cryptographic code, formats, key handling | 2 reviewers, at least 1 with cryptography review experience |
| Dependency additions or upgrades | 1 maintainer plus dependency-policy checklist |
| Release, signing, CI security | 2 maintainers |

Reviewers look for correctness, misuse resistance, test coverage, constant-time
behavior, secret handling, error behavior, and honest documentation. "It works on
my machine" is not a review argument.

## Adding a dependency

Read [`docs/DEPENDENCY_POLICY.md`](docs/DEPENDENCY_POLICY.md). In short:

- Prefer well-maintained, widely used crates with a clear license.
- No unknown authors, abandoned crates, or unnecessary transitive trees.
- No `build.rs` without explicit review.
- Pin exact versions in `Cargo.toml` for cryptographic crates; commit
  `Cargo.lock`.
- Add the license to `deny.toml` if it is newly introduced.
- Explain in the pull request why the dependency is needed and what it replaces.

## Research contributions

Research code lives under `research/` and is not supported. Research pull requests
must:

- state the problem and the assumptions,
- include a clear warning that the code is experimental,
- not be imported by production crates,
- include reproducible experiments and, where possible, negative results,
- follow [`research/RESEARCH_CHARTER.md`](research/RESEARCH_CHARTER.md).

## Documentation contributions

- Use plain, precise language. Define terms on first use.
- Distinguish requirements, plans, and implemented behavior. Do not describe
  planned features as if they exist.
- Use relative links between documents.
- Avoid absolute security claims. State assumptions and limitations.

## Reporting bugs (non-security)

Open a GitHub issue with a minimal reproduction, expected versus actual behavior,
and environment details. Remove secrets and personal data from logs and files.

## Questions

Open a discussion or an issue for design questions. For security matters, use the
private channel in [SECURITY.md](SECURITY.md).
