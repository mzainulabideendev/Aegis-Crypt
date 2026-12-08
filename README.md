<p align="center">
  <img src="assets/aegiscrypt-logo.svg" alt="AegisCrypt logo" width="128" height="128">
</p>

<h1 align="center">AegisCrypt</h1>

<p align="center">
  <strong>A universal, cross-platform, open-source-first encryption ecosystem</strong>
  for individuals, developers, businesses, and organizations.
</p>

> **Status: Phase 2B implementation is complete; CI and independent review are
> pending.** The requested Phase 4 cryptographic core, requested Phase 5 secure
> file/folder engine, and requested Phase 6 key-management module are
> implementation drafts; their validation and independent review gates remain
> open. The file engine has a fixed v1 format, authenticated chunking, password
> and single-recipient wrapping, and no-clobber output publication. The key
> manager adds key lifecycle, password and multi-recipient wrapping, encrypted
> backups, and OS-backed sealed storage, with Windows DPAPI tested locally and
> the Apple, Linux, and Android paths implemented against platform contracts.
> AEAD, hash, KDF, KEM, key-management contracts, and provider interfaces are
> present. The requested Phase 7 messaging and streaming profile is also an
> implementation draft: it reuses the Noise `XX` handshake via `snow` with
> versioned framing, replay/order protection, expiry, rotation, and chunked
> streaming, but its custom framing and streaming semantics are unreviewed and
> the handshake is not post-quantum. All Phase 2 original research candidates were
> rejected for production. The requested Phase 3 experimental-prototype track is
> **blocked** because no candidate was approved; no prototype code was added. See
> [`docs/PHASE_3_PROTOTYPE_REPORT.md`](docs/PHASE_3_PROTOTYPE_REPORT.md). The
> requested Phase 8 developer platform now has a Rust facade, versioned C ABI,
> CLI, and source bindings for .NET, Python, Kotlin, Swift, and C++; these are
> unreleased development drafts, with independent review and full
> cross-platform validation pending. No SDK packages have been published.
> The requested Phase 10 security-validation program is also present as a
> non-published adversarial test package and assessment. Its suites pass locally,
> but they are behavioural evidence only: no independent audit, completed fuzz
> campaign, or dynamic memory-safety run backs them. See
> [`docs/PHASE_10_SECURITY_VALIDATION_REPORT.md`](docs/PHASE_10_SECURITY_VALIDATION_REPORT.md)
> and the
> [`vulnerability register`](docs/PHASE_10_VULNERABILITY_REGISTER.md).
> The requested Phase 11 audit-preparation package is now in
> [`audits/phase-11/`](audits/phase-11/README.md): scope, engagement request,
> cryptographic and protocol packages, test-vector inventory, generated
> dependency inventory and CycloneDX SBOM, reproducible-build procedure, fuzzing
> status, vulnerability history, known limitations, findings register, release
> blockers, and sign-off requirements. **It is preparation only.** No independent
> auditor has been engaged, no review has occurred, and no finding has been
> remediated or independently verified. See
> [`docs/PHASE_11_AUDIT_PREPARATION_REPORT.md`](docs/PHASE_11_AUDIT_PREPARATION_REPORT.md).
> AegisCrypt is **not production-ready**, has **not been independently audited**,
> and does **not** implement any original encryption algorithm. Do not protect
> real data with it yet.
>
> The requested Phase 12 release-preparation work adds operational gates and
> documentation only: `1.0.0-rc.1` is a public pre-release for evaluation, no
> production provider is approved, and no signed production artifacts or SDK
> packages are available. See
> [`docs/PHASE_12_RELEASE_READINESS_REPORT.md`](docs/PHASE_12_RELEASE_READINESS_REPORT.md)
> and [`release/RELEASE_GATES.md`](release/RELEASE_GATES.md).

---

## Why AegisCrypt

Cryptographic tooling is fragmented: file encryption, messaging, key management,
and SDKs usually come from different vendors with different formats, threat
assumptions, and quality levels. AegisCrypt's goal is a single, carefully
engineered ecosystem in which a file encrypted on Windows can be decrypted on
macOS, Linux, Android, or iOS, and in which developers can use the same reviewed
core through several language SDKs.

AegisCrypt is **not** an attempt to invent a new cipher for production use. The
production platform is built only from established, reviewed algorithms. Original
cryptographic research is permitted in a clearly separated `research/` area and
must never be confused with production cryptography.

## Vision

AegisCrypt aims to provide a reliable cryptographic platform for:

- File and folder encryption
- Large-file chunked and streaming encryption
- Password-protected encryption
- Public-key / recipient-based encryption
- Secure messaging and data streams
- Database field and record encryption
- Application-data encryption
- Key generation, backup, rotation, and recovery
- Cryptographic algorithm agility
- Developer APIs and SDKs
- CLI automation
- Cross-platform desktop and mobile applications

## Scope

### In scope

- A versioned, language-neutral encrypted container format
- A Rust core implementing the format with reviewed primitives
- Streaming and random-access decryption of large files
- Password-based and recipient (public-key) encryption
- Post-quantum hybrid key establishment and signatures where libraries are mature
- OS-native key storage integration
- A C ABI and SDKs for .NET, Python, Kotlin/JVM, Swift, and C++
- CLI, desktop, and mobile applications
- Test vectors, fuzzing, differential tests, and interoperability suites
- Documentation, threat modeling, and an audit program

### Out of scope (for now and in some cases permanently)

- Designing or deploying a proprietary encryption algorithm
- Replacing TLS, Signal, or other established protocols
- Hardware security modules or certified hardware tokens
- FIPS 140-3 certification (may be evaluated later; not claimed now)
- Protection against a compromised operating system or a user who hands over keys
- Anonymity networks
- DRM or content-restriction systems
- Backdoors, key escrow, or lawful-intercept functionality

## Platforms

| Platform | Target | Status |
|---|---|---|
| Windows 10/11 | CLI, Rust core, C ABI | Development draft; limited local validation |
| macOS 12+ | Rust core, C ABI | Not validated |
| Linux (glibc/musl) | CLI, service, Rust core, C ABI | Not validated |
| Android 10+ | Kotlin/JVM binding source | Not validated; no keystore bridge |
| iOS 15+ | Swift binding source | Not validated; no Keychain integration |
| .NET 8+ | SDK source over C ABI | Probe passed with .NET 10 roll-forward; .NET 8 runtime not installed |
| Python 3.9+ | SDK source over C ABI | Local Windows interop probe passed |
| C++17 | SDK source over C ABI | Not validated |

No platform is currently supported for production use. See
[`docs/SUPPORT_MATRIX.md`](docs/SUPPORT_MATRIX.md) and
[`docs/ROADMAP.md`](docs/ROADMAP.md) for current evidence and delivery gates.

## Security positioning

AegisCrypt follows non-negotiable security rules:

1. **No invented security claims.** No algorithm, format, or release is described
   with absolute marketing claims about being impossible to break.
2. **Established primitives only.** AES-256-GCM, XChaCha20-Poly1305, HKDF,
   Argon2id, ML-KEM, ML-DSA, and SLH-DSA are delegated to selected libraries or
   explicitly deferred; AegisCrypt does not implement them from scratch. This
   project has not independently audited the providers or compositions.
3. **Strict separation between production code and experimental research.**
4. **Authenticated encryption for all confidentiality.**
5. **No logging of secrets.** Keys, passwords, plaintext, and derived material are
   never written to logs or error messages.
6. **OS-native secure key storage** where a key must persist.
7. **Versioned formats.** No silent breaking changes and no silent algorithm
   downgrades.
8. **Independent review required** before any original construction may influence
   production code.
9. **Honest limitations.** The threat model states what is protected, what is not,
   and which assumptions must hold.

See [`SECURITY.md`](SECURITY.md) for reporting, and
[`specifications/THREAT_MODEL.md`](specifications/THREAT_MODEL.md) for the formal
threat model.

### What AegisCrypt does not claim

- It is not "secure" in the absolute sense. Security is defined relative to the
  threat model and the assumptions in that model.
- It is not audited, certified, or bug-free.
- It cannot protect data on a compromised endpoint, against a keylogger, or
  against a user who discloses their own keys.
- Post-quantum does not mean "quantum-proof"; it means the construction targets
  resistance to known quantum algorithms under stated assumptions.

## Repository structure

```
AegisCrypt/
├── crates/                 # Rust workspace (production cryptographic core)
│   ├── aegis-core/         # Identifiers, errors, secret handling
│   ├── aegis-primitives/   # Low-level primitives (reviewed libraries)
│   ├── aegis-kdf/          # Key derivation functions
│   ├── aegis-kem/          # Key encapsulation mechanisms
│   ├── aegis-keymanager/   # Key lifecycle & OS secure storage
│   ├── aegis-file/         # File/folder encryption
│   ├── aegis-stream/       # Streaming encryption
│   ├── aegis-message/      # Secure messaging
│   ├── aegis-format/       # Versioned container formats
│   ├── aegis-sdk/          # High-level safe Rust facade
│   └── aegis-ffi/          # Versioned C ABI for cross-language SDKs
├── applications/           # flutter_desktop/, desktop/, mobile/, cli/
├── sdk/                    # .NET, Python, Kotlin, Swift, C++ source bindings
├── audits/                 # Independent-review preparation packages
├── specifications/         # Normative specs and requirements
├── research/               # Original research — NOT for production
├── docs/                   # Roadmap, policies, ADRs
├── tests/                  # vectors/, interoperability/, fuzzing/,
│                           # differential/, adversarial/
├── benchmarks/
├── audits/
├── examples/
└── .github/
```

Only `crates/` contains code intended to become production cryptography.
Directories under `research/` are experiments and prototypes; nothing there is
supported, audited, or safe to deploy.

## Desktop application (Flutter)

The Windows and Linux desktop host required by the desktop implementation
specification lives in
[`applications/flutter_desktop/`](applications/flutter_desktop/). It is a
Flutter application that will connect to the existing Rust core through the
versioned C ABI. The older Avalonia development shell in
[`applications/desktop/`](applications/desktop/) is preserved separately.

**Current status: Milestone 2 — native engine integration (Windows validated).**
Navigation, all thirteen screens, responsive layouts, light/dark themes,
accessibility, and keyboard shortcuts are implemented and tested. The four
file and folder screens now call the real `aegis-ffi` C ABI (`1.1`) for
encryption and decryption through a worker isolate, with progress reporting and
cooperative cancellation. Vault, key management, password protection,
recipients, and operation history remain honest, unimplemented screens.

Windows was built and exercised on the development host. The Linux build path
and packaging exist but have **not** been validated on a Linux machine, and no
platform is production-supported. Do not use these builds to protect
irreplaceable data: the cryptographic core and file format have not been
independently audited.

Build and test instructions, the exact scope, and known gaps are documented in
[`applications/flutter_desktop/README.md`](applications/flutter_desktop/README.md)
and the
[`Milestone 2 report`](docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md). The
[`Milestone 1 report`](docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md) records
the shell-only baseline.

## GitHub Releases

Distribution builds are published only through the
[GitHub Releases](https://github.com/mzainulabideendev/Aegis-Crypt/releases) page and
only when the
[`desktop-release`](.github/workflows/desktop-release.yml) workflow succeeds
from a `v*` tag. Each release is a GitHub **pre-release** and contains every
distribution the workflow builds from that tag:

| Asset | Platform | Contents |
|---|---|---|
| `AegisCrypt-<version>-windows-x64.zip` | Windows x64 | Flutter shell plus `aegis_ffi.dll` |
| `AegisCrypt-<version>-linux-x64.tar.gz` | Linux x64 | Flutter shell plus `libaegis_ffi.so` |
| `AegisCrypt-<version>-macos-universal.zip` | macOS (arm64 + x86_64) | Flutter `.app` plus universal `libaegis_ffi.dylib`, ad-hoc signed |
| `AegisCrypt-<version>-rust-src.tar.gz` | Source | Rust workspace crates and Cargo manifests |
| `AegisCrypt-<version>-sdk-src.tar.gz` | Source | C, C++, .NET, Python, Kotlin, and Swift bindings |
| `AegisCrypt-<version>-source-checksums.sha256` | Source | SHA-256 checksums for the source archives |

Each desktop archive has a SHA-256 checksum file next to it. The Rust and SDK
tarballs are **source-only**: no crate, NuGet, PyPI, Maven, or Swift package is
published by this workflow. Every artifact is **unsigned** (macOS excepted, where
the `.app` carries an ad-hoc, non-notarized signature) and **unaudited**. A
tag-triggered run has not been executed yet, so no distribution artifact is
currently published. Never treat a mirror, a locally built binary, or a failed
run as an official release. Source code remains the only supported
distribution.

## Documentation index

| Document | Purpose |
|---|---|
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting and disclosure |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development and review process |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community standards |
| [`specifications/THREAT_MODEL.md`](specifications/THREAT_MODEL.md) | Assets, attackers, boundaries, assumptions |
| [`specifications/SECURITY_OBJECTIVES.md`](specifications/SECURITY_OBJECTIVES.md) | Concrete security goals and non-goals |
| [`specifications/PRODUCTION_VS_EXPERIMENTAL.md`](specifications/PRODUCTION_VS_EXPERIMENTAL.md) | Separation rules and promotion gates |
| [`specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`](specifications/CRYPTOGRAPHIC_ARCHITECTURE.md) | Layered design and primitive choices |
| [`specifications/FILE_FORMAT_REQUIREMENTS.md`](specifications/FILE_FORMAT_REQUIREMENTS.md) | Requirements for container format v1 |
| [`specifications/AEGISCRYPT_FILE_FORMAT_V1.md`](specifications/AEGISCRYPT_FILE_FORMAT_V1.md) | Implemented v1 file-container draft, layout, limits, and failure semantics |
| [`research/RESEARCH_CHARTER.md`](research/RESEARCH_CHARTER.md) | Rules for original research |
| [`research/RESEARCH_QUESTIONS.md`](research/RESEARCH_QUESTIONS.md) | Open research questions |
| [`research/literature_review/REPORT.md`](research/literature_review/REPORT.md) | Phase 1 cryptographic literature review |
| [`research/literature_review/BIBLIOGRAPHY.md`](research/literature_review/BIBLIOGRAPHY.md) | Dated references with evidence grades |
| [`research/literature_review/COMPARISON_MATRIX.md`](research/literature_review/COMPARISON_MATRIX.md) | Comparison of candidate directions |
| [`research/literature_review/RECOMMENDATIONS.md`](research/literature_review/RECOMMENDATIONS.md) | Prioritized recommendations |
| [`research/original/README.md`](research/original/README.md) | Phase 2 original research and verdicts |
| [`research/original/REVIEW.md`](research/original/REVIEW.md) | Why all five candidates were rejected |
| [`docs/PHASE_2B_REPORT.md`](docs/PHASE_2B_REPORT.md) | Phase 2B work, test evidence, and limitations |
| [`docs/PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md`](docs/PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md) | Requested Phase 4 core, provider maturity, test evidence, and open review gates |
| [`tests/vectors/`](tests/vectors/) | Deterministic password and recipient file-container vectors |
| [`specifications/SECURE_MESSAGING.md`](specifications/SECURE_MESSAGING.md) | Phase 7 messaging and streaming profile, limits, and limitations |
| [`docs/DEVELOPER_PLATFORM.md`](docs/DEVELOPER_PLATFORM.md) | Phase 8 API, ABI, SDKs, error codes, compatibility, and release gates |
| [`docs/PHASE_10_SECURITY_VALIDATION_REPORT.md`](docs/PHASE_10_SECURITY_VALIDATION_REPORT.md) | Phase 10 adversarial test matrix, evidence, findings, and limitations |
| [`docs/PHASE_10_VULNERABILITY_REGISTER.md`](docs/PHASE_10_VULNERABILITY_REGISTER.md) | Phase 10 findings, severity, remediation, and retest state |
| [`docs/PHASE_10_REPRODUCIBLE_TESTS.md`](docs/PHASE_10_REPRODUCIBLE_TESTS.md) | Phase 10 commands, environment, and expected results for retesting |
| [`docs/PHASE_11_AUDIT_PREPARATION_REPORT.md`](docs/PHASE_11_AUDIT_PREPARATION_REPORT.md) | Phase 11 audit-preparation summary, remediation, and blockers |
| [`docs/PHASE_12_RELEASE_READINESS_REPORT.md`](docs/PHASE_12_RELEASE_READINESS_REPORT.md) | Phase 12 release-readiness evidence and decision |
| [`docs/SUPPORT_MATRIX.md`](docs/SUPPORT_MATRIX.md) | Validated support status (currently no production-supported platform) |
| [`docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md`](docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md) | Flutter desktop Milestone 1 scope, test evidence, and remaining work |
| [`docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md`](docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md) | Flutter desktop Milestone 2 native engine integration, release workflow, and evidence |
| [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) | Current cryptographic, product, and platform limitations |
| [`docs/INSTALLATION.md`](docs/INSTALLATION.md) | Installation status (no signed packages available) |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | Development-only user guidance |
| [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) | Current development CLI reference |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Draft-version and future migration policy |
| [`specifications/SPECIFICATION_STATUS.md`](specifications/SPECIFICATION_STATUS.md) | Specification lifecycle and current draft status |
| [`specifications/PRODUCTION_PROVIDER_POLICY.md`](specifications/PRODUCTION_PROVIDER_POLICY.md) | Provider allowlisting and promotion policy |
| [`release/`](release/README.md) | Controlled release gates, verification, platform status, and rollback |
| [`audits/phase-11/README.md`](audits/phase-11/README.md) | Independent-review preparation package index; no audit has occurred |
| [`audits/phase-11/AUDIT_SCOPE.md`](audits/phase-11/AUDIT_SCOPE.md) | Review scope, components, questions, and exclusions |
| [`audits/phase-11/RELEASE_BLOCKERS.md`](audits/phase-11/RELEASE_BLOCKERS.md) | Explicit release blockers and current state |
| [`audits/phase-11/SIGNOFF.md`](audits/phase-11/SIGNOFF.md) | Required independent roles and sign-off conditions |
| [`audits/phase-11/sbom/aegis.cdx.json`](audits/phase-11/sbom/aegis.cdx.json) | Generated CycloneDX 1.5 SBOM |
| [`sdk/README.md`](sdk/README.md) | Language-binding status and local setup |
| [`examples/DEVELOPER_INTEGRATIONS.md`](examples/DEVELOPER_INTEGRATIONS.md) | Web, desktop, mobile, backend, and database patterns |
| [`docs/adr/ADR-0012-secure-messaging.md`](docs/adr/ADR-0012-secure-messaging.md) | Noise `XX` messaging decision and rationale |
| [`docs/adr/ADR-0010-primitive-backends.md`](docs/adr/ADR-0010-primitive-backends.md) | Reviewed primitive backends and version pinning |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Phases, gates, and deliverables |
| [`docs/DEPENDENCY_POLICY.md`](docs/DEPENDENCY_POLICY.md) | Dependency trust and supply chain |
| [`docs/SECURE_DEVELOPMENT_POLICY.md`](docs/SECURE_DEVELOPMENT_POLICY.md) | Secure SDLC and release rules |
| [`docs/adr/`](docs/adr/README.md) | Architecture Decision Records |
| [`docs/LICENSE_DECISION.md`](docs/LICENSE_DECISION.md) | License decision and terms |

## Development

Requirements: Rust 1.87 or newer for the default workspace build (`rustup`
recommended), Python 3.9+ for the documentation checks. The Flutter desktop
host additionally requires Flutter 3.47+ and the platform build toolchain; see
[`applications/flutter_desktop/README.md`](applications/flutter_desktop/README.md).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
python3 scripts/ci/check_docs.py
```

CI runs the same commands plus dependency auditing and license checks. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.

## License

AegisCrypt is dual-licensed under **MIT OR Apache-2.0**, at your option. The
decision, rationale, and open questions are recorded in
[`docs/LICENSE_DECISION.md`](docs/LICENSE_DECISION.md) and
[`ADR-0002`](docs/adr/ADR-0002-dual-license.md). Full texts are in
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Unless you explicitly state otherwise, any contribution you intentionally submit
for inclusion in the project is dual-licensed as above, without additional terms.

---

*AegisCrypt — universal cryptography, built on reviewed foundations.*
