# Roadmap

- **Status:** Phase 2A complete (research); Phase 2B implementation complete (CI and
  independent review pending); requested Phase 4 cryptographic-core implementation
  present (validation and independent review pending); requested Phase 5 file
  engine draft present (validation and independent review pending); requested
  Phase 6 key-management implementation present (platform, combiner, and
  independent review pending); requested Phase 7 secure messaging and streaming
  implementation present (independent review, fuzzing, and interoperability
  pending); requested Phase 8 developer platform draft present (native Rust/C
  API and language bindings; review, platform testing, and release gates pending);
  requested experimental prototype track blocked (no approved candidate);
  requested Phase 10 security-validation suite present (audit and dynamic
  campaigns pending); requested Phase 12 release-preparation work present but
  production release remains blocked
- **Date:** 2026-12-03
- **Principle:** no phase begins until the previous phase's exit criteria are met
  and the next step is approved (see [`ADR-0007`](adr/ADR-0007-docs-first-phase-gates.md)).

This roadmap is a plan, not a promise. Dates are intentionally absent; scope and
quality gates matter more than deadlines. Anything marked "planned" does not exist
yet.

## Status summary

| Phase | Name | Status |
|---|---|---|
| 0 | Project foundation and research charter | **Complete** (documents only) |
| 1 | Cryptographic literature review | **Complete** (research only) |
| 2 | Original research (2A) and foundation engineering (2B) | **2A complete; 2B implementation complete, review pending** |
| 3 | Key derivation and encapsulation | Not started |
| — | Experimental prototype track (requested Phase 3) | **Blocked** (no approved candidate) |
| 4 | Container format and file encryption | **Implementation draft present; validation and review pending** |
| 5 | Streaming and messaging | **Implementation draft present; validation and review pending** |
| 6 | Key management and C ABI | **Key-management draft present; C ABI exists as a requested Phase 8 draft; review pending** |
| 7 | Language SDKs | Not started |
| Requested 8 | Public developer platform | **Implementation draft present; no packages published; review and compatibility gates pending** |
| Requested 10 | Security validation and adversarial testing | **Validation suite present; dynamic campaigns and independent review pending** |
| Requested 12 | Controlled public production release | **Release process prepared; no production release approved or published** |
| 8 | Applications | Not started |
| 9 | Audit and release readiness | Not started |
| 10 | 1.0 release | Not started |

### Requested Phase 4 — Production Cryptographic Core

The requested “Phase 4: Production Cryptographic Core” implementation is recorded
in [`PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md`](PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md).
This requested milestone is separate from the numbered roadmap Phase 4 (container
format and file encryption) below. The cryptographic wrappers and provider
interfaces are implemented, but validation gates, external review, and production
readiness are **not** complete. The separately requested file-encryption work is
tracked below.

### Requested Phase 5 — Secure File and Folder Encryption

The requested file/folder engine and fixed v1 container draft are implemented in
`aegis-file` and `aegis-format`. This user-requested milestone maps to the
numbered roadmap Phase 4, not the roadmap's numbered Phase 5 (streaming and
messaging). It includes single-file and recursive folder operations, password
and single-recipient wrapping, authenticated chunk records and manifest,
bounded parsing, no-clobber publication, and deterministic password-profile
vectors. Its state is an **implementation draft**: independent cryptographic,
format, and filesystem review, full fuzz campaigns, recipient interoperability
vectors, and cross-implementation interoperability remain outstanding. It is
not production ready.

### Requested Phase 6 — Secure Key and Identity Management

The requested Phase 6 key-management module is implemented in `aegis-keymanager`.
It adds key generation, identifiers and versions, rotation, revocation,
expiration, password and multi-recipient wrapping, public and device-sealed
private export, encrypted backups, and OS-native at-rest protection. The
specification and recovery threat model are in
[`specifications/KEY_MANAGEMENT.md`](../specifications/KEY_MANAGEMENT.md).

State is an **implementation draft**. Windows DPAPI is implemented and tested on
the development machine. Apple Keychain, Linux Secret Service, and Android
Keystore paths are implemented against their documented contracts but are not
exercised here; Android requires a host-supplied bridge. The X25519 + ML-KEM-768
combiner is AegisCrypt-specific and has not been independently analyzed. Platform
integration tests, fuzzing, and external review remain outstanding. The C ABI is
**not** part of this requested milestone and is not implemented.

### Requested Phase 7 — Secure Messaging and Streaming

The requested Phase 7 secure messaging and streaming profile is implemented in
`aegis-message` and `aegis-stream`. It reuses the established Noise `XX`/`XXpsk0`
handshake via `snow@0.10.2` (X25519, ChaCha20-Poly1305, SHA-256) and adds an
AegisCrypt-specific profile: versioned framing, pinned or explicitly unverified
identity, authenticated metadata, replay and ordering rejection, session expiry,
per-direction key rotation, and chunked streaming with truncation and resume
checks.

The specification is in
[`specifications/SECURE_MESSAGING.md`](../specifications/SECURE_MESSAGING.md) and
the decision is recorded in
[`ADR-0012`](adr/ADR-0012-secure-messaging.md). State is an **implementation
draft**: the Noise handshake is established, but the framing, rotation schedule,
and streaming semantics are AegisCrypt-specific and have not been independently
reviewed. The profile is X25519 only; PQ messaging, parser fuzzing,
interoperability vectors, server/relay trust analysis, and external review
remain outstanding.

### Requested Phase 8 — Public Developer Platform

The requested public developer platform has an implementation draft:

- `aegis-sdk` is a narrow safe Rust facade over file and folder operations.
- `aegis-ffi` builds a versioned C ABI with password and fixed-profile
  recipient file operations and categorical status codes.
- Source wrappers exist for .NET, Python, Kotlin/JVM, Swift, and C++17.
- `aegis-cli` currently supports password-protected single-file operations.
- API documentation, local setup notes, integration patterns, a package release
  gate, and common password-profile test vectors are documented.

The foreign-language wrappers delegate to the C ABI rather than reimplementing
the file format. Their source presence does not establish platform support.
The C ABI's pointer boundary, the underlying file format and hybrid recipient
construction, and target-platform library builds have not received independent
review. Rust, C ABI, Python, and .NET shared-vector checks ran locally (.NET
used the installed .NET 10 runtime with major-version roll-forward). Kotlin,
Swift, and C++ probes are included but their toolchains are unavailable on the
development host. No SDK package or native binary has been published. The phase
remains an **implementation draft**; every release gate in
[`DEVELOPER_PLATFORM.md`](DEVELOPER_PLATFORM.md) must pass before publication.

### Requested Phase 10 — Security Validation and Adversarial Testing

The requested Phase 10 security-validation program is recorded in
[`PHASE_10_SECURITY_VALIDATION_REPORT.md`](PHASE_10_SECURITY_VALIDATION_REPORT.md),
with a separately maintained
[`PHASE_10_VULNERABILITY_REGISTER.md`](PHASE_10_VULNERABILITY_REGISTER.md) and
[reproduction guide](PHASE_10_REPRODUCIBLE_TESTS.md). It
adds a non-published `aegis-security-tests` package covering primitive misuse,
format parsing, container corruption, messaging state, streaming, key lifecycle,
FFI boundaries, concurrency, interoperability, differential backend agreement,
and source-level unsafe-code constraints, plus a manual timing harness and fuzz
targets. This requested milestone is separate from the numbered roadmap Phase 10
(1.0 release).

State is **validation evidence only**. The suite passes locally, but no
independent audit has occurred, no fuzz campaign has been completed, dynamic
memory-safety tooling was unavailable on the validation host, and dependency
scanning is delegated to the existing CI jobs. The project remains unreleased,
unaudited, and **not production-ready**.

### Requested Phase 11 — Independent Audit Preparation

The requested Phase 11 audit-preparation program is recorded in
[`PHASE_11_AUDIT_PREPARATION_REPORT.md`](PHASE_11_AUDIT_PREPARATION_REPORT.md),
with the full package in [`../audits/phase-11/`](../audits/phase-11/README.md).
It prepares scope, engagement and review-request materials, cryptographic and
protocol documentation, security assumptions, key-management and file-format
indexes, a hashed test-vector inventory, a reproducible-build procedure, a
generated dependency inventory and CycloneDX SBOM, fuzzing status, a vulnerability
history, known limitations, a findings register, a remediation/independent-
verification process, release blockers, and sign-off requirements. It also fixed
documentation defects found during preparation and added a same-host reproducible
build check.

State is **preparation only**. No independent auditor has been engaged or has
responded, no audit or external finding exists, and no fix has been independently
verified. Fuzzing campaigns and dynamic memory-safety runs remain unexecuted, and
local advisory scans were unavailable. The requested milestone stops here; the
next action is external engagement, not further self-approval. The project remains
unreleased, unaudited, and **not production-ready**.

### Requested Phase 12 — Controlled Public Production Release

The requested Phase 12 adds release-gate documentation, a versioned provider
policy, a platform evidence matrix, user/install/CLI/migration guidance, issue
forms, a fail-closed evidence completeness checker, and a manual
cross-platform source-validation workflow that does not publish artifacts.
The repository is already public source. The local `1.0.0-rc.1` version is not
tagged or published.

The phase's **production release gate is blocked**: no provider profile or
specification is independently approved; the latest public CI run has lint,
MSRV, and dependency-tool failures; platform release packages, signed artifacts,
independent reproducibility, and required sign-offs do not exist. No SDK package
or CLI distribution is eligible. Refer to
[`../release/RELEASE_GATES.md`](../release/RELEASE_GATES.md),
[`../release/EVIDENCE.json`](../release/EVIDENCE.json), and the
[`PHASE_12_RELEASE_READINESS_REPORT.md`](PHASE_12_RELEASE_READINESS_REPORT.md).
This phase does not claim or create a production release.

### Note on pre-existing scaffolding

A Cargo workspace, ten placeholder crates, an initial `aegis-core`, tests, and a CI
workflow already existed before the formal Phase 0 gate. That content is preserved.
It is treated as **unapproved pre-Phase-2B work**: Phase 2B formally validates and
hardens it. Its existence is not evidence that Phase 2B is complete.

## Phase 0 — Project foundation and research charter (complete)

**Goal:** define the project, its threat model, and its rules before writing more
cryptography.

Deliverables (all in this repository):

- `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`
- License decision and texts
- `specifications/THREAT_MODEL.md`
- `specifications/SECURITY_OBJECTIVES.md`
- `specifications/PRODUCTION_VS_EXPERIMENTAL.md`
- `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md`
- `specifications/FILE_FORMAT_REQUIREMENTS.md`
- `research/RESEARCH_CHARTER.md`, `research/RESEARCH_QUESTIONS.md`
- `docs/ROADMAP.md`, `docs/DEPENDENCY_POLICY.md`,
  `docs/SECURE_DEVELOPMENT_POLICY.md`
- Architecture Decision Records
- Documentation and repository checks in CI

**Exit criteria (met):** all required documents exist and pass the automated
documentation checks; no original algorithm is implemented; the project makes no
production-readiness claim.

**Explicit non-goals:** implementing primitives, finalizing the byte format, or
building applications.

## Phase 1 — Cryptographic literature review (complete)

**Goal:** establish what the literature and standards actually say before committing
to primitives, parameters, or a format.

Deliverables (research only, in `research/literature_review/`):

- `REPORT.md` — review across symmetric encryption, AEAD, AES/ChaCha20, hashes and
  KDFs, password-based encryption, public-key/KEM, lattice, code-based, hash-based,
  nonlinear, hybrid PQ, formal verification, side channels, quantum threat models,
  and protocol design
- `BIBLIOGRAPHY.md` — dated, annotated references with evidence grades and an
  access-honesty column
- `COMPARISON_MATRIX.md` — comparison of candidate directions
- `OPEN_QUESTIONS.md` — what the literature does not settle
- `RECOMMENDATIONS.md` — prioritized, phase-mapped recommendations

**Exit criteria (met):** the review covers every requested topic; references are dated
and graded; inaccessible or unverified sources are marked as such; no original cipher
is designed or implemented; no production-readiness claim is made.

**Explicit non-goals:** implementing primitives, selecting final parameters, or
freezing the format.

## Phase 2 — Original research (2A, complete) and foundation engineering (2B, implementation complete)

### Phase 2A — Original cryptographic mathematical research (complete)

**Goal:** test whether AC-Lattice, AC-Code, AC-Nonlinear, AC-Hash, or AC-Hybrid
contains a construction with both a defensible security argument and a research
advantage over the standardized alternative.

Deliverables (research only, in `research/original/`):

- `REPORT.md`-style stream documents with formal definitions, parameters, algorithms,
  correctness arguments, assumptions, games, reduction analysis, complexity, attack
  analysis, comparisons, and novelty assessment
- `PRIOR_ART.md` — dated novelty search log and closest prior work
- `REVIEW.md` — cross-stream comparison and rejection rationale
- `UNCERTAINTIES.md` — unresolved proofs and unknowns

**Result (met):** all five candidates were rejected. None has a new hardness result,
a proof, or an advantage over the standardized construction. No candidate was
implemented or integrated. See
[`ADR-0009`](adr/ADR-0009-phase-2-research-rejections.md).

**Exit criteria (met):** each stream has a formal candidate description, explicit
assumptions and games, an honest reduction statement, a prior-art check, and a
recorded verdict; no unproven candidate is called secure.

### Phase 2B — Workspace validation, `aegis-core` hardening, and production primitives (implementation complete; review pending)

**Goal:** make the existing scaffold trustworthy and wrap reviewed implementations
behind narrow, misuse-resistant APIs — without implementing cryptography.

Planned work, in order:

1. Re-run and fix the full toolchain gate: `fmt`, `clippy -D warnings`, tests,
   docs, MSRV 1.75.
2. Review every existing `aegis-core` type and test against the Phase 0 documents.
3. Add lints forbidding `unwrap`/`expect`/`panic` in library crates where feasible.
4. Add property tests for `SecretBytes`, `FormatVersion`, and `AlgorithmId`.
5. Confirm the CI research-isolation check, action pinning, least privilege, and the
   audit invocation.
6. Ensure crate manifests, descriptions, and README match reality; resolve encoding
   artifacts in existing comments without changing behavior.
7. Add AEAD wrappers: XChaCha20-Poly1305, AES-256-GCM, behind one interface.
8. Add hash wrappers: SHA-256/512, SHA-3; HMAC and the HKDF prerequisite API.
9. Add known-answer tests, negative tests, fuzz targets for decoders and tag
   handling, and precise parameter/limit documentation.

**Result:** the workspace is validated locally, `aegis-core` panic paths are
removed, and reviewed AEAD/hash/HMAC/HKDF wrappers exist with KATs, negative
tests, and fuzz targets. Stable and MSRV 1.75 builds/tests passed at that
milestone; ADR-0013 subsequently raises the current MSRV to 1.87.
See [`PHASE_2B_REPORT.md`](PHASE_2B_REPORT.md) and
[`ADR-0010`](adr/ADR-0010-primitive-backends.md).

**Exit criteria (partially met):** local `fmt`, `clippy`, tests, docs, build, and
the historical MSRV 1.75 check passed; no placeholder crate claims functionality
it lacks; every primitive has KATs, negative tests, and documented limits.
**Still outstanding:** CI execution on GitHub, fuzz runs, and two-reviewer
approval. Until those are done, Phase 2B is not complete and Phase 3 must not
start.

## Experimental prototype track (requested as Phase 3) — blocked

**Goal (requested):** implement reproducible prototypes of candidates approved at the
end of Phase 2, with vectors, correctness tests, parameter validation, benchmarks, and
experimental attack scripts.

**Result:** blocked at the approval gate. Phase 2A rejected all five candidates, and
no later ADR approved any for experimental prototyping. No prototype source, vectors,
benchmarks, or attack scripts were created. See
[`PHASE_3_PROTOTYPE_REPORT.md`](PHASE_3_PROTOTYPE_REPORT.md),
[`ADR-0011`](adr/ADR-0011-phase-3-prototype-gate.md), and
[`../research/prototypes/`](../research/prototypes/).

**Exit criteria:** not met, because the precondition (an approved candidate) is
absent. A future attempt requires a new ADR naming the candidate and a pre-registered
evaluation plan. This track is separate from the roadmap's numbered Phase 3 below.

## Phase 3 — Key derivation and encapsulation (`aegis-kdf`, `aegis-kem`)

**Goal:** password stretching and hybrid post-quantum key establishment.

The KDF and KEM implementation work requested as part of the cryptographic-core
milestone is present, but this roadmap phase is **not complete**: the Phase 2B
review gate, external interoperability coverage, and written review of the custom
hybrid composition remain outstanding. It is distinct from the experimental
prototype track above.

Planned work:

- Argon2id parameter selection, measurement, and DoS limits
- HKDF domain-separated key schedule
- X25519 + ML-KEM-768 hybrid combiner with a written argument
- Encapsulation/decapsulation APIs and vectors
- Interoperability tests

**Exit criteria:** documented combiner, test vectors, parameter review, and
threat-model update.

## Phase 4 — Container format and file encryption (`aegis-format`, `aegis-file`)

**Goal:** a versioned, auditable container and safe file operations.

Planned work:

- Byte-level format specification derived from
  `specifications/FILE_FORMAT_REQUIREMENTS.md`
- Encoder/decoder with strict canonical parsing
- Header authentication, chunk binding, truncation detection, key commitment
- Atomic writes and path-safety rules
- Known-answer, tamper, and fuzz testing

**Exit criteria:** format specification frozen for v1, vectors published, negative
tests pass, independent review of the format.

## Phase 5 — Streaming and messaging (`aegis-stream`, `aegis-message`)

**Goal:** bounded-memory streaming and recipient-based messages.

Planned work:

- Chunked streaming with random access
- Rekeying for very large objects
- Recipient records and metadata policy
- Replay and reordering resistance tests
- Resource-limit enforcement

**Exit criteria:** large-file tests, memory bounds verified, adversarial tests
pass.

## Phase 6 — Key management and C ABI (`aegis-keymanager`, `aegis-ffi`)

**Goal:** OS-native key storage and a stable cross-language boundary.

The key-management half of this phase has an implementation draft in
`aegis-keymanager`; the C ABI half is not started. See
[`specifications/KEY_MANAGEMENT.md`](../specifications/KEY_MANAGEMENT.md).

Planned work:

- Key lifecycle: create, rotate, revoke, expire, back up, restore, delete
  — **implemented as a draft**
- Platform storage: Windows DPAPI, macOS Keychain, Linux Secret Service,
  Android Keystore — **implemented against platform contracts; integration
  testing outstanding**
- Password and multi-recipient wrapping, public export, device-sealed private
  export — **implemented**
- C ABI with ownership rules, error codes, and panic containment — **not
  started**
- FFI fuzzing and memory-safety review — **not started**

**Exit criteria:** platform integration tests, documented and versioned ABI, no
panic across FFI, and independent review of the hybrid combiner and recovery
model. None of these is met yet.

## Phase 7 — Language SDKs (`sdk/`)

**Goal:** idiomatic wrappers that do not reimplement cryptography.

Planned work: .NET, Python, Kotlin, Swift, C++ SDKs over the C ABI; error mapping;
examples; packaging.

**Exit criteria:** each SDK passes shared vectors and interoperability tests.

## Phase 8 — Applications (`applications/`)

**Goal:** CLI, desktop, and mobile clients.

Planned work: CLI first, then desktop and mobile; UX that communicates limitations,
key-loss consequences, and metadata exposure honestly.

**Exit criteria:** end-to-end tests across platforms; security review of UX and
file handling.

## Phase 9 — Audit and release readiness

**Goal:** independent scrutiny before any production claim.

Planned work:

- External security audit and remediation
- Reproducible builds and signed artifacts
- Published security policy, advisories process, and support matrix
- Versioned release, changelog, and migration guidance

**Exit criteria:** audit findings resolved or documented; no open critical/high
issues; release checklist complete.

## Phase 10 — 1.0

**Goal:** a supported release with honest guarantees.

**Exit criteria:** all prior gates met, documentation reflects shipped behavior,
and the release notes state what is and is not protected.

## Cross-cutting work

- Threat model updated at every gate
- Dependency policy enforced continuously
- Fuzzing and differential testing expanded with each feature
- Documentation kept in sync with code
- No phase may weaken a Phase 0 guarantee without an ADR and security review

## What will not happen

- Shipping original algorithms as production features without promotion.
- Claiming security certifications that have not been obtained.
- Adding a backdoor, key escrow, or lawful-intercept mechanism.
- Skipping the audit gate to meet a date.
