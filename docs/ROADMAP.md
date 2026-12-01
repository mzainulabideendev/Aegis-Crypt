# Roadmap

- **Status:** Phase 0 complete; Phase 1 awaiting approval
- **Date:** 2026-12-01
- **Principle:** no phase begins until the previous phase's exit criteria are met
  and the next step is approved (see [`ADR-0007`](adr/ADR-0007-docs-first-phase-gates.md)).

This roadmap is a plan, not a promise. Dates are intentionally absent; scope and
quality gates matter more than deadlines. Anything marked "planned" does not exist
yet.

## Status summary

| Phase | Name | Status |
|---|---|---|
| 0 | Project foundation and research charter | **Complete** (documents only) |
| 1 | Workspace validation and `aegis-core` hardening | **Awaiting approval** |
| 2 | Production primitives (`aegis-primitives`) | Not started |
| 3 | Key derivation and encapsulation | Not started |
| 4 | Container format and file encryption | Not started |
| 5 | Streaming and messaging | Not started |
| 6 | Key management and C ABI | Not started |
| 7 | Language SDKs | Not started |
| 8 | Applications | Not started |
| 9 | Audit and release readiness | Not started |
| 10 | 1.0 release | Not started |

### Note on pre-existing scaffolding

A Cargo workspace, ten placeholder crates, an initial `aegis-core`, tests, and a CI
workflow already existed before the formal Phase 0 gate. That content is preserved.
It is treated as **unapproved pre-Phase-1 work**: Phase 1 formally validates and
hardens it. Its existence is not evidence that Phase 1 is complete.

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

## Phase 1 — Workspace validation and `aegis-core` hardening (awaiting approval)

**Goal:** make the existing scaffold trustworthy as a foundation, without adding
cryptographic primitives.

Planned work:

1. Re-run and fix the full toolchain gate: `fmt`, `clippy -D warnings`, tests,
   docs, MSRV 1.75.
2. Review every existing `aegis-core` type and test against the Phase 0 documents.
3. Add lints forbidding `unwrap`/`expect`/`panic` in library crates where feasible.
4. Add property tests for `SecretBytes`, `FormatVersion`, and `AlgorithmId`.
5. Add a CI check that production crates do not depend on `research/`.
6. Confirm CI actions are pinned and least-privilege; fix the audit invocation.
7. Ensure the crate manifests, descriptions, and README match reality.
8. Resolve the encoding artifacts in existing source comments (replacement
   characters) without changing behavior.

**Exit criteria:** all CI jobs green on supported toolchains; no placeholder crate
claims functionality it lacks; the documentation checks enforce Phase 0 rules.

## Phase 2 — Production primitives (`aegis-primitives`)

**Goal:** wrap reviewed implementations behind narrow, misuse-resistant APIs.

Planned work:

- AEAD wrappers: XChaCha20-Poly1305, AES-256-GCM
- Hash wrappers: SHA-256/512, SHA-3
- HMAC, HKDF prerequisite APIs
- Known-answer tests and negative tests
- Fuzz targets for decoders and tag handling
- Precise parameter and limit documentation

**Exit criteria:** every primitive has KATs, negative tests, documented limits,
and two-reviewer approval; no custom primitive implementations.

## Phase 3 — Key derivation and encapsulation (`aegis-kdf`, `aegis-kem`)

**Goal:** password stretching and hybrid post-quantum key establishment.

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

Planned work:

- Windows CNG/DPAPI, macOS Keychain, Linux Secret Service, Android Keystore, iOS
  Keychain integrations
- Key lifecycle: create, rotate, back up, delete
- C ABI with ownership rules, error codes, and panic containment
- FFI fuzzing and memory-safety review

**Exit criteria:** platform integration tests, ABI documented and versioned, no
panic across FFI.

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
