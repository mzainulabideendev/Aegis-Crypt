# Requested Phase 10 — Security Validation and Adversarial Testing

- **Status:** Validation program implemented; assessment is **evidence only**.
  Dynamic campaigns, dependency scanning on this host, and independent review
  remain pending.
- **Date:** 2026-12-03
- **Scope:** compiled public interfaces of the workspace crates, source-level
  unsafe-code constraints, differential agreement with RustCrypto backends,
  interoperability vectors, and fuzz harnesses.
- **Related:**
  [`ROADMAP.md`](ROADMAP.md),
  [`PHASE_10_VULNERABILITY_REGISTER.md`](PHASE_10_VULNERABILITY_REGISTER.md),
  [`PHASE_10_REPRODUCIBLE_TESTS.md`](PHASE_10_REPRODUCIBLE_TESTS.md),
  [`../SECURITY.md`](../SECURITY.md),
  [`../specifications/THREAT_MODEL.md`](../specifications/THREAT_MODEL.md),
  [`../specifications/PRODUCTION_VS_EXPERIMENTAL.md`](../specifications/PRODUCTION_VS_EXPERIMENTAL.md)

> **This is not a security proof, not an independent audit, and not a production
> readiness statement.** Passing tests demonstrate that specific, enumerated
> behaviours held on one host in one build. They do not establish that AegisCrypt
> is cryptographically secure, free of side channels, or safe for real data. The
> project remains unreleased, unaudited, and **not production-ready**.

The requested Phase 10 milestone differs from the repository's numbered roadmap
Phase 10 (1.0 release). This document covers only the requested adversarial
validation program. No release gate in [`ROADMAP.md`](ROADMAP.md) is closed by
it.

## 1. What was validated

The program exercises the **compiled implementation**, not only source
intentions, through the public APIs of:

- `aegis-primitives` — managed AEAD, nonce sequencing, AAD contexts, key wrapping;
- `aegis-format` — header, record, and manifest parsers and encoders;
- `aegis-file` — password and recipient file/folder engines;
- `aegis-message` — Noise `XX` handshake, transport framing, epochs, replay and
  age checks;
- `aegis-stream` — chunked stream sender/receiver, resume checkpoints;
- `aegis-keymanager` — rotation, revocation, expiry, envelopes, backups, exports;
- `aegis-kem` — hybrid encapsulation/decapsulation and KATs;
- `aegis-ffi` — C ABI pointer/length/status boundaries;
- `aegis-sdk` — facade-level smoke tests (covered by workspace tests).

The new non-published package `crates/aegis-security-tests` (`publish = false`)
contains the adversarial suites. It adds no production dependency and no new
external dev-dependency beyond the workspace-pinned `aead`, `aes-gcm`,
`chacha20poly1305`, `hex`, `rand_core`, and `zeroize`.

## 2. Method

| Layer | Method | What it can show | What it cannot show |
|---|---|---|---|
| Behavioural tests | Public-API integration tests with deterministic adversarial corpora | Specific invalid inputs are rejected fail-closed | Absence of all bugs |
| Property tests | Seeded deterministic PRNG loops over sizes/fields | Invariants hold for sampled inputs | Universal correctness |
| Differential tests | Byte-for-byte comparison with direct RustCrypto AEAD backends | Wrapper framing matches the reviewed backend for tested paths | Wrapper design is sound |
| Interoperability tests | Published KATs (RFC 5869, RFC 7748, NIST ACVP ML-KEM-768) and frozen v1 file vectors | Standards/format agreement for those vectors | General interoperability |
| Fuzz harnesses | `libFuzzer` targets for AEAD open and parsers | Panic-freedom for a corpus once a campaign runs | Completed campaign coverage (none run here) |
| Memory-safety guardrails | Source scan for `unsafe` and crate-level denials | Accidental new `unsafe` fails the suite | Dynamic UB detection (Miri/ASan not run) |
| Timing assessment | Coarse black-box median batches | Gross path-dependent timing divergence | Microarchitectural constant-time proof |
| Dependency scanning | `cargo-audit` / `cargo-deny` in CI | Known advisories and policy violations | Local execution on this host (tools absent) |

## 3. Environment and actual results

- Host: Windows 10.0.26300 (x86_64-pc-windows-gnu).
- Toolchain: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`.
- MSRV toolchain present: `1.75.0-x86_64-pc-windows-gnu`.
- Commands and observed results:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass (exit 0) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Pass (exit 0) |
| `cargo test --workspace --all-features --locked` | Pass; all workspace suites and doc-tests succeeded |
| `cargo test -p aegis-security-tests --locked --all-features` | **70 passed, 0 failed, 1 ignored** |
| `cargo test -p aegis-security-tests --test timing_sidechannel -- --ignored --nocapture` | Pass; indicative only (see §6) |
| `cargo audit` | **Not run** — `cargo-audit` is not installed on this host; delegated to CI |
| `cargo deny check` | **Not run** — `cargo-deny` is not installed on this host; delegated to CI |
| `cargo +nightly fuzz build` / `cargo fuzz run` | **Not run** — no nightly toolchain, no `cargo-fuzz`, no `clang`/`dlltool`; fuzz compilation is blocked on this host |
| Miri / AddressSanitizer | **Not run** — no confirmed `miri` component or nightly sanitizer setup |

The ignored timing test is deliberately excluded from the default suite because
wall-clock measurements are noisy and environment-dependent. It ran in the debug
test profile, not an optimized release build.

## 4. Test matrix and results

Each row names the suite and the tests that implement the required category. All
listed non-ignored tests passed.

| Requirement | Suite / representative tests | Result |
|---|---|---|
| Unit/integration tests | Entire workspace suite plus `aegis-security-tests` | Pass |
| Empty-message / empty-file | `primitive_adversarial::aead_accepts_empty_plaintext...`; `file_engine::empty_and_one_byte_files_roundtrip...`; `streaming_adversarial::empty_stream_is_exactly_one_final_chunk`; `messaging_protocol::empty_payload_roundtrips...` | Pass |
| Invalid tag / AAD | `primitive_adversarial::aead_rejects_every_single_bit_ciphertext_change`, `aead_rejects_changed_aad_components`; `differential_backends::direct_backend_rejects_wrapper_aad_or_nonce_substitution` | Pass |
| Corrupted ciphertext | `primitive_adversarial` bit-flip/nonce/truncation tests; `file_engine::wrong_password_corruption_truncation_and_trailing_data_are_rejected`; `file_recipient::recipient_container_rejects_reordering...` | Pass |
| Truncation / reordering | `format_adversarial` truncation-at-every-boundary tests; `file_recipient` reorder/duplicate/missing; `streaming_adversarial::truncated_stream...`, `duplicate_and_out_of_order_chunks...`; `messaging_protocol::replay_reordering_truncation...` | Pass |
| Nonce misuse / exhaustion | `primitive_adversarial::nonce_sequence_is_monotonic_and_fails_closed_at_the_limit`, `aead_nonce_collision_does_not_occur...`, `repeated_open_attempts_do_not_consume_encryption_nonce_state`; `concurrency::concurrent_managed_key_operations_never_reuse_a_nonce`, `atomic_counter_reservation_pattern...` | Pass |
| Malformed input | `format_adversarial::deterministic_adversarial_corpus_never_panics_in_any_parser`; `messaging_protocol::malformed_frame_corpus_never_panics...`; `primitive_adversarial` boundary-length tests; `ffi_boundaries` null/length tests | Pass |
| File-format parser | `format_adversarial` header/record/manifest strictness, noncanonical rejection, property round-trips, size limits | Pass |
| Protocol state machine | `messaging_protocol::handshake_state_and_version_checks_fail_closed`, `wrong_session_and_close_state_fail_closed`, `rotation_advances_epoch...`, `rekey_threshold_blocks_application_data...`; `streaming_adversarial` sender/receiver config and resume tests | Pass |
| Downgrade / replay | `messaging_protocol::replay_reordering_truncation_and_downgrade_are_rejected`; version rejection in `primitive_adversarial` and `format_adversarial` | Pass |
| Key rotation / recovery | `key_lifecycle::rotation_revocation_and_compromise_are_fail_closed`, `expired_and_not_yet_valid_keys_are_rejected`; `backup`, `password_envelope`, `recipient_envelope`, `sealed_private_export`, `public_export` tests; `messaging_protocol` rotation/rekey; `streaming_adversarial::resume_checkpoints...` | Pass |
| Concurrency | `concurrency::concurrent_sessions_remain_independent`, `concurrent_file_encryption_produces_independent_containers`, `sending_the_same_ciphertext_to_two_peers_cannot_cross_open` | Pass |
| Differential testing | `differential_backends::managed_aead_matches_direct_rustcrypto_backends_byte_for_byte` for AES-256-GCM and XChaCha20-Poly1305 | Pass |
| Property-based testing | Seeded deterministic property loops in `primitive_adversarial`, `format_adversarial` (headers and manifests), nonce uniqueness | Pass |
| Cryptographic interoperability | `interoperability::sha2_sha3_and_hmac_match_public_vectors`, `hkdf_matches_rfc_5869_test_case_1`, `x25519_matches_rfc_7748_shared_secret`, `ml_kem_768_matches_the_nist_acvp_encapsulation_vector`, `frozen_v1_file_vectors_decrypt...` | Pass |
| FFI boundary | `ffi_boundaries` ABI version/status names, null/zero-length, invalid UTF-8/NUL/oversized passwords, invalid chunk size, existing output, recipient null pointers | Pass |
| Memory-safety guardrails | `memory_safety::unsafe_code_is_confined...`, `crates_keep_compile_time_unsafe_denials` | Pass after remediation (§5, AC-10-001) |
| Timing / side channel | `timing_sidechannel::aead_open_success_and_failure_paths...` (ignored by default) | Pass, indicative only |
| Fuzzing | `fuzz/fuzz_targets/{aead_open,format_version,container_v1,key_recovery}.rs` and helper script | Harnesses present; **no campaign executed** |
| Dependency scanning | CI `security-audit` and `dependency-and-license-check` jobs | Configured; **not run locally** |

## 5. Findings

Findings are tracked in the
[`PHASE_10_VULNERABILITY_REGISTER.md`](PHASE_10_VULNERABILITY_REGISTER.md). No
Critical, High, or Medium product vulnerability was identified by this program.
The two code-level issues found were low-severity hardening/test-infrastructure
defects; the rest are validation gaps that limit confidence rather than
demonstrated exploitable flaws.

### AC-10-001 — `aegis-kem` lacked a compile-time `unsafe` denial (Low, fixed)

- **Evidence:** `memory_safety::crates_keep_compile_time_unsafe_denials` failed
  before the change because `crates/aegis-kem/src/lib.rs` did not contain
  `#![forbid(unsafe_code)]`. The crate contained no `unsafe` block at the time.
- **Impact:** a future accidental `unsafe` block in this cryptographic-composition
  crate would not be rejected at compile time, weakening the project's
  defense-in-depth posture.
- **Remediation:** added `#![forbid(unsafe_code)]` to `aegis-kem`.
- **Retest:** the memory-safety suite now passes, and the workspace builds and
  tests cleanly. Status: **fixed and retested**.

### AC-10-002 — `aead_open` fuzz target referenced a non-public/stale API (Low, fixed in source)

- **Evidence:** `fuzz/fuzz_targets/aead_open.rs` imported `aegis_primitives::open`,
  which is not part of the public managed-AEAD API used by the tests, so the
  target could not have compiled against the current crate.
- **Impact:** the fuzz harness would fail to build, leaving the AEAD path without
  a working harness. This is test-infrastructure risk, not a shipped-code defect.
- **Remediation:** rewrote the target against `AeadKey::restore`,
  `ManagedCiphertext::from_parts`, `AeadContext`, and `AeadKey::open`. Added a
  `key_recovery` target for envelope/backup parsing.
- **Retest:** the public APIs used by the rewritten target are exercised by the
  compiling security suite. The fuzz package itself was **not built** on this host
  (missing `cargo-fuzz`, nightly, `clang`/`dlltool`). Status: **fixed in source;
  build retest pending in an environment with the fuzz toolchain**.

### AC-10-003 — Timing coverage is limited to one algorithm and one host (Informational, open)

- **Evidence:** the timing harness measures only XChaCha20-Poly1305 AEAD open on
  this Windows host. AES-256-GCM, key-wrap, KDF, and higher-level paths were not
  measured. Measured medians were success 594.56 ms, bad tag 311.40 ms, wrong AAD
  273.62 ms (9 batches × 4096), max/min ratio 2.17.
- **Impact:** the observed success/failure asymmetry is consistent with allocation
  and error-path differences, not secret-dependent branching, but this harness
  cannot distinguish them. No conclusion about AES-GCM or hardware-accelerated
  paths can be drawn.
- **Remediation:** treat timing results as indicative; add per-algorithm,
  multi-platform, and statistical (not threshold-only) measurement before
  claiming constant-time behaviour. Status: **open**.

### AC-10-004 — No fuzzing campaign was executed (Informational, open)

- **Evidence:** harnesses, a bounded-campaign script, and a CI `fuzz-smoke` job
  (build plus 30-second campaigns per target) exist, but `cargo-fuzz`, nightly,
  `clang`, and `dlltool` are unavailable on the validation host, so no corpus was
  grown locally and no campaign duration/coverage is recorded here.
- **Impact:** panic-freedom and parser robustness are supported only by
  deterministic malformed corpora, not by coverage-guided fuzzing.
- **Remediation:** run `FUZZ_SECONDS=... scripts/security/run-fuzz-campaigns.sh`
  in a Linux/nightly environment and record corpus, duration, coverage, and
  findings. Status: **open**.

### AC-10-005 — Dynamic memory-safety tooling was not run (Informational, open)

- **Evidence:** Miri and AddressSanitizer were unavailable. The memory-safety suite
  is a source-level guardrail only.
- **Impact:** undefined behaviour in `unsafe` boundary modules (FFI, Windows
  platform code) is not dynamically checked by this program.
- **Remediation:** run `cargo +nightly miri test` on crates with testable unsafe
  paths and ASan builds of the FFI boundary; document results. Status: **open**.

### AC-10-006 — Dependency vulnerability scanning was delegated to CI (Informational, open locally)

- **Evidence:** `cargo-audit` and `cargo-deny` are not installed locally. CI
  contains `security-audit` and `dependency-and-license-check` jobs.
- **Impact:** no local advisory snapshot was produced for this assessment; CI
  status at the time of writing was not captured.
- **Remediation:** record CI run IDs and advisory-database timestamps when the
  pipeline runs; do not treat an unrun scan as a pass. Status: **open**.

## 6. Compiler, cache, timing, and hardware-specific observations

### Compiler behaviour

- The release profile in `Cargo.toml` uses `opt-level = 3`, `lto = "thin"`,
  `codegen-units = 1`, and `panic = "unwind"`. The C ABI catches unwinding panics
  and converts them to an error status.
- All behavioural tests, including the timing harness, ran in the **debug/test
  profile** (`unoptimized`, `debuginfo`). They say nothing about release-code
  generation, inlining, vectorization, or constant-time properties under
  optimization.
- No `target-cpu=native`, `-C target-feature`, overflow-check toggle, or
  sanitizer build was used. Compiler-induced secret-dependent branches were not
  inspected at the assembly level.
- Thin LTO and single codegen unit reduce cross-unit specialization surprises, but
  this is a configuration choice, not a verified property.

### Cache and timing

- The AEAD open success path was roughly 2× the cost of the two failure paths in
  the median-batch measurement. This is expected when the success path allocates
  and copies plaintext while failure paths return early; the measurement does not
  isolate cache state, branch prediction, or compiler-inserted code.
- No L1/L2/L3 cache-timing experiment, prefetch analysis, cache-set
  classification, or hardware performance-counter study was performed.
- The timing harness uses wall-clock medians only. It is not a statistical
  constant-time test (for example, dudect) and has no confidence intervals.

### Hardware-specific paths

- AES-256-GCM and XChaCha20-Poly1305 are provided by RustCrypto crates. Whether a
  given build selects AES-NI/PCLMUL, AVX2, AVX-512, or portable fallback code
  depends on the backend and target CPU; this program did not disassemble or
  benchmark each dispatch path.
- No ARMv8 Crypto Extensions, Apple Silicon, RISC-V, or 32-bit hardware path was
  tested. The Windows host exercised the x86_64 Windows GNU build only.
- Hardware key stores (TPM, HSM, Secure Enclave, Android Keystore) and
  fault-injection behaviour were not exercised.
- The managed API uses a per-key counter nonce. The tests confirm monotonicity,
  uniqueness across 4096 operations, and fail-closed exhaustion; they do not prove
  atomicity of counter reservation against a hostile or rollback-capable storage
  provider. That remains a documented deployment requirement.
- No conclusion is drawn about compiler auto-vectorization, constant-time
  code generation, or CPU-specific AES/SHA extensions on other targets.

## 7. Coverage and limitations

This program **did not**:

- perform an independent cryptographic or protocol review;
- complete a coverage-guided fuzzing campaign;
- run Miri, ASan, TSan, or Valgrind;
- run `cargo-audit` or `cargo-deny` on this host;
- test on Linux, macOS, ARM, or 32-bit targets;
- test hardware-backed key stores, TPMs, HSMs, or OS keyring behavior beyond the
  compiled Windows path;
- test network transport, packet loss, or adversarial schedulers;
- validate the recipient/hybrid construction against an independent
  implementation;
- measure power, electromagnetic, or fault-injection behaviour;
- establish that any dependency is audited or vulnerability-free.

The deterministic PRNG in `tests/common/mod.rs` is a SplitMix64 stream used only
for reproducible test input. It is not a cryptographic generator and its output
must not be interpreted as security evidence.

## 8. Reproduction

See [`PHASE_10_REPRODUCIBLE_TESTS.md`](PHASE_10_REPRODUCIBLE_TESTS.md) for the
exact commands, test names, environment assumptions, and expected outcomes. The
short version:

```sh
cargo test -p aegis-security-tests --locked --all-features
cargo test -p aegis-security-tests --locked --test timing_sidechannel -- --ignored --nocapture
scripts/security/run-security-suite.sh   # optional tooling is skipped, not passed
FUZZ_SECONDS=60 scripts/security/run-fuzz-campaigns.sh
```

## 9. Assessment conclusion

Within the tested build and host, the compiled implementation rejected the
enumerated malformed, corrupted, truncated, reordered, replayed, downgraded,
mis-keyed, and mis-contextualized inputs, and matched the reviewed RustCrypto
backends and published vectors for the tested paths. Two low-severity
hardening/test-infrastructure defects were fixed, and a stale fuzz target was
repaired. The remaining gaps—no fuzz campaign, no dynamic memory-safety run, no
local dependency scan, limited timing coverage, and no independent review—mean
this is **validation evidence, not an assurance**.

AegisCrypt remains unreleased, unaudited, and **not production-ready**. Do not
protect real data with it.
