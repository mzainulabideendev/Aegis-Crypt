# Phase 10 Reproducible Security Test Cases

- **Status:** Reference for reproducing the requested Phase 10 evidence.
- **Date:** 2026-12-03
- **Related:** [`PHASE_10_SECURITY_VALIDATION_REPORT.md`](PHASE_10_SECURITY_VALIDATION_REPORT.md),
  [`PHASE_10_VULNERABILITY_REGISTER.md`](PHASE_10_VULNERABILITY_REGISTER.md)

> Reproducing these tests confirms the recorded behaviours on your build. It does
> **not** turn them into a security proof or an audit. AegisCrypt remains
> unreleased, unaudited, and not production-ready.

## Prerequisites

- Rust stable with `cargo` (validated with 1.100.1; current MSRV is 1.87).
- Run from the repository root.
- On Windows, add Cargo to `PATH` if it is not already there, for example:
  `$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"`.

Optional tools, reported as **skipped** when absent (a skip is not a pass):

- `cargo-audit` — dependency advisories;
- `cargo-deny` — licenses, bans, sources;
- `cargo-fuzz` plus a nightly toolchain — coverage-guided fuzzing;
- `miri` / AddressSanitizer — dynamic memory safety.

## 1. Baseline quality gates

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
```

Expected: all succeed. On Windows PowerShell, Cargo may write progress to stderr;
inspect the `test result:` lines rather than the shell's exit code alone.

## 2. Full security suite

```sh
cargo test -p aegis-security-tests --locked --all-features
```

Expected on the validation host: **70 passed, 0 failed, 1 ignored**. The ignored
test is the timing harness. Passing tests are behavioural evidence only.

## 3. Individual suites

Each command is standalone and uses only public APIs unless noted.

| Area | Command | Representative tests |
|---|---|---|
| Primitive misuse | `cargo test -p aegis-security-tests --test primitive_adversarial` | empty plaintext; single-bit ciphertext/nonce/AAD tamper; algorithm mismatch; nonce exhaustion/uniqueness; key-wrap binding; open does not consume nonce state |
| Format parsers | `cargo test -p aegis-security-tests --test format_adversarial` | header/record/manifest truncation; noncanonical fields; allowlists; property round-trips; deterministic malformed corpus |
| File engine | `cargo test -p aegis-security-tests --test file_engine` | empty/one-byte files; wrong password; corruption/truncation/trailing data; cancellation; output publication; folder round-trip |
| Recipient files | `cargo test -p aegis-security-tests --test file_recipient` | wrong recipient key/identifier; reorder/duplicate/missing/truncated records; tamper |
| Messaging | `cargo test -p aegis-security-tests --test messaging_protocol` | empty payload; size limits; replay/reorder/truncation/downgrade; wrong session; close; rotation; rekey threshold; age/skew; malformed corpus; handshake state |
| Streaming | `cargo test -p aegis-security-tests --test streaming_adversarial` | empty stream; truncation; duplicate/out-of-order; stream ID/length binding; invalid configs; resume |
| Key lifecycle | `cargo test -p aegis-security-tests --test key_lifecycle` | rotation/revocation/compromise; expiry/not-yet-valid; password/recipient envelopes; backup/restore; sealed private export; public export integrity |
| Concurrency | `cargo test -p aegis-security-tests --test concurrency` | nonce uniqueness under concurrency; atomic counter reservations; independent sessions/files; cross-session isolation |
| Interoperability | `cargo test -p aegis-security-tests --test interoperability` | SHA-2/SHA-3/HMAC; RFC 5869 HKDF; RFC 7748 X25519; NIST ACVP ML-KEM-768; frozen v1 file vector |
| FFI boundary | `cargo test -p aegis-security-tests --test ffi_boundaries` | ABI version/status names; null/zero-length; invalid UTF-8/NUL/oversized password; invalid chunk size; existing output; null recipient pointers |
| Differential backends | `cargo test -p aegis-security-tests --test differential_backends` | byte-for-byte AES-256-GCM and XChaCha20-Poly1305 agreement; direct-backend AAD/nonce substitution rejection |
| Memory-safety guardrails | `cargo test -p aegis-security-tests --test memory_safety` | `unsafe` confinement; compile-time `forbid(unsafe_code)` / `deny(unsafe_code)` |

## 4. Timing assessment (manual, indicative)

```sh
cargo test -p aegis-security-tests --locked --test timing_sidechannel -- --ignored --nocapture
```

Recorded on the validation host (Windows x86_64, rustc 1.100.1, median of 9
batches × 4096, XChaCha20-Poly1305):

| Path | Median |
|---|---|
| success | 594.56 ms |
| bad tag | 311.40 ms |
| wrong AAD | 273.62 ms |
| max/min ratio | 2.17 |

Treat this as a gross-divergence smoke check, not a constant-time proof. Results
depend on the compiler, CPU, cache state, and build profile.

## 5. Fuzzing

Requires nightly, `cargo-fuzz`, and a working C/clang toolchain.

```sh
cargo +nightly install cargo-fuzz
cd fuzz
cargo +nightly fuzz build
cargo +nightly fuzz run aead_open -- -max_total_time=60
cargo +nightly fuzz run format_version -- -max_total_time=60
cargo +nightly fuzz run container_v1 -- -max_total_time=60
cargo +nightly fuzz run key_recovery -- -max_total_time=60
```

Or use the helper:

```sh
FUZZ_SECONDS=60 scripts/security/run-fuzz-campaigns.sh
```

On the validation host these were **not run** because `cargo-fuzz`, nightly,
`clang`, and `dlltool` were unavailable. Record corpus path, duration, coverage,
crashes, and any minimized reproducer when you run them.

## 6. Dependency scanning

```sh
cargo audit
cargo deny check
```

or run the repository scripts, which skip absent tools explicitly:

```sh
scripts/security/run-security-suite.sh        # bash
powershell -File scripts/security/run-security-suite.ps1 -Timing
```

CI also runs `security-audit` and `dependency-and-license-check`. Capture the job
result and the advisory-database timestamp; do not report an unrun scan as a pass.

## 7. Recording a retest

When closing a register entry, record:

1. commit hash and dirty/clean state;
2. exact command and test name;
3. toolchain, OS, and architecture;
4. observed result, including skips;
5. any new regression test added.

Deterministic test input uses the fixed SplitMix64 stream in
`crates/aegis-security-tests/tests/common/mod.rs`. It is reproducible but not
cryptographic; do not treat its output as a security claim.
