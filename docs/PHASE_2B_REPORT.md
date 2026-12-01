# Phase 2B Report — Workspace Validation and Primitive Wrappers

- **Date:** 2026-12-01
- **Status:** Implementation complete; independent review and CI execution pending
- **Scope:** workspace validation, `aegis-core` hardening, reviewed primitive
  wrappers, tests, fuzz targets, and documentation
- **Related:** [`ROADMAP.md`](ROADMAP.md), [`ADR-0003`](adr/ADR-0003-reviewed-primitives-only.md),
  [`ADR-0009`](adr/ADR-0009-phase-2-research-rejections.md),
  [`ADR-0010`](adr/ADR-0010-primitive-backends.md)

> This report records engineering evidence. It is not an audit, and it does not
> make a production-readiness claim.

This is a historical Phase 2B snapshot. The requested cryptographic-core work
completed later is described in
[`PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md`](PHASE_4_CRYPTOGRAPHIC_CORE_REPORT.md);
that work does not close the independent-review gate.

## 1. Work completed

| # | Roadmap item | Result |
|---|---|---|
| 1 | Toolchain gate: `fmt`, `clippy -D warnings`, tests, docs, MSRV 1.75 | `fmt`, `clippy`, tests, docs, and build pass locally on stable; MSRV 1.75 build and tests pass locally |
| 2 | Review existing `aegis-core` types and tests | Fixed the only panic path (`FormatVersion::new` used `debug_assert!`); fields made private with `try_new` |
| 3 | Lints forbidding `unwrap`/`expect`/`panic` | Added `cfg_attr(not(test), deny(...))` to every library crate; `forbid(unsafe_code)` added |
| 4 | Property tests for `SecretBytes`, `FormatVersion`, `AlgorithmId` | Added `crates/aegis-core/tests/properties.rs` with deterministic SplitMix64 inputs |
| 5 | CI research isolation, pinning, least privilege, audit invocation | Research isolation already enforced; actions pinned to commit SHAs; `contents: read` retained; audit/deny remain |
| 6 | Manifests, descriptions, encoding artifacts | Placeholder descriptions made accurate; mojibake removed from comments |
| 7 | AEAD wrappers | `aes-gcm` and `chacha20poly1305` behind one `seal`/`open` interface |
| 8 | Hash wrappers | SHA-256/512, SHA3-256/512, HMAC, HKDF |
| 9 | KATs, negative tests, fuzz targets, limits | KATs for XChaCha20-Poly1305, AES-256-GCM, SHA-2, SHA-3, HMAC, HKDF; tamper and size tests; two fuzz targets |

## 2. `aegis-core` hardening

- `FormatVersion` now has private fields, a fallible `try_new`, and
  `major()`/`minor()` accessors. The reserved `0.x` series is rejected by both
  `try_new` and `from_bytes`.
- The previous `debug_assert!` in `new` was a debug-build panic path, contrary to
  ADR-0008. It is removed.
- `SecretBytes` remains non-`Clone`/`Copy`, zeroizes on drop, and hides contents
  from `Debug`.
- No `unsafe` code and no `unwrap`/`expect`/`panic` in non-test library code.

## 3. Primitive wrappers

### AEAD

| Algorithm | Key | Nonce | Tag | Backend |
|---|---|---|---|---|
| XChaCha20-Poly1305 | 32 B | 24 B | 16 B | `chacha20poly1305` 0.10.1 |
| AES-256-GCM | 32 B | 12 B | 16 B | `aes-gcm` 0.10.3 |

`seal` returns `ciphertext || tag`; `open` returns `Zeroizing<Vec<u8>>` and maps
every authentication failure to one error. Nonce management is explicitly the
caller's responsibility; the wrappers do not detect reuse.

### Hashes, HMAC, HKDF

- SHA-256, SHA-512, SHA3-256, SHA3-512.
- HMAC over all four hashes.
- HKDF-SHA-256 and HKDF-SHA-512 with the RFC 5869 `255 * hash_len` output limit.
- HKDF output is returned in a `Zeroizing` buffer.

## 4. Test evidence

Locally executed on Windows (`x86_64-pc-windows-gnu`, `rustc` 1.100.1 and 1.75.0):

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass |
| `cargo test --workspace` | Pass |
| `cargo build --workspace` | Pass |
| `cargo doc --workspace --no-deps` with `RUSTDOCFLAGS=-D warnings` | Pass |
| `cargo +1.75.0 build --workspace --locked` | Pass |
| `cargo +1.75.0 test --workspace --locked` | Pass |
| `python scripts/ci/check_docs.py` | Pass |
| `git diff --check` | Pass |

Test counts in the two changed crates: 19 `aegis-core` unit tests, 6 property
tests, and 12 `aegis-primitives` unit tests.

Known-answer tests include:

- XChaCha20-Poly1305, `draft-irtf-cfrg-xchacha-03` Appendix A.3.1.
- AES-256-GCM, NIST GCM test case 13 (empty plaintext).
- SHA-256/SHA-512/SHA3-256/SHA3-512 of `"abc"`.
- HMAC-SHA-256, RFC 4231 test case 2.
- HKDF-SHA-256, RFC 5869 test case 1.

Negative tests cover tampered ciphertext, wrong AAD, wrong key/nonce sizes,
short ciphertext, and invalid HKDF output lengths.

## 5. Not done / limitations

- **CI was not executed on GitHub.** The workflow was updated and its YAML was
  parsed locally, but only local commands ran.
- **Fuzzing was not run.** Targets require nightly and `cargo-fuzz`.
- **No independent review.** The roadmap exit criteria require two reviewers;
  this work has none yet.
- **No audit.** No primitive or wrapper has been externally audited.
- **No benchmarks.** Performance is not measured in this phase.
- **No end-to-end encryption.** The wrappers are building blocks; format, KDF
  policy, and key management arrive in later phases.

The first MSRV attempt failed because `zeroize_derive` 1.5.0 requires the
unstable `edition2024` Cargo feature under Cargo 1.75. The derive feature was
removed (`Zeroizing` already wipes the buffer) and `zeroize` pinned to 1.8.2,
after which the 1.75 build and tests passed.

Because of the review requirement, Phase 2B is **not** marked fully complete.

## 6. Security notes

- The wrappers add no cryptography; they validate lengths and delegate.
- Nonce reuse breaks both AEADs catastrophically and is not prevented here.
- HKDF does not stretch passwords; Argon2id is a separate Phase 3 item.
- The crate remains unaudited and must not be used for real data yet.
- The research candidates from Phase 2A remain rejected and are not referenced
  by any production crate.

## 7. Next gate

Phase 3 (Argon2id parameters, HKDF key schedule, hybrid KEM) should begin only
after:

1. CI passes on stable and MSRV 1.75;
2. two reviewers approve the wrappers and KATs;
3. fuzz targets have been run for a documented period;
4. the threat model and limits documentation are updated for the new API.

Separately, the requested Phase 3 experimental-prototype track is blocked because no
Phase 2 candidate was approved for prototyping. See
[`ADR-0011`](adr/ADR-0011-phase-3-prototype-gate.md) and
[`PHASE_3_PROTOTYPE_REPORT.md`](PHASE_3_PROTOTYPE_REPORT.md). That track does not
replace the roadmap's Phase 3 above.
