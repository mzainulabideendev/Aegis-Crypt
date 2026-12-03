# Fuzzing Results

- **Status:** Harnesses exist; **no coverage-guided campaign has been completed on
  the preparation host**. No crash, coverage, or execution-time result is claimed.
- **Related:** [`../../fuzz/README.md`](../../fuzz/README.md),
  [`../../docs/PHASE_10_SECURITY_VALIDATION_REPORT.md`](../../docs/PHASE_10_SECURITY_VALIDATION_REPORT.md),
  [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md)

> An unrun fuzzer is not a pass. Harness presence is not fuzzing evidence. Do not
> report a campaign until it has actually run and the corpus, duration, and result
> are recorded.

## 1. Harnesses

| Target | Invariant | Code |
|---|---|---|
| `aead_open` | Arbitrary ciphertext/nonce/context never panics; failure is a typed error | `fuzz/fuzz_targets/aead_open.rs` |
| `format_version` | 4-byte version decoder never panics; rejects `0.x`; round-trips accepted values | `fuzz/fuzz_targets/format_version.rs` |
| `container_v1` | Header/record/manifest parsers remain panic-free and accepted structures re-encode canonically | `fuzz/fuzz_targets/container_v1.rs` |
| `key_recovery` | Password-envelope, recipient-envelope, and backup parsers are bounded and panic-free | `fuzz/fuzz_targets/key_recovery.rs` |

The targets are a separate Cargo workspace and do not enter the production
lockfile or MSRV gate.

## 2. Campaign status

| Item | Status |
|---|---|
| Toolchain (nightly) | Not installed on preparation host |
| `cargo-fuzz` | Not installed |
| `clang` / `dlltool` | Not available |
| Build of fuzz workspace | **Blocked locally** |
| Campaign executed | **No** |
| Corpus committed | **No** (ignored) |
| Coverage measured | **No** |
| Crashes found | **None recorded — because no campaign ran** |
| CI `fuzz-smoke` job | Configured; first result not captured |

The Phase 10 `aead_open` target was repaired to use the public managed API, and a
`key_recovery` target was added. That is source work, not a campaign result.

## 3. Deterministic malformed-input evidence

Separately from fuzzing, Phase 10 ran fixed adversarial corpora:

- `format_adversarial::deterministic_adversarial_corpus_never_panics_in_any_parser`
- `messaging_protocol::malformed_frame_corpus_never_panics_and_does_not_poison_valid_frames`
- primitive bit-flip/truncation/oversize boundaries
- FFI null/length/UTF-8 boundaries

These passed on the preparation host. They are fixed-corpus tests, **not**
coverage-guided fuzzing.

## 4. How to run a campaign

```sh
cargo +nightly install cargo-fuzz
cd fuzz
cargo +nightly fuzz build
cargo +nightly fuzz run aead_open -- -max_total_time=3600
cargo +nightly fuzz run format_version -- -max_total_time=3600
cargo +nightly fuzz run container_v1 -- -max_total_time=3600
cargo +nightly fuzz run key_recovery -- -max_total_time=3600
```

Or bounded:

```sh
FUZZ_SECONDS=60 scripts/security/run-fuzz-campaigns.sh
```

CI runs a short `fuzz-smoke` job (build plus 30 seconds per target). A short smoke
run is not a full campaign.

## 5. Reporting template

When a campaign runs, record:

```text
Date:
Commit:
Toolchain / target:
Target:
Command:
Duration:
Corpus start size / final size:
Coverage (if measured):
Executions:
Crashes / hangs / timeouts:
Minimized reproducer path:
Finding ID (if any):
Fix commit and verification:
```

Add minimized reproducers to the regression corpus and the findings register. Do
not delete crash artifacts.

## 6. Limitations

- No campaign result exists.
- The FFI boundary, key-store platform paths, and full file engine are not covered
  by the current targets.
- Coverage-guided fuzzing cannot find most logic or cryptographic design flaws.
- Fuzzing does not replace independent review.
