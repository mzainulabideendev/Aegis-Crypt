# Fuzz targets

These targets exercise panic-freedom and basic invariants. They are **not** part
of the workspace build, the MSRV gate, or the default CI job; fuzzing requires a
nightly toolchain and the `cargo-fuzz` runner.

```sh
cargo +nightly install cargo-fuzz
cargo +nightly fuzz run aead_open
cargo +nightly fuzz run format_version
cargo +nightly fuzz run container_v1
cargo +nightly fuzz run key_recovery
```

Or run bounded campaigns through the Phase 10 helper:

```sh
FUZZ_SECONDS=60 scripts/security/run-fuzz-campaigns.sh
```

| Target | Invariant |
|---|---|
| `aead_open` | Arbitrary ciphertext/nonce input never panics; failure is a typed error. |
| `format_version` | The 4-byte decoder never panics, rejects `0.x`, and round-trips accepted values. |
| `container_v1` | Header, record, and manifest parsers remain panic-free and accepted structures re-encode canonically. |
| `key_recovery` | Password-envelope, recipient-envelope, and backup parsers are bounded and panic-free. |

These targets are harnesses, not evidence that a fuzzing campaign has been run.
Record corpus, duration, and findings before treating fuzz validation as
complete. The Phase 10 report records that the harnesses were reviewed and one
stale target was repaired, but that no campaign was executed on the validation
host because `cargo-fuzz` and a nightly toolchain were unavailable.
