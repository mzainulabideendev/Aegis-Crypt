# Fuzz targets

These targets exercise panic-freedom and basic invariants. They are **not**
part of the workspace build, the MSRV gate, or CI in Phase 2B; fuzzing requires
a nightly toolchain and the `cargo-fuzz` runner.

```sh
cargo +nightly install cargo-fuzz
cargo +nightly fuzz run aead_open
cargo +nightly fuzz run format_version
cargo +nightly fuzz run container_v1
```

| Target | Invariant |
|---|---|
| `aead_open` | Arbitrary ciphertext/key/nonce/AAD never panics; failure is a typed error. |
| `format_version` | The 4-byte decoder never panics, rejects `0.x`, and round-trips accepted values. |
| `container_v1` | Header, record, and manifest parsers remain panic-free and accepted structures re-encode canonically. |

These targets are harnesses, not evidence that a fuzzing campaign has been run.
Record corpus, duration, and findings before treating fuzz validation as complete.
