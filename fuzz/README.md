# Fuzz targets

These targets exercise panic-freedom and basic invariants. They are **not**
part of the workspace build, the MSRV gate, or CI in Phase 2B; fuzzing requires
a nightly toolchain and the `cargo-fuzz` runner.

```sh
cargo +nightly install cargo-fuzz
cargo +nightly fuzz run aead_open
cargo +nightly fuzz run format_version
```

| Target | Invariant |
|---|---|
| `aead_open` | Arbitrary ciphertext/key/nonce/AAD never panics; failure is a typed error. |
| `format_version` | The 4-byte decoder never panics, rejects `0.x`, and round-trips accepted values. |

Coverage is limited to what exists in Phase 2B. Container decoders and full
format parsing arrive in Phase 4 and must add their own targets.
