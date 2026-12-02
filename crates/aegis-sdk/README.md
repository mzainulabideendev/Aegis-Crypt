# Rust facade (unreleased)

`aegis-sdk` re-exports the safe file and folder operations from `aegis-file`.
It does not expose raw AEAD keys, nonces, or caller-selected algorithms.

```toml
[dependencies]
aegis-sdk = { path = "../../crates/aegis-sdk" }
```

See the crate rustdoc and
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) for examples,
versioning, errors, support limitations, migration, and release criteria. The
crate is not published; the underlying file and hybrid recipient profiles
remain implementation drafts.
