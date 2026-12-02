# C ABI (unreleased)

`aegis-ffi` builds `cdylib`, `staticlib`, and `rlib` targets. Its public header
is `include/aegis.h`; keep the header and binary from the same exact source
revision. The ABI is versioned independently from the encrypted container.

```text
cargo build --release -p aegis-ffi
```

The ABI accepts UTF-8 paths, bounded password bytes, and fixed-size recipient
key buffers. C pointers must be valid for the duration of a call; invalid
pointers cannot be made safe by Rust-side checks. See
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) for all symbols,
error codes, binding setup, compatibility probes, and the no-publish release
gates. No native package or binary is distributed.
