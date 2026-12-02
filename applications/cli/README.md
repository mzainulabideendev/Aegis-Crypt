# AegisCrypt CLI (unreleased)

Build locally with `cargo build -p aegis-cli`. The executable supports
password-based single-file operations:

```text
AEGIS_PASSWORD=<secret> aegis encrypt input.bin input.bin.agc
AEGIS_PASSWORD=<secret> aegis decrypt input.bin.agc restored.bin
```

The CLI returns non-zero on any failure and never overwrites an existing
destination. It accepts the password only through `AEGIS_PASSWORD` in this
draft; process environments may be exposed to process inspection, child
processes, or diagnostics. Do not put secrets in shell history. Prefer a
reviewed OS secret manager before use in an application.

Recipient operations and folder operations are currently available through the
Rust API but are not exposed by this CLI. This CLI and the underlying file
format are not independently reviewed or production-ready. See
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md).
