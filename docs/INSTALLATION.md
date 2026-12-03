# Installation

There are **no production installers, signed release binaries, mobile app
packages, or public SDK packages** at this time. The only public distribution is
the source repository. Do not install an artifact from an unofficial mirror.

## Development-only CLI build

Requirements: Rust/Cargo and the repository's declared toolchain. From a
checkout:

```sh
cargo build -p aegis-cli --locked
cargo run -p aegis-cli -- --help
```

The CLI is a development draft. It accepts a password through the
`AEGIS_PASSWORD` environment variable; environment variables may be exposed to
other local processes, diagnostics, or shell history. Do not use real or
important data with it. The CLI currently implements password-protected
single-file operations only.

## Future packages

Install commands will be documented only after packages exist and their
signature, digest, provenance, platform, upgrade, and recovery checks pass. See
the [release gates](../release/RELEASE_GATES.md) and
[verification procedure](../release/VERIFICATION.md).
