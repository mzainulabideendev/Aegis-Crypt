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

## Desktop pre-release builds (GitHub Releases)

The Flutter desktop application may publish unsigned Windows, Linux, and macOS
pre-release archives, plus Rust and SDK source tarballs, through the
repository's
[GitHub Releases](https://github.com/mzainulabideendev/Aegis-Crypt/releases)
page. These builds are produced only by the tag-triggered
[`desktop-release`](../.github/workflows/desktop-release.yml) workflow and are
always marked as pre-releases with SHA-256 checksums.

No desktop build has been published yet, and these archives are not signed
(the macOS `.app` carries only an ad-hoc signature), not audited, and not
production-supported. Do not install an artifact from a mirror, and verify the
published checksum before running anything.

## Future packages

Install commands will be documented only after packages exist and their
signature, digest, provenance, platform, upgrade, and recovery checks pass. See
the [release gates](../release/RELEASE_GATES.md) and
[verification procedure](../release/VERIFICATION.md).
