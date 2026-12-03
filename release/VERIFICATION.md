# Release verification

There are no signed production artifacts to verify today. Do not trust a
download based only on its filename, checksum, release page, or this document.

## When a signed release is authorized

Each release must include:

- immutable source tag and commit;
- target and build recipe;
- CycloneDX SBOM derived from that exact lockfile;
- `SHA256SUMS` for every distributable and the SBOM;
- detached Sigstore bundle or another maintainer-approved signature;
- provenance binding artifact digests to the tagged source and workflow;
- independent reproduction record for supported reproducible targets.

### Verify signature and digest

The actual signing identity and verifier command must be stated in the release
notes. For a future GitHub OIDC / Sigstore keyless workflow, the release must
pin the expected workflow identity and issuer, not accept an arbitrary
certificate:

```sh
cosign verify-blob \
  --bundle aegis-cli.sigstore.json \
  --certificate-identity 'https://github.com/mzainulabideendev/Aegis-Crypt/.github/workflows/release.yml@refs/tags/v1.0.0' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  aegis-cli
sha256sum --check SHA256SUMS
```

PowerShell equivalent for the checksum comparison:

```powershell
Get-FileHash .\aegis.exe -Algorithm SHA256
```

Do not copy this example identity for a release unless the actual signing
workflow, tag, artifact, and verification bundle match it. A checksum detects
accidental corruption; only a verified signature/provenance binds it to the
publisher.

## Build from source

Until binaries exist, the only available path is an explicitly unsupported
development build from source. Use the exact commit, `Cargo.lock`, Rust
toolchain, and documented commands. Source compilation does not imply
reproducibility, independent review, or production suitability.
