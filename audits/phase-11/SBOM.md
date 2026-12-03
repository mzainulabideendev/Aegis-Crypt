# Software Bill of Materials (SBOM)

- **Status:** Generated from the locked dependency graph; **not** an advisory scan.
- **Artifact:** [`sbom/aegis.cdx.json`](sbom/aegis.cdx.json)
- **Format:** CycloneDX 1.5 JSON
- **Generator:** [`../../scripts/audit/generate_sbom.py`](../../scripts/audit/generate_sbom.py)
- **Related:** [`DEPENDENCY_INVENTORY.md`](DEPENDENCY_INVENTORY.md),
  [`../../docs/DEPENDENCY_POLICY.md`](../../docs/DEPENDENCY_POLICY.md),
  [`../../deny.toml`](../../deny.toml)

> An SBOM lists what is in the build. It does not say the components are safe,
> maintained, license-compatible in every jurisdiction, or free of advisories.

## 1. What is included

- CycloneDX 1.5 JSON document with a workspace application component.
- Every resolved package from `cargo metadata --locked --all-features`.
- Package name, version, purl (`pkg:cargo/...`), license expression or
  `NOASSERTION`, source, and workspace flag.
- SHA-256 checksums from `Cargo.lock` where present.
- The resolved dependency edges (`dependencies[].dependsOn`).

## 2. Current counts

| Category | Count |
|---|---:|
| Resolved packages | 205 |
| Workspace packages | 13 |
| Registry packages | 192 |
| Dependency edges | Generated from the resolved graph |

The count is derived from the committed lockfile and can change with any
dependency update. Regenerate in the same change.

## 3. Generation

```sh
python scripts/audit/generate_sbom.py
python scripts/audit/generate_sbom.py --check
```

The generator:

- runs `cargo metadata --format-version 1 --locked --all-features`;
- reads checksums from `Cargo.lock`;
- sorts components and edges for determinism;
- omits timestamps, host names, and absolute paths; and
- writes both the SBOM and the Markdown dependency inventory.

`--check` does not contact the network; it fails if the committed artifacts differ
from a fresh generation.

## 4. Validation and limitations

- The JSON is generated and parse-checked; it has **not** been validated against
  the CycloneDX JSON schema in this phase.
- License expressions come from crate metadata; `NOASSERTION` is used when the
  field is absent. This is not a legal review.
- Checksums are lockfile checksums, not a signature.
- Direct-versus-transitive classification is not asserted per component; the
  dependency graph is the authority.
- The SBOM does not include build tools, GitHub Actions, Python tooling, SDK
  package managers, or non-Rust native libraries.
- It does not include advisory status, VEX statements, or provenance attestations.

## 5. Reviewer guidance

1. Compare the SBOM to `Cargo.lock` and to a fresh `cargo metadata --locked` run.
2. Run `cargo-audit` and `cargo-deny` on the same commit and record the advisory
   database timestamp.
3. Confirm that no unexpected source or git dependency appears.
4. Confirm exact pins for cryptographic crates.
5. Treat any mismatch between SBOM and lockfile as a release blocker.
