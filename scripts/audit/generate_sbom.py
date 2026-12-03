#!/usr/bin/env python3
"""Generate the AegisCrypt dependency inventory and CycloneDX SBOM.

The output is derived from `cargo metadata --locked --all-features` and the
committed `Cargo.lock`. It is deterministic: packages and dependency edges are
sorted, and no wall-clock timestamp, absolute path, or host name is written.

Usage:
    python scripts/audit/generate_sbom.py
    python scripts/audit/generate_sbom.py --check

`--check` regenerates in memory and exits non-zero if the committed artifacts
differ. It does not contact the network; `cargo metadata --locked` uses the
committed lockfile and the local cache.

This inventory records resolved packages. It is not an advisory scan and does
not assert that any dependency is free of vulnerabilities.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tomllib
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "audits" / "phase-11"
SBOM_PATH = AUDIT_DIR / "sbom" / "aegis.cdx.json"
INVENTORY_PATH = AUDIT_DIR / "DEPENDENCY_INVENTORY.md"


def run_cargo_metadata() -> dict:
    command = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--all-features",
    ]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return json.loads(completed.stdout)


def load_lock_checksums() -> dict[tuple[str, str], str]:
    with (ROOT / "Cargo.lock").open("rb") as handle:
        lock = tomllib.load(handle)
    checksums = {}
    for package in lock.get("package", []):
        checksum = package.get("checksum")
        if checksum:
            checksums[(package["name"], package["version"])] = checksum
    return checksums


def purl(name: str, version: str) -> str:
    safe = ".-_"
    return f"pkg:cargo/{urllib.parse.quote(name, safe=safe)}@{urllib.parse.quote(version, safe=safe)}"


def license_entry(expression: str | None) -> list[dict]:
    if not expression:
        return [{"license": {"name": "NOASSERTION"}}]
    return [{"expression": expression}]


def component_for(package: dict, checksums: dict[tuple[str, str], str]) -> dict:
    name = package["name"]
    version = package["version"]
    source = package.get("source") or "workspace"
    component = {
        "type": "library",
        "bom-ref": purl(name, version),
        "name": name,
        "version": version,
        "purl": purl(name, version),
        "licenses": license_entry(package.get("license")),
        "properties": [
            {"name": "aegis:source", "value": source},
            {
                "name": "aegis:workspace",
                "value": "true" if source == "workspace" else "false",
            },
        ],
    }
    checksum = checksums.get((name, version))
    if checksum:
        component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    return component


def build_documents() -> tuple[str, str]:
    metadata = run_cargo_metadata()
    checksums = load_lock_checksums()

    packages = sorted(
        metadata["packages"], key=lambda item: (item["name"], item["version"])
    )
    by_id = {package["id"]: package for package in packages}

    components = [component_for(package, checksums) for package in packages]
    ref_by_id = {
        package["id"]: purl(package["name"], package["version"])
        for package in packages
    }

    dependencies = []
    for node in sorted(metadata["resolve"]["nodes"], key=lambda item: item["id"]):
        package = by_id.get(node["id"])
        if package is None:
            continue
        dependencies.append(
            {
                "ref": ref_by_id[node["id"]],
                "dependsOn": sorted(
                    ref_by_id[dep]
                    for dep in node.get("dependencies", [])
                    if dep in ref_by_id
                ),
            }
        )

    workspace_version = metadata["packages"][0]["version"]
    for package in metadata["packages"]:
        if package["name"] == "aegis-core":
            workspace_version = package["version"]
            break

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": purl("aegiscrypt", workspace_version),
                "name": "AegisCrypt",
                "version": workspace_version,
                "description": "Unreleased, unaudited AegisCrypt workspace.",
            },
            "tools": [
                {
                    "vendor": "AegisCrypt",
                    "name": "scripts/audit/generate_sbom.py",
                    "version": "1",
                }
            ],
            "properties": [
                {"name": "aegis:status", "value": "unreleased-unaudited"},
                {
                    "name": "aegis:generated-from",
                    "value": "cargo metadata --locked --all-features + Cargo.lock",
                },
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }

    inventory_lines = [
        "# Dependency Inventory",
        "",
        "- **Status:** generated inventory; not an advisory scan and not an audit.",
        "- **Generator:** `scripts/audit/generate_sbom.py`.",
        "- **Source:** `cargo metadata --locked --all-features` plus `Cargo.lock`",
        "  checksums.",
        "- **Related:** [`SBOM.md`](SBOM.md),",
        "  [`../../docs/DEPENDENCY_POLICY.md`](../../docs/DEPENDENCY_POLICY.md),",
        "  [`../../deny.toml`](../../deny.toml).",
        "",
        "> An entry in this inventory means the package is resolved for the",
        "> workspace. It does **not** mean the package is reviewed, maintained,",
        "> license-compatible in every jurisdiction, or free of known advisories.",
        "> Advisory and license status must come from `cargo-audit` and",
        "> `cargo-deny`; those results are not fabricated here.",
        "",
        f"- Resolved packages: **{len(packages)}**",
        f"- Workspace packages: **{sum(1 for p in packages if not p.get('source'))}**",
        f"- Registry packages: **{sum(1 for p in packages if p.get('source'))}**",
        "",
        "## Packages",
        "",
        "| Package | Version | License | Source | SHA-256 (lockfile) |",
        "|---|---|---|---|---|",
    ]

    for package in packages:
        name = package["name"]
        version = package["version"]
        license_text = package.get("license") or "NOASSERTION"
        source = package.get("source") or "workspace"
        if source.startswith("registry+"):
            source = "crates.io"
        checksum = checksums.get((name, version), "")
        short = f"`{checksum[:16]}…`" if checksum else "—"
        inventory_lines.append(
            f"| `{name}` | `{version}` | {license_text} | {source} | {short} |"
        )

    inventory_lines += [
        "",
        "## Regeneration and verification",
        "",
        "```sh",
        "python scripts/audit/generate_sbom.py",
        "python scripts/audit/generate_sbom.py --check",
        "```",
        "",
        "`--check` fails if the committed inventory or SBOM differs from a fresh",
        "generation. Regenerate after any `Cargo.toml` or `Cargo.lock` change and",
        "include the result in the same change.",
        "",
    ]

    return json.dumps(bom, indent=2, sort_keys=True) + "\n", "\n".join(inventory_lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify committed artifacts instead of writing them",
    )
    args = parser.parse_args()

    sbom, inventory = build_documents()
    if args.check:
        failures = []
        for path, expected in ((SBOM_PATH, sbom), (INVENTORY_PATH, inventory)):
            if not path.is_file():
                failures.append(f"missing generated artifact: {path.relative_to(ROOT)}")
                continue
            actual = path.read_text(encoding="utf-8")
            if actual != expected:
                failures.append(
                    f"stale generated artifact: {path.relative_to(ROOT)} "
                    "(run python scripts/audit/generate_sbom.py)"
                )
        if failures:
            for failure in failures:
                print(f"FAIL: {failure}")
            return 1
        print("SBOM and dependency inventory are up to date.")
        return 0

    SBOM_PATH.parent.mkdir(parents=True, exist_ok=True)
    with SBOM_PATH.open("w", encoding="utf-8", newline="\n") as sbom_file:
        sbom_file.write(sbom)
    with INVENTORY_PATH.open("w", encoding="utf-8", newline="\n") as inventory_file:
        inventory_file.write(inventory)
    print(f"wrote {SBOM_PATH.relative_to(ROOT)}")
    print(f"wrote {INVENTORY_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
