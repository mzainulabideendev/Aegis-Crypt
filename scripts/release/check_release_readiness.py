#!/usr/bin/env python3
"""Fail closed unless every release gate has recorded evidence."""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "release" / "EVIDENCE.json"
VERSION = ROOT / "VERSION"
EXPECTED_GATES = {
    "stable-specifications",
    "production-provider-review",
    "independent-cryptographic-review",
    "independent-application-security-review",
    "findings-remediation-and-verification",
    "fuzzing-and-dynamic-memory-safety",
    "ci-msrv-audit-and-license-gates",
    "platform-packages-and-runtime-tests",
    "sdk-install-upgrade-recovery-and-interop",
    "independent-reproducible-build",
    "signed-artifacts-and-provenance",
    "license-authority-confirmation",
    "required-release-signoff",
}


def main() -> int:
    try:
        record = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"release evidence is unreadable: {error}", file=sys.stderr)
        return 2

    version = VERSION.read_text(encoding="utf-8").strip()
    if record.get("release") != version:
        print("release evidence version does not match VERSION", file=sys.stderr)
        return 2

    entries = record.get("gates")
    if not isinstance(entries, list):
        print("release evidence must contain a gates array", file=sys.stderr)
        return 2

    by_id: dict[str, dict[str, object]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            print("invalid release gate entry", file=sys.stderr)
            return 2
        gate_id = entry["id"]
        if gate_id in by_id:
            print(f"duplicate release gate: {gate_id}", file=sys.stderr)
            return 2
        by_id[gate_id] = entry

    missing = EXPECTED_GATES - by_id.keys()
    unexpected = by_id.keys() - EXPECTED_GATES
    blocked = sorted(
        gate_id
        for gate_id, entry in by_id.items()
        if entry.get("status") != "passed"
        or not isinstance(entry.get("evidence"), str)
        or not entry["evidence"].strip()
    )
    if missing or unexpected or blocked or record.get("decision") != "approved":
        print("RELEASE BLOCKED")
        for gate_id in sorted(missing):
            print(f"  missing: {gate_id}")
        for gate_id in sorted(unexpected):
            print(f"  unexpected: {gate_id}")
        for gate_id in blocked:
            print(f"  incomplete: {gate_id}")
        print("Evidence references require human verification; this script does not authenticate them.")
        return 1

    if record.get("published") is not False:
        print("evidence record must describe a pre-publication decision", file=sys.stderr)
        return 2

    print("Release evidence is complete. Obtain signed human authorization before publication.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
