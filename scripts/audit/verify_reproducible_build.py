#!/usr/bin/env python3
"""Attempt a same-host reproducible build of the AegisCrypt CLI.

The script builds the `aegis` binary twice in separate target directories with a
normalized environment and compares SHA-256 hashes.

This is a same-host check, not an independent reproduction. A pass here is
necessary but not sufficient for a reproducible-build claim. A failure is a real
finding to investigate, not a reason to relax the check.

Usage:
    python scripts/audit/verify_reproducible_build.py
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
ARTIFACT = "aegis.exe" if os.name == "nt" else "aegis"


def build(target_dir: pathlib.Path) -> pathlib.Path:
    environment = dict(os.environ)
    environment["SOURCE_DATE_EPOCH"] = "0"
    environment["CARGO_INCREMENTAL"] = "0"
    environment["CARGO_TARGET_DIR"] = str(target_dir)
    flags = f"-C debuginfo=0 --remap-path-prefix={ROOT}=/aegis"
    existing = environment.get("RUSTFLAGS")
    environment["RUSTFLAGS"] = f"{existing} {flags}".strip() if existing else flags

    command = [
        "cargo",
        "build",
        "--release",
        "--locked",
        "-p",
        "aegis-cli",
        "--bin",
        "aegis",
    ]
    print("running:", " ".join(command))
    print("  CARGO_TARGET_DIR =", target_dir)
    print("  RUSTFLAGS        =", environment["RUSTFLAGS"])
    subprocess.run(command, cwd=ROOT, env=environment, check=True)

    artifact = target_dir / "release" / ARTIFACT
    if not artifact.is_file():
        raise FileNotFoundError(f"expected artifact not found: {artifact}")
    return artifact


def digest(path: pathlib.Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def main() -> int:
    root = pathlib.Path(tempfile.mkdtemp(prefix="aegis-repro-"))
    first_dir = root / "build-a"
    second_dir = root / "build-b"
    try:
        first = build(first_dir)
        second = build(second_dir)
        first_hash = digest(first)
        second_hash = digest(second)
        print()
        print(f"build A: {first}  sha256={first_hash}")
        print(f"build B: {second}  sha256={second_hash}")
        if first_hash != second_hash:
            print("RESULT: NOT REPRODUCIBLE (artifact hashes differ)")
            return 1
        print("RESULT: same-host artifacts match")
        print(
            "This is only a same-host check. Independent reproduction and "
            "signature/provenance are still required."
        )
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
