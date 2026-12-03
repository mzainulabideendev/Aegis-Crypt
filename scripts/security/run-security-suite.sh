#!/usr/bin/env bash
# Run the AegisCrypt Phase 10 security-validation suite.
#
# This script is intentionally conservative: optional tooling is reported as
# skipped when it is unavailable rather than being downloaded automatically.
# A skipped dynamic check is not evidence that the check passed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

echo "== AegisCrypt security test suite =="
cargo test -p aegis-security-tests --locked --all-features

if [[ "${RUN_TIMING:-0}" == "1" ]]; then
  echo "== Indicative AEAD timing assessment =="
  cargo test -p aegis-security-tests --locked --test timing_sidechannel -- --ignored --nocapture
else
  echo "SKIP timing assessment (set RUN_TIMING=1 to run it)"
fi

if command -v cargo-audit >/dev/null 2>&1; then
  echo "== cargo-audit =="
  cargo audit
else
  echo "SKIP cargo-audit is not installed"
fi

if command -v cargo-deny >/dev/null 2>&1; then
  echo "== cargo-deny =="
  cargo deny check
else
  echo "SKIP cargo-deny is not installed"
fi

if command -v cargo-fuzz >/dev/null 2>&1; then
  echo "== Build fuzz targets =="
  (
    cd fuzz
    cargo +nightly fuzz build
  )
else
  echo "SKIP cargo-fuzz is not installed"
fi

if [[ "${RUN_MIRI:-0}" == "1" ]]; then
  if rustup toolchain list | grep -q '^nightly'; then
    echo "== Miri: aegis-primitives =="
    cargo +nightly miri test -p aegis-primitives --lib
  else
    echo "SKIP Miri (nightly toolchain with miri component is not installed)"
  fi
else
  echo "SKIP Miri (set RUN_MIRI=1 to run it)"
fi

echo "Security checks completed. Skips and limitations must be recorded in the Phase 10 report."
