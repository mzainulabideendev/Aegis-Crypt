#!/usr/bin/env bash
# Run bounded fuzzing campaigns for the AegisCrypt Phase 10 targets.
#
# Usage:
#   FUZZ_SECONDS=60 scripts/security/run-fuzz-campaigns.sh
#
# Requires a nightly Rust toolchain and cargo-fuzz. Corpora are written under
# fuzz/corpus/ and are not committed by default.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root/fuzz"

seconds="${FUZZ_SECONDS:-60}"
targets=(aead_open format_version container_v1 key_recovery)

for target in "${targets[@]}"; do
  echo "== fuzzing ${target} for ${seconds}s =="
  cargo +nightly fuzz run "$target" -- -max_total_time="$seconds"
done
