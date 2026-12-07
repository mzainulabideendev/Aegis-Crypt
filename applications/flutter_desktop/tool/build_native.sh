#!/usr/bin/env bash
# Builds the Rust AegisCrypt engine as a Linux shared library.
set -euo pipefail

package_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$package_root/../.." && pwd)"

cargo_bin="$(command -v cargo || true)"
if [[ -z "$cargo_bin" && -x "$HOME/.cargo/bin/cargo" ]]; then
  cargo_bin="$HOME/.cargo/bin/cargo"
fi
if [[ -z "$cargo_bin" ]]; then
  echo "cargo was not found; install Rust from https://rustup.rs" >&2
  exit 1
fi

"$cargo_bin" build -p aegis-ffi --release --manifest-path "$repo_root/Cargo.toml"

so_path="$repo_root/target/release/libaegis_ffi.so"
if [[ ! -f "$so_path" ]]; then
  echo "Build succeeded but $so_path is missing." >&2
  exit 1
fi
echo "Built native engine: $so_path"
