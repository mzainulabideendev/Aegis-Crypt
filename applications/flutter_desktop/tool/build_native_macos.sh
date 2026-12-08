#!/usr/bin/env bash
# Builds the Rust AegisCrypt engine as a universal macOS dylib (arm64 + x86_64).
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

rustup_bin="$(command -v rustup || true)"
if [[ -z "$rustup_bin" && -x "$HOME/.cargo/bin/rustup" ]]; then
  rustup_bin="$HOME/.cargo/bin/rustup"
fi
if [[ -z "$rustup_bin" ]]; then
  echo "rustup was not found; install Rust from https://rustup.rs" >&2
  exit 1
fi

"$rustup_bin" target add aarch64-apple-darwin x86_64-apple-darwin

"$cargo_bin" build -p aegis-ffi --release --target aarch64-apple-darwin \
  --manifest-path "$repo_root/Cargo.toml"
"$cargo_bin" build -p aegis-ffi --release --target x86_64-apple-darwin \
  --manifest-path "$repo_root/Cargo.toml"

arm_dylib="$repo_root/target/aarch64-apple-darwin/release/libaegis_ffi.dylib"
x64_dylib="$repo_root/target/x86_64-apple-darwin/release/libaegis_ffi.dylib"
for dylib in "$arm_dylib" "$x64_dylib"; do
  if [[ ! -f "$dylib" ]]; then
    echo "Build succeeded but $dylib is missing." >&2
    exit 1
  fi
done

mkdir -p "$repo_root/target/release"
lipo -create "$arm_dylib" "$x64_dylib" -output "$repo_root/target/release/libaegis_ffi.dylib"
echo "Built universal native engine: $repo_root/target/release/libaegis_ffi.dylib"
