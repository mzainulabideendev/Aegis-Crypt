#!/usr/bin/env bash
# Builds the native engine and the Linux release bundle.
set -euo pipefail

package_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export FLUTTER_SUPPRESS_ANALYTICS=true

bash "$package_root/tool/build_native.sh"
cd "$package_root"
flutter --no-version-check pub get
flutter --no-version-check analyze
flutter --no-version-check test
flutter --no-version-check build linux --release

echo "Linux bundle: $package_root/build/linux/x64/release/bundle"
