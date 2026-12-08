#!/usr/bin/env bash
# Builds the universal native engine and the macOS release .app bundle.
set -euo pipefail

package_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$package_root/../.." && pwd)"
export FLUTTER_SUPPRESS_ANALYTICS=true

bash "$package_root/tool/build_native_macos.sh"

cd "$package_root"
flutter --no-version-check pub get
flutter --no-version-check analyze
flutter --no-version-check test
flutter --no-version-check build macos --release

app="$package_root/build/macos/Build/Products/Release/aegiscrypt.app"
if [[ ! -d "$app" ]]; then
  echo "flutter build macos did not produce $app" >&2
  exit 1
fi

# The app resolves the engine from Contents/MacOS next to the executable.
cp "$repo_root/target/release/libaegis_ffi.dylib" "$app/Contents/MacOS/libaegis_ffi.dylib"

# Adding the dylib after Xcode signs the bundle invalidates the signature, so
# re-apply an ad-hoc signature. Release builds are unsigned evaluation builds.
codesign --force --deep --sign - "$app"

echo "macOS bundle: $app"
