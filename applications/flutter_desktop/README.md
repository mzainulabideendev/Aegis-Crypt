# AegisCrypt Desktop (Flutter)

**Status: Milestone 2 — native engine integration. Windows validated; Linux and
macOS build paths added but not validated on hardware. Not production-ready. The
Rust cryptographic engine is linked on Windows builds and performs real file
encryption and decryption, but the core and file format remain un-audited.**

This is the Flutter desktop host required by the desktop implementation
specification. It is separate from the older Avalonia development shell in
[`../desktop/`](../desktop/) and does not replace it. All cryptography is
delegated to the existing Rust core (`aegis-file`, `aegis-format`) through the
versioned `aegis-ffi` C ABI. No cryptographic algorithm is implemented in Dart.

## What is implemented

- A polished, responsive desktop shell with a grouped navigation rail, a compact
  icon rail, and a drawer below 840 logical pixels.
- All 13 required destinations: Dashboard, Encrypt Files, Decrypt Files,
  Encrypt Folders, Decrypt Folders, Secure File Vault, Key Management, Password
  Protection, Recipient Management, Operation History, Security Settings,
  Application Settings, and About AegisCrypt.
- Real file and folder encryption/decryption on the four Files/Folders screens:
  - path fields with native Browse dialogs (Win32 common dialogs on Windows;
    `zenity`/`kdialog` on Linux when installed; `osascript` on macOS);
  - password entry with confirmation for encryption and reveal/hide;
  - chunk-level progress by byte and file count;
  - cooperative cancellation through a shared native cancel flag;
  - clear, engine-derived success, cancellation, and failure messages.
- A reviewed Dart FFI layer that:
  - verifies the `aegis-ffi` ABI version before use;
  - marshals UTF-8 paths into bounded native buffers;
  - passes passwords in native buffers that are zeroed after use;
  - runs each operation on a worker isolate so the UI stays responsive;
  - maps native status codes to stable, non-secret error text.
- Engine readiness is shown as **Engine linked**, **Engine not found**, **ABI
  mismatch**, or **Loading** in the top bar, dashboard, About, and on every
  operation screen. Operations stay disabled unless the ABI check succeeds.
- Light, dark, and system themes from the branded blue palette. The choice is
  persisted in a non-secret JSON preferences file and restored at launch.
- Keyboard navigation and shortcuts:
  - `Ctrl+E` encrypt files, `Ctrl+Shift+E` encrypt folders
  - `Ctrl+D` decrypt files, `Ctrl+Shift+D` decrypt folders
  - `Ctrl+,` settings, `F1` about, `Ctrl+1..5` primary destinations
- Accessible controls with semantics labels, selected states, tooltips, focus
  traversal, and responsive layouts.
- A native Windows runner: centered and clamped to the monitor work area,
  minimum size, branded icon, version resource, and dark window decorations.
- CMake install rules that place `aegis_ffi.dll` (Windows) or
  `libaegis_ffi.so` (Linux) beside the executable in the release bundle.
- A macOS runner that links the universal `libaegis_ffi.dylib` and is re-signed
  ad-hoc after the engine is bundled.
- A GitHub Actions release workflow that builds Windows, Linux, and macOS
  bundles plus Rust and SDK source tarballs, attaches SHA-256 checksums, and
  publishes a GitHub pre-release on `v*` tags.

## What is not implemented

- No secure file vault, key management, OS keyring, or password manager. Those
  screens describe their required contract but perform no action.
- No recipient management UI, even though the C ABI supports recipient
  operations; the Flutter layer only wires password-based file/folder
  operations in this milestone.
- No SQLite metadata database, operation-history persistence, notifications,
  updater, installer, or code signing.
- No drag-and-drop file intake yet (keyboard shortcuts and native pickers are
  available).
- **No Linux runtime validation.** The Linux build path, CMake bundling, and
  workflow exist, but nothing in this milestone was built or run on a Linux
  host.
- **No macOS runtime validation.** The macOS platform folder, universal dylib
  bundling, and release job exist, but nothing was built or run on a Mac.
- No independent security audit or signed release artifact.

See the repository
[`docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md`](../../docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md)
for test evidence and the exact remaining work.

## Prerequisites

- Flutter 3.47.2 (Dart 3.13.2) or a compatible later stable release.
- Rust with the `x86_64-pc-windows-msvc` target for a Windows desktop build.
- Windows 10/11 with Visual Studio 2022/2026 including the Desktop development
  with C++ workload and a Windows 10/11 SDK, for `flutter build windows`.
- Linux build prerequisites from the Flutter documentation (clang, CMake,
  Ninja, GTK 3 development headers) for a Linux build.
- macOS with Xcode command-line tools for `flutter build macos`; the engine
  script builds both `aarch64-apple-darwin` and `x86_64-apple-darwin` and joins
  them with `lipo`.

## Build and run

The native engine must be built before the Flutter bundle so CMake can copy the
library next to the executable.

```powershell
# Windows: builds target/x86_64-pc-windows-msvc/release/aegis_ffi.dll
./tool/build_native.ps1

cd applications/flutter_desktop
flutter pub get
flutter analyze
flutter test
flutter build windows --release
```

```bash
# Linux: builds target/release/libaegis_ffi.so
bash tool/build_native.sh

cd applications/flutter_desktop
flutter pub get
flutter analyze
flutter test
flutter build linux --release
```

```bash
# macOS: builds a universal target/release/libaegis_ffi.dylib
bash tool/build_native_macos.sh

cd applications/flutter_desktop
flutter pub get
flutter analyze
flutter test
flutter build macos --release
```

`tool/build_windows.ps1`, `bash tool/build_linux.sh`, and `bash tool/build_macos.sh`
run the native build followed by the Flutter analyze, test, and release build in
one step. The macOS script also copies the dylib into the `.app` and re-signs it
ad-hoc.

The Windows executable and bundled engine are written to:

```
build/windows/x64/runner/Release/aegiscrypt.exe
build/windows/x64/runner/Release/aegis_ffi.dll
```

Set `FLUTTER_SUPPRESS_ANALYTICS=true` and pass `--no-version-check` if the SDK
should not contact the network for version checks.

### Engine discovery order

At runtime the Dart layer looks for the native library in this order:

1. the `AEGIS_FFI_LIBRARY` environment variable (exact file path);
2. beside the executable;
3. a `native/<platform>/` directory beside the executable;
4. Cargo `target/` directories (development and test convenience only).

If none is found, the UI reports **Engine not found** and disables operations.
If a library is found but its ABI version is not supported, the UI reports
**ABI mismatch** and still disables operations.

## Structure

```
lib/
├── app.dart                     # MaterialApp, theme + engine injection
├── core/
│   ├── app_info.dart            # Versions, algorithm copy, release status
│   ├── app_section.dart         # Navigation model for all 13 screens
│   ├── settings_store.dart      # Non-secret JSON preferences
│   ├── theme.dart               # Light/dark Material 3 themes
│   ├── theme_controller.dart    # Theme state and persistence
│   └── engine/
│       ├── aegis_engine.dart    # FFI bindings, isolate runner, cancel/progress
│       ├── engine_controller.dart # Shared engine readiness state
│       ├── native_allocator.dart  # Native malloc/free and zeroization
│       ├── native_file_dialog.dart # Win32 / zenity / kdialog pickers
│       ├── native_library.dart  # Library discovery
│       └── operation_models.dart # Results, progress, failures
├── features/
│   ├── shell/                   # Responsive navigation and top bar
│   ├── dashboard/               # Overview, quick actions, engine status
│   ├── files/                   # Real encrypt/decrypt screens + shared form
│   ├── protection/              # Vault, keys, passwords, recipients shells
│   ├── records/                 # Empty metadata-only history
│   ├── settings/                # Application and security settings
│   ├── about/                   # Components, shortcuts, release status
│   └── common/                  # Shared plan/contract screen
└── widgets/                     # Logo, badges, cards, page frame

test/
├── app_shell_test.dart          # Shell, navigation, theme, engine states
├── engine_integration_test.dart # Real DLL round-trip, tamper, cancel
└── file_operation_flow_test.dart# Encrypt/decrypt/wrong-password via the UI
```

## Non-negotiable rules for future milestones

- Connect real operations only through the versioned Rust C ABI; never add a
  mock or a second cryptographic implementation in Dart.
- Never store passwords, private keys, or plaintext in preferences, SQLite,
  history, diagnostics, or logs.
- Never silently overwrite an existing output or delete a source file.
- Keep unimplemented screens honest: describe the contract instead of rendering
  controls that appear to work.
- Do not claim production readiness, audit status, or platform support without
  evidence from tests that actually ran on that platform.
- Publish distribution builds only through the tag-triggered release workflow,
  never from a developer machine.
