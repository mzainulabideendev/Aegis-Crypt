# Milestone 2 — Native engine integration and desktop release pipeline

- **Status:** complete for the implemented scope; awaiting approval to start
  Milestone 3.
- **Date:** 2026-12-07
- **Scope:** Link the Flutter desktop host to the existing `aegis-ffi` C ABI,
  connect the four file/folder screens to real operations, bundle the native
  library, and add a tag-triggered GitHub release workflow.
- **Release claim:** none. `1.0.0-rc.1` remains an unaudited pre-release, and no
  desktop artifact has been published yet.

## 1. What this milestone connected

The Rust core was **not** modified or reimplemented. The Flutter application
speaks only to the existing versioned C ABI (`aegis-ffi C ABI 1.1`):

- `aegis_ffi_version` is called on load and compared with the supported
  `1.1` ABI before any operation is enabled.
- Password-based file and folder encrypt/decrypt entry points are used.
- Progress callbacks and a shared native `Uint32` cancel flag provide progress
  and cooperative cancellation.
- Status codes are mapped to stable, non-secret Dart failures.

The Dart layer contains no cryptographic primitives. It owns buffer allocation,
UTF-8 path marshalling, isolate scheduling, and UI state only.

### Engine discovery

The library is resolved from, in order:

1. `AEGIS_FFI_LIBRARY` (explicit path, used by tests and operators);
2. beside the executable;
3. `native/<platform>/` beside the executable;
4. Cargo `target/` directories (development and test convenience).

Missing, unsupported, or ABI-mismatched libraries leave every operation
disabled and report the exact reason. No screen falls back to mock behaviour.

## 2. Completed functionality

- `lib/core/engine/` — reviewed FFI adapter:
  - native `malloc`/`free` allocation shared across platforms;
  - bounded native buffers for paths and passwords;
  - password buffers zeroed after use on both the Dart and native sides;
  - worker isolate per operation with `SendPort` progress forwarding;
  - shared cancel flag checked by the engine between chunks;
  - ABI verification and status mapping.
- `FileOperationScreen` and four thin wrappers replace the previous
  `FeaturePlanScreen` placeholders for Encrypt/Decrypt Files/Folders:
  - source and destination path fields with suggested outputs;
  - native Browse dialogs (Win32 common dialogs on Windows, `zenity`/`kdialog`
    on Linux when installed);
  - password entry and confirmation for encryption, reveal/hide control;
  - determinate/indeterminate progress plus byte and file counters;
  - cancel button that requests cooperative cancellation;
  - result banners that report only what the engine actually returned;
  - a security contract section for each operation.
- Engine readiness is surfaced in the top bar, dashboard, About screen, and on
  each operation screen, distinguishing **Engine linked**, **Engine not found**,
  **ABI mismatch**, and **Loading**.
- The dashboard, About, and Security Settings copy now state that file
  operations are real while key management, keyrings, vault, recipients, and
  history remain unimplemented.
- CMake install rules copy `aegis_ffi.dll` / `libaegis_ffi.so` beside the
  executable; a warning is emitted when the library has not been built.
- Build helpers: `tool/build_native.ps1`, `tool/build_native.sh`,
  `tool/build_windows.ps1`, `tool/build_linux.sh`.
- `.github/workflows/desktop-release.yml` build, test, package, checksum, and
  publish a GitHub pre-release on `v*` tags (or produce artifacts on manual
  dispatch). Windows and Linux are built in separate jobs; publishing runs only
  for tags.

## 3. Tests and evidence

All commands were run in this environment on 2026-12-07 on Windows.

| Check | Command | Result |
|---|---|---|
| Static analysis | `flutter analyze` | **Pass** — no issues |
| Flutter test suite | `flutter test` | **Pass** — 22/22 |
| Engine integration (real MSVC DLL) | included in `flutter test` | **Pass** — 7/7 |
| Real UI encrypt/decrypt flow | included in `flutter test` | **Pass** — 2/2 |
| Windows release build | `flutter build windows --release` | **Pass** |
| Bundled engine present | `build/windows/x64/runner/Release/aegis_ffi.dll` | **Present** (≈522 KB) |
| Native launch | launched `aegiscrypt.exe` | **Pass** — engine-ready and encrypt screens visually verified |
| Rust file-engine tests | `cargo test -p aegis-file` | **Pass** — 14/14 (Milestone 1 baseline, unchanged) |
| Full Rust workspace | not run in this milestone | Not claimed |
| Linux build/tests | not run (Windows host) | Not claimed |
| Release workflow | not executed (no tag pushed) | Not claimed |

The engine integration test (`test/engine_integration_test.dart`) covers:

1. The loaded library reports ABI `1.1`.
2. File encrypt/decrypt round-trip through the real DLL.
3. Wrong password fails closed and publishes nothing.
4. A tampered container is rejected.
5. An existing destination is never clobbered.
6. Cancellation stops after a chunk and leaves no output.
7. Folder round-trip preserves relative paths.

The UI flow test (`test/file_operation_flow_test.dart`) drives the real widgets
and the real engine:

1. Encrypt a temporary file through the Encrypt Files screen, then decrypt it
   through the Decrypt Files screen and compare the bytes. The source file must
   still exist.
2. Decrypt with the wrong password through the UI and confirm the operation
   reports failure and publishes no plaintext.

The shell tests still cover navigation to all 13 screens, theme switching and
persistence, the narrow-window drawer, keyboard shortcuts, the honest
missing-engine state (disabled fields and disabled run button), and the
linked-engine state.

## 4. Release workflow behaviour

`.github/workflows/desktop-release.yml`:

- Builds `aegis-ffi` before Flutter so CMake can bundle it.
- Runs `flutter analyze` and `flutter test` on both platforms before packaging.
- Produces `AegisCrypt-<version>-windows-x64.zip` and
  `AegisCrypt-<version>-linux-x64.tar.gz`, each with a `.sha256` file.
- On a `v*` tag, creates a GitHub **pre-release** and uploads the archives and
  checksums. Manual dispatch only uploads workflow artifacts.
- Pins actions by commit SHA, matching the repository's existing workflow
  style, with `dtolnay/rust-toolchain` left on its toolchain ref as in `ci.yml`.

## 5. Failed or skipped checks

- No executed test failed.
- Linux compilation, packaging, runtime, dialogs, and keyring behaviour were
  **not run** and must not be described as validated.
- The release workflow has **not** been executed; no asset exists yet.
- The full Rust workspace test suite, fuzzing, and cross-platform vectors were
  not re-run in this milestone.
- No Windows installer, code signing, SBOM, or audit was produced.
- Recipient, key, vault, password, and history operations are not wired into
  the UI even where the C ABI already supports them.

## 6. Security limitations

- The engine and format are unaudited; the UI states this on every operation
  screen and the dashboard.
- Password `String`s are immutable in Dart and may remain in memory until
  garbage collection. Only the byte copies and native buffers are explicitly
  zeroed. This is a known limitation of Dart and is not hidden.
- Cancellation is cooperative and takes effect between native chunks; a
  single large chunk still completes before the operation stops.
- Folder encryption writes independent containers per file. Cancellation or a
  later failure leaves already-published files in place, so the result is
  explicitly reported as partial rather than atomic.
- No keyring, vault, or recipient store exists yet, so the UI does not claim
  that secrets are stored securely.
- No network calls, background services, or telemetry are added.

## 7. Remaining work before Milestone 3

1. Decide and implement the SQLite metadata schema (non-secret only).
2. Add OS-native secure storage (DPAPI on Windows, Secret Service on Linux) for
   key material, with an honest unsupported fallback.
3. Wire recipient management and key management into the ABI operations.
4. Add the secure file vault and password-protection workflows.
5. Add operation history from the metadata database, never including secrets.
6. Add drag-and-drop intake and accessible progress announcements.
7. Validate the Linux build and dialogs on a Linux host, then update the
   support matrix.
8. Add code signing and a verifiable release-verification procedure before any
   non-prerelease claim.

## 8. Files added or changed

Added:

- `applications/flutter_desktop/lib/core/engine/` (6 Dart files)
- `applications/flutter_desktop/lib/features/files/file_operation_screen.dart`
- `applications/flutter_desktop/test/engine_integration_test.dart`
- `applications/flutter_desktop/test/file_operation_flow_test.dart`
- `applications/flutter_desktop/tool/` (4 build scripts)
- `.github/workflows/desktop-release.yml`
- `docs/MILESTONE_2_DESKTOP_ENGINE_REPORT.md`

Changed:

- `applications/flutter_desktop/lib/app.dart`
- `applications/flutter_desktop/lib/features/shell/app_shell.dart`
- `applications/flutter_desktop/lib/features/dashboard/dashboard_screen.dart`
- `applications/flutter_desktop/lib/features/about/about_screen.dart`
- `applications/flutter_desktop/lib/features/settings/security_settings_screen.dart`
- `applications/flutter_desktop/lib/features/files/*_screen.dart`
- `applications/flutter_desktop/test/app_shell_test.dart`
- `applications/flutter_desktop/windows/CMakeLists.txt`
- `applications/flutter_desktop/linux/CMakeLists.txt`
- `applications/flutter_desktop/README.md`
- `README.md`

No existing cryptographic code was modified.
