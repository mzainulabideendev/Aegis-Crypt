# AegisCrypt Desktop (Flutter)

**Status: Milestone 1 — desktop foundation and application shell. Not
production-ready. The Rust cryptographic engine is not linked in this build.**

This is the Flutter desktop host required by the desktop implementation
specification. It is separate from the older Avalonia development shell in
[`../desktop/`](../desktop/) and does not replace it. The Rust core,
`aegis-file`, `aegis-format`, and the versioned `aegis-ffi` C ABI remain the
only cryptographic implementation for later milestones.

## What is implemented

- A polished, responsive desktop shell with a grouped navigation rail, a compact
  icon rail, and a drawer below 840 logical pixels.
- All 13 required destinations: Dashboard, Encrypt Files, Decrypt Files,
  Encrypt Folders, Decrypt Folders, Secure File Vault, Key Management, Password
  Protection, Recipient Management, Operation History, Security Settings,
  Application Settings, and About AegisCrypt.
- Light, dark, and system themes from the branded blue palette. The choice is
  persisted in a non-secret JSON preferences file and restored at launch.
- Keyboard navigation and shortcuts:
  - `Ctrl+E` encrypt files, `Ctrl+Shift+E` encrypt folders
  - `Ctrl+D` decrypt files, `Ctrl+Shift+D` decrypt folders
  - `Ctrl+,` settings, `F1` about, `Ctrl+1..5` primary destinations
- Accessible controls with semantics labels, selected states, tooltips, focus
  traversal, and responsive layouts.
- A real native Windows runner: centered and clamped to the monitor work area,
  minimum size, branded icon, version resource, and dark window decorations.
- Detailed, honest screen contracts. Unimplemented workflows describe their
  planned behaviour and security invariants; they never show fake file pickers,
  fake password fields, or mock encryption actions.

## What is not implemented

- No Rust engine connection, no file or folder encryption, and no decryption.
- No file/folder pickers, drag and drop, notifications, or progress reporting.
- No SQLite integration, key vault, OS keyring, or key management.
- No recipient workflow, history persistence, updater, installer, or packages.
- No Linux runtime validation. The Linux runner is generated but has not been
  built or tested on a Linux host in this milestone.
- No independent security audit, code signing, or release artifacts.

See the repository
[`docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md`](../../docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md)
for test evidence and the exact remaining work.

## Prerequisites

- Flutter 3.47.2 (Dart 3.13.2) or a compatible later stable release.
- Windows 10/11 with Visual Studio 2022/2026 including the Desktop development
  with C++ workload and a Windows 10/11 SDK, for `flutter build windows`.
- Linux build prerequisites from the Flutter documentation (clang, CMake,
  Ninja, GTK 3 development headers) for a future Linux build.

## Build and run

```bash
cd applications/flutter_desktop
flutter pub get
flutter analyze
flutter test
flutter build windows --release
```

The Windows executable is written to:

```
build/windows/x64/runner/Release/aegiscrypt.exe
```

Set `FLUTTER_SUPPRESS_ANALYTICS=true` and pass `--no-version-check` if the SDK
should not contact the network for version checks.

## Structure

```
lib/
├── app.dart                     # MaterialApp, theme injection
├── core/
│   ├── app_info.dart            # Versions, algorithm copy, release status
│   ├── app_section.dart         # Navigation model for all 13 screens
│   ├── settings_store.dart      # Non-secret JSON preferences
│   ├── theme.dart               # Light/dark Material 3 themes
│   └── theme_controller.dart    # Theme state and persistence
├── features/
│   ├── shell/                   # Responsive navigation and top bar
│   ├── dashboard/               # Overview, quick actions, provider status
│   ├── files/                   # Encrypt/decrypt files and folders shells
│   ├── protection/              # Vault, keys, passwords, recipients shells
│   ├── records/                 # Empty metadata-only history
│   ├── settings/                # Application and security settings
│   ├── about/                   # Components, shortcuts, release status
│   └── common/                  # Shared plan/contract screen
└── widgets/                     # Logo, badges, cards, page frame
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
