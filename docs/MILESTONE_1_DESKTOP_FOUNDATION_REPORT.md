# Milestone 1 — Desktop foundation and application shell

- **Status:** complete for the implemented scope; awaiting approval to start
  Milestone 2.
- **Date:** 2026-12-07
- **Scope:** Flutter desktop foundation only. No cryptographic operation was
  added to the UI in this milestone.
- **Release claim:** none. `1.0.0-rc.1` remains an unaudited public pre-release.

## 1. Repository inspection summary

The existing repository already contains the important cryptographic work:

- `aegis-format` defines the fixed **AEGISCRYPT v1** container profile.
- `aegis-file` implements password and single-recipient file/folder
  encryption, authenticated chunking, private staging, no-clobber publication,
  progress callbacks, and cancellation.
- `aegis-ffi` exposes a versioned C ABI (`1.1`) for the supported file, folder,
  password, and recipient operations.
- `aegis-keymanager` contains key lifecycle, wrapping, backup, and OS-sealed
  storage work.
- The existing desktop application under `applications/desktop/` is an
  **Avalonia/.NET** shell, not Flutter. It was preserved and not modified.
- There was no Flutter application before this milestone.

The new Flutter host lives in `applications/flutter_desktop/` and is designed
to connect to the existing C ABI in Milestone 2. The Rust cryptographic
architecture was not replaced.

### Dependency regression found and fixed

The checked-out `main` pinned `digest = "=0.11.3"` in the workspace while
`sha2` and `sha3` remained on `0.10.x`. This made `aegis-primitives` fail to
compile with multiple incompatible `digest` traits. The pin was restored to
`=0.10.7`, matching the existing hash backends and lockfile. This is a
compatibility fix, not a cryptographic design change. `Cargo.lock` was updated
by Cargo during the build.

After the fix, `cargo test -p aegis-file` passed **14/14** tests, including
cross-platform vectors, wrong-password/tamper rejection, cancellation, folder
path authentication, and existing-output refusal.

### Toolchain verification

| Tool | Result |
|---|---|
| Flutter | 3.47.2 stable, Dart 3.13.2 |
| `flutter doctor -v` | No issues found; Windows target available |
| Visual Studio | Community 2026 18.10.2 with Windows 10 SDK 10.0.28000.0 |
| Rust | `rustc`/`cargo` 1.100.1 installed |
| Rust host target | `x86_64-pc-windows-gnu` only |
| Linux build host | Not available in this environment |

**Milestone 2 prerequisite:** install the `x86_64-pc-windows-msvc` Rust target
and build `aegis-ffi` with MSVC for the Flutter Windows executable. The current
GNU-only host target is not the intended Windows desktop FFI toolchain.

## 2. Completed functionality

- Flutter project for Windows and Linux under `applications/flutter_desktop/`.
- Responsive shell with:
  - expanded sidebar at ≥1080 logical pixels;
  - compact icon rail at ≥840;
  - navigation drawer below 840.
- All 13 required screens with accessible titles and honest implementation
  states.
- Dashboard with real version/build information, engine status, supported
  algorithms, security warning, empty recent-operations state, and quick
  actions.
- Light, dark, and system themes; theme choice persisted in a non-secret
  per-user JSON file and restored on launch.
- Keyboard shortcuts for encrypt/decrypt files and folders, settings, about,
  and primary destinations.
- Native Windows runner improvements:
  - window centered and clamped to the monitor work area;
  - minimum size 960×640;
  - branded application icon;
  - product/version resources;
  - dark window decorations.
- Generated Linux runner with title, default size, and minimum size. Not built
  or validated.
- Widget tests covering navigation, all screens, theme switching, persistence,
  keyboard shortcuts, narrow-window drawer behaviour, and absence of fake
  encryption controls.

## 3. Tests and evidence

All commands were run in this environment on 2026-12-07.

| Check | Command | Result |
|---|---|---|
| Static analysis | `flutter analyze` | **Pass** — no issues |
| Flutter tests (widget + settings store) | `flutter test` | **Pass** — 12/12 |
| Windows release build | `flutter build windows --release` | **Pass** |
| Native launch | launched `aegiscrypt.exe` | **Pass** — dark and light themes visually verified |
| Rust file-engine tests | `cargo test -p aegis-file` | **Pass** — 14/14 |
| Rust full workspace | not run in this milestone | Not claimed |
| Linux build/tests | not run (Windows host) | Not claimed |
| Windows installer tests | not run (no installer yet) | Not claimed |

The widget tests include:

1. Every required destination exists in the shell.
2. Every screen opens and exposes its own page title.
3. The theme menu applies a dark theme.
4. A narrow window uses a drawer and closes it after navigation.
5. Keyboard shortcuts navigate to the encrypt-files and about screens.
6. The unimplemented encrypt-files screen contains no `TextField`,
   `TextFormField`, or fake encrypt button.
7. The settings screen changes theme through a real control.
8. Theme preference round-trips through the settings store.
9. A missing settings file falls back to the system theme.
10. A theme choice is written as non-secret JSON and reloads correctly.
11. Malformed preferences fail safe to the system theme.
12. Unknown theme values fail safe to the system theme.

## 4. Failed or skipped checks

- No executed test failed.
- Linux compilation, packaging, Wayland/X11 checks, and keyring behaviour were
  **not run** and must not be described as validated.
- No Windows integration test or installer test exists yet.
- The full Rust workspace test suite and fuzz campaigns were not run in this
  milestone.
- No independent audit, code signing, SBOM, or release verification was
  performed.

## 5. Security limitations of this milestone

- The desktop UI performs **no encryption or decryption**. That is deliberate.
- The engine status is shown as **“Not linked”** and no screen pretends
  otherwise.
- No password, key, plaintext, or file content is stored or logged by the
  shell. The only persisted preference is the theme mode.
- The application makes no network request and runs no background service.
- The repository still states that the cryptographic core and format have not
  been independently reviewed and are not production-ready.

## 6. Remaining work before Milestone 2 approval

1. Install and verify the MSVC Rust target for Windows desktop FFI.
2. Build `aegis-ffi` as a Windows DLL and define a reproducible load strategy
   beside the Flutter executable.
3. Implement a Dart FFI adapter with:
   - ABI version check;
   - UTF-8 path marshalling;
   - length-bounded password buffers that are zeroed after use;
   - native progress callbacks and cancellation;
   - stable error mapping without leaking secrets.
4. Add integration tests that encrypt and decrypt real temporary files through
   the native library.
5. Add a runtime indication that distinguishes “native library not found”,
   “ABI mismatch”, and “engine ready”.
6. Keep every screen honest until its operation is connected and tested.

## 7. Files added or changed

Added:

- `applications/flutter_desktop/` (Flutter host, 25 Dart source files, tests,
  Windows/Linux runners, logo asset, README)
- `docs/MILESTONE_1_DESKTOP_FOUNDATION_REPORT.md`

Changed:

- `Cargo.toml` — restored `digest = "=0.10.7"` compatibility pin.
- `Cargo.lock` — regenerated by Cargo for that pin.
- `README.md` — repository structure, Desktop section, and Rust requirement.
- `applications/flutter_desktop/windows/runner/*` and `linux/runner/*` —
  product naming, window sizing, and icon.

No existing cryptographic code was modified.
