# AegisCrypt Desktop (development build)

**Status: incomplete and not production-ready.** The cryptographic file
container and application integration have not received an independent security
review. Do not use this build to protect important data.

## Current functionality

The Avalonia desktop shell in `AegisCrypt.Desktop` performs real, local,
password-based single-file and recursive folder encryption/decryption through
the .NET binding and Rust C ABI. Operations report chunk progress and support
cancellation. Each file is staged privately and published only after its full
authentication succeeds. Existing file and folder destinations are not
overwritten. A single local input file may also be dropped onto the file input.

Passwords are masked, used for one operation, cleared from the field before
work begins, and zeroed in the managed byte buffer after the call. The in-memory
history contains operation, result, byte count, and time only; it does not
retain paths or secrets. These measures do not protect against a compromised
endpoint, memory inspection, or operating-system screen capture.

Folder processing is a sequence of independently authenticated files, not a
single atomic transaction. If cancelled or if a later file is corrupt, earlier
completed outputs remain; the current incomplete file is discarded. The UI
reports completed-file counts and warns that the destination is partial. It
does not delete output automatically. Choose a new destination to retry.
Folder names and file paths inside encrypted containers are authenticated and
hidden by the Rust folder format; the user-selected output folder name is not
hidden.

## Not implemented or validated

- Arbitrary multi-file selection/batch workflows and validated mobile operations.
- Recipient/key management and integration with Windows, macOS, Android, or
  iOS secure storage.
- Secure messaging, operation recovery after application termination, and
  platform-specific permission/metadata workflows.
- UI localization and accessibility audits with assistive technologies.
- Automated native-window, mobile, and cross-platform integration tests.

Navigation entries for unsupported features explain their status and do not
offer simulated cryptographic operations. Implemented workflows are limited to
password-based single-file and recursive folder processing.

## Mobile host status

Experimental Avalonia Android and iOS host projects reuse the shared UI; their
current limitations and build requirements are documented in
[`applications/mobile/AegisCrypt.Mobile/README.md`](../mobile/AegisCrypt.Mobile/README.md).
They do not yet package Rust native libraries or support scoped mobile storage
providers, so they are not supported encryption applications.

## Local build and run

Build the native library and desktop shell from the repository root:

```powershell
cargo build -p aegis-ffi
$env:AEGISCRYPT_LIBRARY = (Resolve-Path .\target\debug\aegis_ffi.dll).Path
dotnet run --project .\applications\desktop\AegisCrypt.Desktop\AegisCrypt.Desktop.csproj
```

The native library must match the current source revision and platform. Its
path can be supplied with `AEGISCRYPT_LIBRARY`; otherwise the operating-system
loader must be able to locate it. Do not substitute an unverified native
library.

The desktop project targets .NET 8. This checkout was compiled and
headless-tested on Windows with .NET SDK 10; the .NET 8 runtime was not
installed, and a native desktop launch has not been validated. A successful
build is not a platform support or release claim.

## Tests

The Avalonia headless tests cover the file screen's accessible control labels,
masked password field, and copy/cut shortcut handling. On a machine with the
target runtime installed:

```powershell
dotnet test .\applications\desktop\AegisCrypt.Desktop.Tests\AegisCrypt.Desktop.Tests.csproj
```

The optional native-backed test also checks cancellation during recursive
folder encryption and restores only files already authenticated and published.
Set `AEGISCRYPT_LIBRARY` to the current native library to enable it; this
checkout ran it against `target\debug\aegis_ffi.dll`.

This checkout has only the .NET 10 runtime. The headless tests passed here with
major-version runtime roll-forward:

```powershell
$env:DOTNET_ROLL_FORWARD = 'Major'
dotnet test .\applications\desktop\AegisCrypt.Desktop.Tests\AegisCrypt.Desktop.Tests.csproj --no-restore
```

That result is not a substitute for testing on .NET 8 or for native Windows,
Linux, macOS, Android, and iOS integration testing.
