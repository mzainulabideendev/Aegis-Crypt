# AegisCrypt Mobile Hosts

**Status: experimental host scaffolding, not a supported or release-ready
mobile application.** The shared Avalonia UI wires desktop actions to the real
.NET binding and Rust C ABI. Mobile actions are disabled rather than simulated.

## Targets

- Android: .NET 10, Android API 24+.
- iOS: .NET 10, iOS 15+.
- Avalonia 12.2.1.

The Android host uses Avalonia's Android application/activity lifecycle. The
iOS host uses Avalonia's iOS app delegate. Both present the shared application
view, also used by the desktop app.

## Build

Android requires the .NET Android workload and Android SDK:

```powershell
dotnet workload install android
dotnet build .\applications\mobile\AegisCrypt.Mobile\AegisCrypt.Mobile.Android\AegisCrypt.Mobile.Android.csproj
```

iOS simulator-target compilation can run with the .NET iOS workload. A Mac
with Xcode is required for simulator/device launch, signing, and distribution:

```sh
dotnet workload install ios
dotnet build applications/mobile/AegisCrypt.Mobile/AegisCrypt.Mobile.iOS/AegisCrypt.Mobile.iOS.csproj
```

## Current limitations

- The app projects do not yet package per-ABI/per-platform Rust `aegis_ffi`
  binaries. A successful managed build alone does not provide encryption.
- File and folder operation buttons are deliberately disabled on mobile until
  the native binaries and scoped-storage flow are ready.
- The Rust file API currently requires local filesystem paths. Android document
  providers and iOS file providers may return scoped URIs instead; the UI
  rejects providers that do not expose a local path rather than claiming an
  operation succeeded.
- Mobile storage streaming, scoped-permission recovery, export/share behavior,
  secure OS key-store integration, and mobile-specific accessibility and
  integration tests remain unimplemented.
- iOS has not been launched or tested on a simulator/device in this environment.

Do not use these host projects to protect data. Mobile support is incomplete
until native libraries are packaged, storage-provider operations are safely
implemented, and Android/iOS builds and device tests pass.

The Android host compiled on Windows with .NET SDK 10 and Avalonia 12.2.1.
It was not installed or exercised on an emulator/device; its cryptographic
actions remain disabled as described above.

The iOS simulator target also compiled on Windows with .NET SDK 10. It was not
launched in a simulator or tested on an iOS device; its cryptographic actions
remain disabled as described above.
