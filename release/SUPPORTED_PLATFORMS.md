# Platform and feature support

- **Release status:** no platform is production-supported.
- **Repository status:** public source at
  <https://github.com/mzainulabideendev/Aegis-Crypt>.
- A project compiling for a target is not equivalent to a validated,
  installable, supported package.

| Target | Current evidence | Production support | Package status |
|---|---|---|---|
| Windows x86_64 | Local Rust and Avalonia builds/tests; latest public CI is not green | No | None |
| Linux x86_64 | Linux CI jobs exist; current public run has failed jobs | No | None |
| macOS arm64/x86_64 | Flutter runner, universal dylib bundling, and release job added; no runtime validation recorded | No | None (pre-release archive only) |
| Android | Avalonia host compiles with .NET Android workload; Rust native library/scoped-storage bridge absent; crypto actions disabled | No | None |
| iOS | Simulator-target host compiles; not run on Mac/Xcode simulator/device; native library/scoped-storage bridge absent; crypto actions disabled | No | None |
| .NET SDK | Source API exists; not a published NuGet package | No | None |
| Python SDK | Source binding exists; not a published package | No | None |
| Kotlin SDK | Source binding exists; target validation and package absent | No | None |
| Swift SDK | Source binding exists; target validation and package absent | No | None |
| C++ SDK | Source binding exists; target validation and package absent | No | None |

The tag-triggered release workflow also attaches Rust workspace source and SDK
source tarballs. These are source-only archives; they do not publish crates or
language packages to any registry.

The desktop shell's implemented local password-based file and folder workflows
are development features only. Recipient management, secure messaging, mobile
crypto, key-store integration, multi-file batch processing, and mobile
scoped-storage workflows are not supported product features. See
[`../docs/LIMITATIONS.md`](../docs/LIMITATIONS.md).

Update this matrix only with reproducible build and runtime evidence for the
exact release commit. Mark a target "supported" only after installation,
encryption, decryption, authentication-failure handling, upgrade, recovery,
and cross-target interoperability tests pass.
