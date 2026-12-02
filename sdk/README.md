# SDK source bindings

The language bindings in this directory are **unreleased development
scaffolding** over the versioned C ABI. They are not audited, signed, or
published. Build `aegis-ffi` from the same source revision and follow
[`docs/DEVELOPER_PLATFORM.md`](../docs/DEVELOPER_PLATFORM.md) before trying
them. Do not copy native binaries from an unverified source.

| Language | Source | Current surface |
|---|---|---|
| Rust | [`aegis-sdk`](../crates/aegis-sdk) | Files and folders; password and single-recipient |
| C | [`aegis.h`](../crates/aegis-ffi/include/aegis.h) | File operations; password and single-recipient |
| .NET 8 | [`dotnet/AegisCrypt`](dotnet/AegisCrypt) | File operations; password and single-recipient |
| Python 3.9+ | [`python`](python) | File operations; password and single-recipient |
| Kotlin/JVM 17+ | [`kotlin/aegiscrypt`](kotlin/aegiscrypt) | File operations; password and single-recipient |
| Swift 5.9+ | [`swift`](swift) | File operations; password and single-recipient |
| C++17 | [`cpp`](cpp) | File operations; password and single-recipient |

No package publishing, registry upload, or SDK release has been performed.
Each package uses the same fixed v1 container profile and status codes. See its
README for local setup and compatibility probe.
