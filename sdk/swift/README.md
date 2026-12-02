# Swift binding (unreleased)

The Swift 5.9+ local package links to `libaegis_ffi` built for the target
platform. The native library and `CAegisCrypt` declarations must come from the
same AegisCrypt revision.

```swift
let aegis = try Aegis()
try aegis.encryptFile(at: inputURL, to: encryptedURL, password: passwordData)
```

The wrapper accepts password/key data as `Data`; the application remains
responsible for securing its source data and private keys. The C ABI currently
supports UTF-8 filesystem paths; this is not a security-scoped URL or iOS
Keychain integration.

The shared-vector XCTest is under `Tests/AegisCryptTests`. Set
`AEGISCRYPT_REPOSITORY` and make the built native library available to the
dynamic linker before running `swift test`. Details and release gates are in
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md). No Swift package
release has been published.
