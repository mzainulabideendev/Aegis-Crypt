# Kotlin/JVM binding (unreleased)

The Kotlin/JVM 17+ source package wraps `aegis-ffi` through JNA. Set
`AEGISCRYPT_LIBRARY` to the native library path before running an application.
The Gradle project is local source, not a published artifact.

```kotlin
val aegis = Aegis()
aegis.encryptFile(inputPath, encryptedPath, passwordBytes)
```

Password and recipient key arrays are copied and the private temporary copies
are cleared after native calls. The caller must still protect original keys
and password buffers.

Run the common vector test from this directory after configuring the native
library and `AEGISCRYPT_REPOSITORY`:

```powershell
$env:AEGISCRYPT_REPOSITORY = "D:\Encryption"
gradle :aegiscrypt:test
```

No Gradle wrapper is committed; use a locally installed compatible Gradle
version.
See [`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) for the frozen
ABI, security status, platform scope, and publication gates.
