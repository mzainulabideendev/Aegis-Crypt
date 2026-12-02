# Integration examples (development draft)

These are integration patterns, not production deployment recipes. The
underlying container and recipient profile remain unaudited implementation
drafts. The API only accepts file paths; it is not an in-memory field-encryption
library.

## Web application: encrypt authorized uploads

After upload authentication and authorization, place the completed upload in a
private application-owned staging directory with restrictive permissions.
Choose an unpredictable, server-generated destination and do not return it as a
plaintext object. The HTTP transport, staging lifecycle, authorization, and
password/recipient key policy are application responsibilities.

```rust,no_run
use aegis_sdk::{encrypt_file_with_password, FileOptions};
use std::path::Path;

fn encrypt_upload(staged: &Path, encrypted: &Path, secret: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    encrypt_file_with_password(staged, encrypted, secret, &FileOptions::default())?;
    Ok(())
}
```

For web downloads, decrypt to a private server-owned destination and serve it
only after the operation returns successfully. Never stream the library's
unauthenticated intermediate bytes to a client.

## Desktop application: explicit no-clobber CLI

```text
AEGIS_PASSWORD=<obtained-from-OS-secret-manager> aegis encrypt report.pdf report.pdf.agc
AEGIS_PASSWORD=<obtained-from-OS-secret-manager> aegis decrypt report.pdf.agc restored.pdf
```

The CLI draft itself reads a process environment variable. Avoid placing the
literal secret in shell history; use a platform secret manager and protect
process inspection. The CLI fails if the destination already exists.

## Mobile: Kotlin and Swift wrappers

Kotlin/JVM:

```kotlin
val aegis = Aegis() // AEGISCRYPT_LIBRARY points to a locally built native library
aegis.encryptFile(inputPath, encryptedPath, passwordBytes)
```

Swift:

```swift
let aegis = try Aegis()
try aegis.encryptFile(at: inputURL, to: encryptedURL, password: passwordData)
```

The apps must build and validate a native library for every device architecture
and operating-system version. These wrappers do not connect to Android Keystore
or Apple Keychain; mobile key storage and background-transfer recovery are not
implemented by this SDK.

## Backend service: bounded worker

```rust,no_run
use aegis_sdk::{decrypt_file_with_password, FileError};
use std::path::Path;

fn decrypt_job(container: &Path, private_output: &Path, secret: &[u8]) -> Result<(), FileError> {
    decrypt_file_with_password(container, private_output, secret)?;
    Ok(())
}
```

Queue only authorized, bounded-size jobs; limit concurrent Argon2id operations;
use an application secret manager; redact inputs and credentials from logs.
Publish the private output only once the call returns. This library supplies no
service authentication, tenancy, authorization, or remote key management.

## Database: encrypted attachments, not fields

Use the file API for a separately managed attachment/blob. Encrypt the object
to a new destination, then commit its immutable object identifier and
non-secret metadata to the database. If the database transaction fails, clean
up the encrypted orphan under an application retention policy. During reads,
decrypt to a private destination and release the object only after successful
authentication.

The current public API does **not** encrypt in-memory scalar fields or
database records. Do not copy sensitive database values to ordinary temporary
files and call this file API as a substitute for reviewed field encryption.
