# AegisCrypt Developer Platform (Phase 8)

**Status: implementation draft; not a supported or publishable SDK release.**
The Rust file engine, Rust facade, C ABI, and source bindings are present, but
the underlying file profile has not passed independent review. Packages must
not be published until the release gates below are met.

## 1. Implemented API surface

The public API is intentionally high-level. It supports authenticated file
encryption and decryption using either:

- a password-derived wrapping key (Argon2id wraps a per-file data key); or
- a single recipient's X25519 + ML-KEM-768 hybrid key profile.

The Rust API, C ABI, and .NET binding expose recursive password-based folder
operations with chunk progress and cancellation. The other language bindings
currently expose single-file operations only. Passwords and recipient private
keys are caller-owned inputs; applications must obtain and store them through
their own approved secret/key-management systems. Recipient IDs are stable
16-byte application identifiers, not public-key fingerprints.

The safe public surface does not expose raw AEAD operations, nonce management,
or arbitrary algorithm selection. The v1 container chooses its fixed profile;
an untrusted header cannot request a library or implementation.

## 2. Versions and compatibility

The Rust crate API is `aegis-sdk` version `0.1.0`, reports API `(1, 1)`, and
requires Rust 1.87 or newer. The C ABI reports `(major << 16) | minor` from
`aegis_api_version()`; current value is `0x00010001`. Consumers must check the
major version at startup. A major change may break ABI; a minor change is
backward-compatible and may add symbols. Existing C symbols, status values,
and argument meanings are frozen for major version 1.

The binary file format has its own independent version and compatibility
policy; an SDK API version is not a file-format version. Unsupported container
versions fail closed. Do not retry with a weaker algorithm or profile.

All C ABI paths are UTF-8 byte sequences (no trailing NUL required), limited to
32 KiB and required to be non-empty. Passwords are opaque bytes, 1–1024 bytes;
the same bounds apply to the Rust facade.
A chunk size of zero selects the 1 MiB default. Explicit chunk sizes are 64 KiB
multiples from 64 KiB through 4 MiB. Output is never silently overwritten.
Decryption publishes plaintext only after the complete container, manifest,
and end-of-file authenticate.

Folder operations require a new destination directory. They reject
overlapping source/destination trees and never merge into existing directories.
Each file is staged and published independently only after complete
authentication. If cancelled or if a later file fails, earlier published
outputs remain and the folder is incomplete; the current staged file is
discarded. There is no folder-wide atomic transaction or automatic rollback.
Use a new destination to retry, and do not treat a partial destination as a
complete folder. Empty directories are not represented. Folder progress counts
committed files separately from bytes in the current, not-yet-published file.

Recipient key lengths are fixed for the v1 hybrid profile:

| Input | Size |
|---|---:|
| Recipient ID | 16 bytes |
| ML-KEM-768 public key | 1,184 bytes |
| ML-KEM-768 private key | 2,400 bytes |
| X25519 public/private key | 32 bytes |

This hybrid construction and the file profile are implementation drafts; key
length compatibility is not a security endorsement.

## 3. C ABI status codes

All fallible C functions return one of these signed 32-bit values. Error text
does not contain paths, passwords, keys, plaintext, or backend details.

| Value | Name | Meaning |
|---:|---|---|
| 0 | `AEGIS_SUCCESS` | Operation completed and output was published |
| 1 | `AEGIS_INVALID_ARGUMENT` | Null pointer, invalid length, invalid/unsafe path, empty/oversized password, or invalid caller input |
| 2 | `AEGIS_IO_FAILURE` | Input open/read/write failed before output publication |
| 3 | `AEGIS_OUTPUT_EXISTS` | Destination exists; it was not replaced |
| 4 | `AEGIS_AUTHENTICATION_FAILURE` | Credentials, recipient, record, or manifest did not authenticate |
| 5 | `AEGIS_RESOURCE_LIMIT` | Configured or format resource bound was exceeded |
| 6 | `AEGIS_UNSUPPORTED_PROFILE` | Unlock method does not match the container profile |
| 7 | `AEGIS_CRYPTO_FAILURE` | Malformed/unsupported format or cryptographic backend operation failed |
| 8 | `AEGIS_PUBLICATION_DURABILITY_FAILURE` | Output may already be published; final cleanup or durability sync failed |
| 9 | `AEGIS_OPERATION_CANCELLED` | Cancellation stopped the operation; completed folder files may remain |
| 255 | `AEGIS_INTERNAL_FAILURE` | Unclassified error or caught Rust panic |

`aegis_status_name()` returns a static process-lifetime C string. Applications
should branch on numeric status, not parse text. At the Rust layer,
`aegis_file::FileError` is `#[non_exhaustive]`; downstream matches must include
a fallback arm.

## 4. Local build and installation

No SDK package is published or endorsed for production installation. Build the
native library from a source checkout with the pinned Rust toolchain:

```text
cargo build --release -p aegis-ffi
```

Artifacts are platform-specific (`aegis_ffi.dll`, `libaegis_ffi.so`, or
`libaegis_ffi.dylib`) under `target/release`. Keep the library and C header
from the same source revision. Do not download native libraries from an
unverified source.

| Binding | Local setup |
|---|---|
| Rust | Add a path dependency on `crates/aegis-sdk`; import `aegis_sdk`. |
| C | Include `crates/aegis-ffi/include/aegis.h`; link `aegis_ffi`. |
| C++17 | Include `sdk/cpp/include`; link the same `aegis_ffi` library. |
| .NET 8 | Reference `sdk/dotnet/AegisCrypt`; place the native library on the OS loader path. |
| Python 3.9+ | Install locally with `python -m pip install -e sdk/python`; set `AEGISCRYPT_LIBRARY` to the native library path. |
| Kotlin/JVM 17+ | Include `sdk/kotlin/aegiscrypt` as a Gradle project; set `AEGISCRYPT_LIBRARY` to the native library path. |
| Swift 5.9+ | Use `sdk/swift` as a local Swift package; link the native library for the target platform. |

The bindings are source-only and unverified on several target systems. Platform
support is limited to platforms where the Rust core and native dynamic library
build and pass the project validation gates. A package manifest or SDK source
directory does not imply support, signing, distribution, or release.

## 5. Usage

### Rust

```rust,no_run
use aegis_sdk::{encrypt_file_with_password, FileOptions};

fn encrypt() -> Result<(), Box<dyn std::error::Error>> {
    let password = obtain_password_from_secret_store()?;
    encrypt_file_with_password(
        "input.bin",
        "input.bin.agc",
        password.as_bytes(),
        &FileOptions::default(),
    )?;
    Ok(())
}

fn obtain_password_from_secret_store() -> Result<String, std::io::Error> {
    // Replace with an application-managed secret provider.
    Ok(std::env::var("APP_SECRET").map_err(std::io::Error::other)?)
}
```

For recipient encryption use `encrypt_file_for_recipient` and provide an
application-managed recipient ID, ML-KEM-768 public key, and X25519 public key.
For decryption use the matching password or recipient private-key method.
Output paths must be new paths.

For recursive password-protected folders, the .NET binding exposes
`EncryptFolderWithProgress` and `DecryptFolderWithProgress`. The callback
reports committed-file counts and processed bytes; cancellation is cooperative
at chunk boundaries. A cancelled operation may leave earlier individually
authenticated outputs, so the destination is not a complete folder.

### C

```c
#include "aegis.h"
#include <string.h>

int encrypt(const char *input, const char *output,
            const uint8_t *password, size_t password_len) {
    int32_t status = aegis_encrypt_file_password(
        (const uint8_t *)input, strlen(input),
        (const uint8_t *)output, strlen(output),
        password, password_len, 0); /* 0 selects the default chunk size */
    return status == AEGIS_SUCCESS ? 0 : status;
}
```

All pointers must remain readable for the complete call and have the lengths
specified by the ABI. C++ and other native-language wrappers use this same
contract.

### CLI

```text
AEGIS_PASSWORD=<secret> aegis encrypt input.bin input.bin.agc
AEGIS_PASSWORD=<secret> aegis decrypt input.bin.agc restored.bin
```

The CLI uses a process environment variable because it has no terminal secret
prompt in this draft. Environment values can be visible to process inspection,
crash reports, or child processes. Prefer an OS secret manager and do not place
passwords directly in shell history or deployment manifests.

## 6. Integration patterns and limitations

- **Web applications:** encrypt server-owned staged files after upload
  authorization; generate destination names server-side; enforce request-size
  and concurrency limits; return no plaintext before decryption completes.
  Staging plaintext and HTTP transport are outside this library's protection.
- **Desktop applications:** use a protected key store or OS credential
  facility; never pass passwords through command-line arguments; present
  overwrite and recovery errors explicitly.
- **Mobile applications:** call the Swift or Kotlin wrapper only after the
  native library has been built and reviewed for the target architecture. Keep
  recipient private keys in the platform keystore when possible. The current
  SDK does not implement a keystore bridge or background job recovery.
- **Backend services:** isolate encryption workers, bound parallel Argon2id
  work, keep credentials out of logs, and place the native library under the
  same dependency review as the service. This implementation has no
  multi-tenant policy layer or remote key service.
- **Database integrations:** encrypt large attachments or immutable blobs into
  files/object storage and store only object identifiers and non-secret
  operational metadata in the database. AegisCrypt does **not** currently
  expose an in-memory field/record encryption API. Do not write plaintext
  temporary files to achieve field-level encryption with this file API.

## 7. Error handling, security, and migration

Treat every non-success status as failure. On authentication failure, do not
use any output path contents as trusted plaintext. Retry only after correcting
the credentials or input; do not downgrade. An output-exists result is
intentional no-clobber behavior; select a new output name rather than deleting
or replacing data automatically.

Applications migrating from an earlier API must check `aegis_api_version`,
pin the native library and header to one release revision, and retain their
existing files until a complete decrypt-and-verify migration has succeeded.
There is no automatic conversion from other file formats. Preserve original
containers and maintain independent backups during migration.

Known limitations include the draft status of the file format and hybrid KEM
combiner, no independent security audit, no SDK package signatures or release
artifacts, no end-to-end mobile platform validation, and no in-memory data
encryption API. The C ABI contains unsafe pointer boundaries; foreign-language
callers must obey buffer validity and length requirements. A panic boundary
returns `AEGIS_INTERNAL_FAILURE`, but does not make invalid C pointers safe.

## 8. Shared vectors and compatibility tests

The common password-profile fixtures are:

- `tests/vectors/aegis-file-v1-password-empty.hex` — password `vector password`,
  empty plaintext.
- `tests/vectors/aegis-file-v1-password-one-byte.hex` — same password,
  plaintext `41`.

The recipient fixture is for Rust-native deterministic round trips; its private
test key is not exported for SDK consumption. Cross-language test suites must
decrypt the same password fixtures and verify that a modified authentication
tag is rejected without creating trusted output. These deterministic vectors
are interoperability fixtures, not a substitute for independent format review.

Run the C ABI vectors with `cargo test -p aegis-ffi`. Python, .NET, Kotlin,
Swift, and C++ compatibility probes are located in their SDK directories and
share the same vectors. Their native library must be built from the same
checkout. Passing one platform's probe does not establish cross-platform
compatibility; the CI matrix must run each binding on every claimed target.

## 9. Package release gates

Do not publish crates, NuGet, PyPI, Maven, SwiftPM releases, or binaries until
all of the following are true:

1. Independent cryptographic, container-format, filesystem, ABI, and
   language-binding reviews are complete with findings resolved.
2. Unit, integration, adversarial, fuzz, memory-safety, and compatibility tests
   pass on every claimed platform and architecture.
3. ABI symbols, generated headers, package metadata, licenses, and dependency
   provenance are reviewed and reproducibly built.
4. Secret-handling behavior and FFI safety contracts are reviewed for each
   language runtime.
5. Release documentation accurately lists supported targets, known
   limitations, and upgrade/migration behavior.
6. A release approval explicitly supersedes this draft status.

Until then, all SDKs are development scaffolding and must not be represented as
production-ready or audited.
