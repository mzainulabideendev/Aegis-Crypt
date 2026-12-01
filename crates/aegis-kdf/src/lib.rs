//! AegisCrypt HKDF and Argon2id wrappers.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

/// Crate name, useful for diagnostics and workspace smoke tests.
#[must_use]
pub fn name() -> &'static str {
    "aegis-kdf"
}

/// Password-based key derivation using the reviewed Argon2id backend.
pub mod argon2;
/// Domain-separated HKDF key derivation.
pub mod kdf;

pub use argon2::{Argon2Error, Argon2Hasher};
pub use kdf::{HkdfAlg, Kdf, KdfError, KdfProvider, KdfPurpose};
