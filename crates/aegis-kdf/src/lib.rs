// AegisCrypt `aegis-kdf` placeholder crate.
// No cryptographic code is implemented here yet. This crate reserves the
// workspace slot and will gain reviewed wrappers in a later phase.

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

/// Implement the domain-separated KDF functionality.
/// This crate will provide HKDF and Argon2id wrappers with explicit domain separation.
pub mod kdf;
pub mod argon2;

/// Public re-exports for convenience.
pub use kdf::{KdfError, Kdf, HkdfAlg, KdfPurpose};
pub use argon2::{Argon2Error, Argon2Hasher};