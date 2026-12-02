//! Stable, high-level Rust entry point for AegisCrypt file operations.
//!
//! The facade intentionally exposes file operations and their safe option
//! types, not raw AEAD keys, nonces, or format parsing. The underlying file
//! profile remains an implementation draft pending independent security review.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub use aegis_file::{
    decrypt_file_for_recipient, decrypt_file_with_password,
    decrypt_file_with_password_with_progress, decrypt_folder_for_recipient,
    decrypt_folder_with_password, decrypt_folder_with_password_with_progress,
    encrypt_file_for_recipient, encrypt_file_with_password,
    encrypt_file_with_password_with_progress, encrypt_folder_for_recipient,
    encrypt_folder_with_password, encrypt_folder_with_password_with_progress, FileError,
    FileOptions, FolderProgress, OperationProgress, OperationReport, RecipientPrivateKey,
    RecipientPublicKey, DEFAULT_CHUNK_SIZE, MAX_PASSWORD_LEN,
};

/// Public Rust API major version.
pub const API_MAJOR_VERSION: u16 = 1;
/// Public Rust API minor version.
pub const API_MINOR_VERSION: u16 = 1;

/// Returns `(major, minor)` for runtime compatibility checks.
#[must_use]
pub const fn api_version() -> (u16, u16) {
    (API_MAJOR_VERSION, API_MINOR_VERSION)
}

#[cfg(test)]
mod tests {
    #[test]
    fn api_version_is_1_1() {
        assert_eq!(super::api_version(), (1, 1));
    }
}
