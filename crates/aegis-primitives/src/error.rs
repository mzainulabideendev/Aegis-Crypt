//! Errors returned by the primitive wrappers.
//!
//! Errors are deliberately coarse: they never contain key material, plaintext,
//! nonces, or other secret-dependent values. Callers must treat every failure
//! as a fail-closed condition.

use core::fmt;

/// Error type for [`crate::aead`] and [`mod@crate::hash`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrimitiveError {
    /// The key length did not match the algorithm's fixed key size.
    InvalidKeyLength {
        /// Required length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
    /// The nonce length did not match the algorithm's fixed nonce size.
    InvalidNonceLength {
        /// Required length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
    /// A ciphertext was shorter than the authentication tag.
    InvalidCiphertextLength {
        /// Minimum accepted length in bytes.
        minimum: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
    /// Encryption failed (for example, an internal cipher failure).
    EncryptionFailed,
    /// Authentication or decryption failed. Intentionally indistinguishable
    /// from a wrong key or malformed ciphertext.
    AuthenticationFailed,
    /// A requested KDF output length was zero or exceeded the construction's
    /// maximum.
    InvalidOutputLength {
        /// Requested length in bytes.
        requested: usize,
        /// Maximum accepted length in bytes for the selected hash.
        maximum: usize,
    },
    /// A keyed hash was given a key that the backend rejected.
    InvalidMacKey,
}

impl fmt::Display for PrimitiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrimitiveError::InvalidKeyLength { expected, actual } => {
                write!(
                    f,
                    "invalid key length: expected {expected} bytes, got {actual}"
                )
            }
            PrimitiveError::InvalidNonceLength { expected, actual } => {
                write!(
                    f,
                    "invalid nonce length: expected {expected} bytes, got {actual}"
                )
            }
            PrimitiveError::InvalidCiphertextLength { minimum, actual } => {
                write!(
                    f,
                    "invalid ciphertext length: minimum {minimum} bytes, got {actual}"
                )
            }
            PrimitiveError::EncryptionFailed => write!(f, "encryption failed"),
            PrimitiveError::AuthenticationFailed => write!(f, "authentication failed"),
            PrimitiveError::InvalidOutputLength { requested, maximum } => {
                write!(
                    f,
                    "invalid KDF output length: requested {requested} bytes, maximum {maximum}"
                )
            }
            PrimitiveError::InvalidMacKey => write!(f, "invalid MAC key"),
        }
    }
}

impl std::error::Error for PrimitiveError {}
