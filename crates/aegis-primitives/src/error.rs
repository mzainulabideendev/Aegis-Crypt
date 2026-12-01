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
    /// An AEAD message exceeded the per-operation input limit.
    InputTooLarge {
        /// Maximum accepted length in bytes.
        maximum: usize,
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
    /// The cryptographic context is malformed or unsupported.
    InvalidContext,
    /// A persisted nonce counter is outside the permitted range.
    InvalidNonceState,
    /// The per-key encryption invocation limit has been reached.
    NonceExhausted,
    /// The wrapped-key algorithm does not match the key-wrapping key.
    AlgorithmMismatch,
    /// The public key produced an all-zero X25519 shared secret.
    NonContributoryKey,
    /// A reviewed cryptographic backend operation failed.
    BackendFailure,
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
            PrimitiveError::InputTooLarge { maximum, actual } => {
                write!(f, "input too large: maximum {maximum} bytes, got {actual}")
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
            PrimitiveError::InvalidContext => write!(f, "invalid cryptographic context"),
            PrimitiveError::InvalidNonceState => write!(f, "invalid nonce state"),
            PrimitiveError::NonceExhausted => write!(f, "nonce sequence exhausted"),
            PrimitiveError::AlgorithmMismatch => write!(f, "algorithm mismatch"),
            PrimitiveError::NonContributoryKey => write!(f, "non-contributory public key"),
            PrimitiveError::BackendFailure => write!(f, "cryptographic backend failure"),
        }
    }
}

impl std::error::Error for PrimitiveError {}
