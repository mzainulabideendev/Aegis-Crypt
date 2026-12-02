//! Typed key-management failures.
//!
//! Error values never contain passwords, private keys, derived keys, or
//! platform error text that could include secret material. Authentication
//! failures are deliberately uniform.

use core::fmt;

/// Safe failure type for key lifecycle, wrapping, backup, and storage work.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The algorithm is not allowlisted for this operation.
    UnsupportedAlgorithm,
    /// Key material did not have the selected algorithm's exact length.
    InvalidKeyLength {
        /// Required length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
    /// Public or private key bytes were structurally invalid.
    InvalidKeyMaterial,
    /// A caller-supplied policy value (times, limits, labels) was invalid.
    InvalidParameter,
    /// The requested key does not exist.
    NotFound,
    /// A generated identifier already exists.
    AlreadyExists,
    /// The backing secure store failed.
    Store,
    /// The backing secure store detected a corrupt or unauthenticated record.
    CorruptRecord,
    /// A password, recipient, or authentication tag did not verify.
    AuthenticationFailed,
    /// A recipient is not present in the envelope.
    WrongRecipient,
    /// A recipient identifier appeared more than once in one envelope.
    DuplicateRecipient,
    /// An envelope exceeded a configured structural or resource limit.
    ResourceLimit,
    /// The key is not currently usable because it expired.
    Expired,
    /// The key is not yet valid according to its `not_before` value.
    NotYetValid,
    /// The key was revoked.
    Revoked,
    /// The key was marked compromised.
    Compromised,
    /// The key was rotated and is no longer the active version.
    Rotated,
    /// A backup, wrapped key, or envelope is corrupt or truncated.
    CorruptBackup,
    /// A recovery operation could not safely complete.
    RecoveryFailed,
    /// The requested platform protector is not available in this build.
    PlatformUnavailable,
    /// The platform cannot guarantee secure erasure of the medium.
    SecureDeletionUnsupported,
    /// The key's nonce sequence is exhausted.
    NonceExhausted,
    /// Operating-system randomness was unavailable.
    Randomness,
    /// A reviewed cryptographic backend failed.
    CryptoFailure,
    /// An internal invariant failed.
    Internal,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm => f.write_str("unsupported key algorithm"),
            Self::InvalidKeyLength { expected, actual } => write!(
                f,
                "invalid key length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidKeyMaterial => f.write_str("invalid key material"),
            Self::InvalidParameter => f.write_str("invalid key-management parameter"),
            Self::NotFound => f.write_str("key not found"),
            Self::AlreadyExists => f.write_str("key identifier already exists"),
            Self::Store => f.write_str("secure key storage operation failed"),
            Self::CorruptRecord => f.write_str("secure key record is corrupt or unauthenticated"),
            Self::AuthenticationFailed => f.write_str("key authentication failed"),
            Self::WrongRecipient => f.write_str("recipient is not present in this envelope"),
            Self::DuplicateRecipient => f.write_str("duplicate recipient in envelope"),
            Self::ResourceLimit => f.write_str("key-management resource limit exceeded"),
            Self::Expired => f.write_str("key has expired"),
            Self::NotYetValid => f.write_str("key is not yet valid"),
            Self::Revoked => f.write_str("key has been revoked"),
            Self::Compromised => f.write_str("key was marked compromised"),
            Self::Rotated => f.write_str("key has been rotated"),
            Self::CorruptBackup => f.write_str("key backup is corrupt or truncated"),
            Self::RecoveryFailed => f.write_str("key recovery failed"),
            Self::PlatformUnavailable => {
                f.write_str("platform secure-storage protector unavailable")
            }
            Self::SecureDeletionUnsupported => {
                f.write_str("platform cannot guarantee secure key deletion")
            }
            Self::NonceExhausted => f.write_str("key nonce sequence exhausted"),
            Self::Randomness => f.write_str("operating-system randomness unavailable"),
            Self::CryptoFailure => f.write_str("key cryptography failed"),
            Self::Internal => f.write_str("internal key-management error"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Failures produced by a [`crate::KeyStore`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyStoreError {
    /// The requested key does not exist.
    NotFound,
    /// A generated identifier already exists.
    AlreadyExists,
    /// The record is malformed, truncated, or failed authentication.
    Corrupt,
    /// The platform protector is unavailable.
    PlatformUnavailable,
    /// A platform operation failed.
    BackendFailure,
    /// A stale generation or nonce counter was observed.
    RollbackDetected,
    /// The per-key encryption invocation limit was reached.
    NonceExhausted,
    /// Secure deletion could not complete.
    SecureDeletionFailed,
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "key not found",
            Self::AlreadyExists => "key identifier already exists",
            Self::Corrupt => "key record is corrupt or unauthenticated",
            Self::PlatformUnavailable => "platform secure-storage protector unavailable",
            Self::BackendFailure => "key storage operation failed",
            Self::RollbackDetected => "key storage rollback detected",
            Self::NonceExhausted => "key nonce sequence exhausted",
            Self::SecureDeletionFailed => "secure key deletion failed",
        })
    }
}

impl std::error::Error for KeyStoreError {}

impl From<KeyStoreError> for KeyError {
    fn from(error: KeyStoreError) -> Self {
        match error {
            KeyStoreError::NotFound => Self::NotFound,
            KeyStoreError::AlreadyExists => Self::AlreadyExists,
            KeyStoreError::Corrupt | KeyStoreError::RollbackDetected => Self::CorruptRecord,
            KeyStoreError::PlatformUnavailable => Self::PlatformUnavailable,
            KeyStoreError::BackendFailure => Self::Store,
            KeyStoreError::NonceExhausted => Self::NonceExhausted,
            KeyStoreError::SecureDeletionFailed => Self::Store,
        }
    }
}
