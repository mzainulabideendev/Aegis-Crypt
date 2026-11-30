//! Typed error hierarchy for AegisCrypt.
//!
//! Errors are structured so that callers can distinguish configuration errors
//! from cryptographic failures without inspecting message strings. Message
//! text never contains secret material (see security rule 11).

use core::fmt;

/// Result alias used throughout AegisCrypt.
pub type Result<T> = core::result::Result<T, AegisError>;

/// Root error type for all AegisCrypt operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AegisError {
    /// The caller supplied an invalid argument, key size, or parameter.
    InvalidParameter(String),
    /// A format or container header could not be parsed or is inconsistent.
    FormatError(String),
    /// An algorithm identifier or version is not supported by this build.
    UnsupportedAlgorithm { id: String, version: u32 },
    /// A cryptographic operation failed (decryption, integrity, key mismatch).
    CryptoError(String),
    /// Authentication (integrity) verification failed.
    AuthenticationFailed,
    /// A secret or key could not be obtained from OS secure storage.
    KeyStorageError(String),
    /// Underlying randomness source failed.
    RngError(String),
    /// An I/O or transport-level failure.
    IoError(String),
    /// A caller-provided invariant was violated at runtime.
    InvariantViolation(String),
    /// An operation was attempted before the required state was reached.
    NotReady(String),
    /// An operation was attempted with the wrong key or identity.
    WrongKey,
    /// A feature or construction is experimental and not production-approved.
    Experimental(String),
    /// A nonce or key was reused or is otherwise not safe to use again.
    NonceReuse,
    /// Input or output limits (e.g. size bounds) were exceeded.
    LimitExceeded(String),
    /// An internal, non-recoverable inconsistency (a bug).
    Internal(String),
}

impl fmt::Display for AegisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AegisError::InvalidParameter(s) => write!(f, "invalid parameter: {s}"),
            AegisError::FormatError(s) => write!(f, "format error: {s}"),
            AegisError::UnsupportedAlgorithm { id, version } => {
                write!(f, "unsupported algorithm '{id}' at version {version}")
            }
            AegisError::CryptoError(s) => write!(f, "crypto error: {s}"),
            AegisError::AuthenticationFailed => write!(f, "authentication failed"),
            AegisError::KeyStorageError(s) => write!(f, "key storage error: {s}"),
            AegisError::RngError(s) => write!(f, "rng error: {s}"),
            AegisError::IoError(s) => write!(f, "io error: {s}"),
            AegisError::InvariantViolation(s) => write!(f, "invariant violated: {s}"),
            AegisError::NotReady(s) => write!(f, "not ready: {s}"),
            AegisError::WrongKey => write!(f, "wrong key"),
            AegisError::Experimental(s) => write!(f, "experimental construction: {s}"),
            AegisError::NonceReuse => write!(f, "nonce reuse detected"),
            AegisError::LimitExceeded(s) => write!(f, "limit exceeded: {s}"),
            AegisError::Internal(s) => write!(f, "internal error: {s}"),
        }
    }
}

impl std::error::Error for AegisError {}

impl From<core::fmt::Error> for AegisError {
    fn from(e: core::fmt::Error) -> Self {
        AegisError::Internal(format!("formatting failed: {e}"))
    }
}
