//! Typed, secret-free messaging errors.

use core::fmt;

/// Failure modes for handshakes, sessions, and message framing.
///
/// Variants deliberately carry no key material, plaintext, or peer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageError {
    /// The operation is not valid in the current protocol state.
    InvalidState,
    /// A frame was malformed, truncated, oversized, or had trailing data.
    InvalidFrame,
    /// The frame or handshake uses an unsupported protocol version.
    UnsupportedVersion,
    /// The configured protocol or pattern is not supported.
    UnsupportedProtocol,
    /// The handshake failed before a session was established.
    HandshakeFailed,
    /// Authentication, decryption, or peer-key validation failed.
    AuthenticationFailed,
    /// The peer identity did not match the configured trust anchor.
    TrustFailure,
    /// Supplied private and public identity keys do not form a key pair.
    IdentityMismatch,
    /// A frame belongs to a different session.
    WrongSession,
    /// A message arrived out of order, was replayed, or had a bad sequence.
    SequenceMismatch,
    /// A message timestamp is outside the accepted window.
    MessageExpired,
    /// The session exceeded its age or message budget.
    SessionExpired,
    /// The configured per-key message or byte budget requires rotation.
    RekeyRequired,
    /// The session was explicitly closed.
    SessionClosed,
    /// A length or count exceeded a documented limit.
    ResourceLimit,
    /// The operating-system randomness source failed.
    Randomness,
    /// The Noise provider rejected a validly shaped operation.
    Internal,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidState => "operation is not valid in the current state",
            Self::InvalidFrame => "malformed message frame",
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::UnsupportedProtocol => "unsupported protocol or pattern",
            Self::HandshakeFailed => "handshake failed",
            Self::AuthenticationFailed => "authentication failed",
            Self::TrustFailure => "peer identity is not trusted",
            Self::IdentityMismatch => "identity key pair is inconsistent",
            Self::WrongSession => "frame belongs to a different session",
            Self::SequenceMismatch => "message sequence is not what was expected",
            Self::MessageExpired => "message timestamp is outside the accepted window",
            Self::SessionExpired => "session expired",
            Self::RekeyRequired => "key rotation is required before another message",
            Self::SessionClosed => "session is closed",
            Self::ResourceLimit => "resource limit exceeded",
            Self::Randomness => "operating-system randomness unavailable",
            Self::Internal => "internal protocol failure",
        })
    }
}

impl std::error::Error for MessageError {}

impl From<snow::Error> for MessageError {
    fn from(error: snow::Error) -> Self {
        match error {
            snow::Error::Decrypt => Self::AuthenticationFailed,
            snow::Error::Input => Self::InvalidFrame,
            snow::Error::State(_) => Self::InvalidState,
            _ => Self::Internal,
        }
    }
}

impl From<aegis_primitives::random::RandomError> for MessageError {
    fn from(_: aegis_primitives::random::RandomError) -> Self {
        Self::Randomness
    }
}
