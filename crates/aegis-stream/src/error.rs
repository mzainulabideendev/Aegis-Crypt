//! Typed, secret-free streaming errors.

use core::fmt;

use aegis_message::MessageError;

/// Failure modes for chunked streaming transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// The underlying messaging session rejected the operation.
    Message(MessageError),
    /// A chunk header was malformed or used an unsupported version.
    InvalidChunk,
    /// A chunk belonged to a different stream.
    WrongStream,
    /// A chunk index or byte offset was not the next expected value.
    UnexpectedChunk,
    /// A chunk's total-length declaration contradicted the stream.
    LengthMismatch,
    /// The peer declared more or fewer bytes than the stream total.
    Truncated,
    /// Data arrived after the final chunk.
    AlreadyFinished,
    /// A chunk or transfer exceeded a documented limit.
    ResourceLimit,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Message(error) => return write!(f, "messaging error: {error}"),
            Self::InvalidChunk => "malformed stream chunk",
            Self::WrongStream => "chunk belongs to a different stream",
            Self::UnexpectedChunk => "chunk index or offset is not what was expected",
            Self::LengthMismatch => "chunk length declaration contradicts the stream",
            Self::Truncated => "stream ended before its declared length",
            Self::AlreadyFinished => "stream already finished",
            Self::ResourceLimit => "stream resource limit exceeded",
        })
    }
}

impl std::error::Error for StreamError {}

impl From<MessageError> for StreamError {
    fn from(error: MessageError) -> Self {
        Self::Message(error)
    }
}
