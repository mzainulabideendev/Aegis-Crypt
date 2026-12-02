//! Secure, authenticated streaming transfers over AegisCrypt messaging
//! sessions.
//!
//! [`StreamSender`] fragments application data into ordered chunks and encrypts
//! each chunk inside a [`aegis_message::Session`]; [`StreamReceiver`] enforces
//! ordering, contiguous offsets, declared lengths, and final-chunk handling.
//!
//! Chunk headers and data are authentication-protected by the underlying Noise
//! transport. The stream layer adds transfer semantics, not new cryptography.
//! See `specifications/SECURE_MESSAGING.md` for the frame layout, limits, and
//! the documented meaning of "resume" and truncation detection.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod chunk;
mod error;
mod stream;

pub use chunk::CHUNK_VERSION;
pub use error::StreamError;
pub use stream::{StreamReceiver, StreamSender, DEFAULT_CHUNK_SIZE, MAX_CHUNK_PAYLOAD};

/// Crate name, useful for diagnostics and workspace smoke tests.
#[must_use]
pub fn name() -> &'static str {
    "aegis-stream"
}
