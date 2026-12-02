//! Chunked, authenticated streaming over a [`Session`].
//!
//! A stream is a random 16-byte identifier plus a monotonic chunk index and a
//! byte offset, all carried inside the authenticated payload of a messaging
//! session. The sender fragments data; the receiver enforces strict ordering,
//! contiguous offsets, consistent total lengths, and a single final chunk.
//!
//! # Truncation and interruption
//!
//! [`StreamReceiver::verify_complete`] fails if the final chunk was never seen,
//! which detects a silently truncated transfer. A transfer interrupted by a
//! transport or session failure can be resumed by constructing a new
//! [`StreamSender::resume`] and [`StreamReceiver::resume`] with the receiver's
//! reported `next_index`, `next_offset`, and stream identifier. Resume state is
//! application data, not a cryptographic guarantee: the new session must again
//! authenticate the peer.

use aegis_message::{MessageKind, ReceivedMessage, Session};
use aegis_primitives::random::random_array;

use crate::{
    chunk::{decode_chunk, encode_chunk, CHUNK_HEADER_LEN},
    error::StreamError,
};

/// Default number of application bytes per chunk (32 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 32 * 1024;
/// Largest chunk payload that fits inside one messaging payload.
pub const MAX_CHUNK_PAYLOAD: usize = aegis_message::MAX_APPLICATION_PAYLOAD - CHUNK_HEADER_LEN;

/// Sends one stream as an ordered sequence of chunks.
pub struct StreamSender {
    stream_id: [u8; 16],
    next_index: u64,
    offset: u64,
    total_len: Option<u64>,
    finished: bool,
}

impl StreamSender {
    /// Creates a sender with a fresh random stream identifier.
    ///
    /// `total_len` is the exact transfer length when known, or `None` for a
    /// live stream whose length is declared only by the final chunk.
    pub fn new(total_len: Option<u64>) -> Result<Self, StreamError> {
        let stream_id = random_array::<16>()
            .map_err(|_| StreamError::Message(aegis_message::MessageError::Randomness))?;
        Self::with_id(stream_id, 0, 0, total_len)
    }

    /// Creates a fresh sender with a caller-supplied stream identifier.
    pub fn with_id(
        stream_id: [u8; 16],
        next_index: u64,
        offset: u64,
        total_len: Option<u64>,
    ) -> Result<Self, StreamError> {
        validate_checkpoint(next_index, offset, total_len)?;
        Ok(Self {
            stream_id,
            next_index,
            offset,
            total_len,
            finished: false,
        })
    }

    /// Resumes an interrupted transfer at the receiver's next expected position.
    pub fn resume(
        stream_id: [u8; 16],
        next_index: u64,
        next_offset: u64,
        total_len: Option<u64>,
    ) -> Result<Self, StreamError> {
        Self::with_id(stream_id, next_index, next_offset, total_len)
    }

    /// Stream identifier shared with the receiver.
    #[must_use]
    pub const fn stream_id(&self) -> &[u8; 16] {
        &self.stream_id
    }

    /// Next chunk index that will be sent.
    #[must_use]
    pub const fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Next byte offset that will be sent.
    #[must_use]
    pub const fn next_offset(&self) -> u64 {
        self.offset
    }

    /// Exact transfer length when known.
    #[must_use]
    pub const fn total_len(&self) -> Option<u64> {
        self.total_len
    }

    /// True once a final chunk has been sent.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Encodes and encrypts one chunk as a messaging frame.
    ///
    /// `data` must not be empty unless it is the final chunk of a zero-length
    /// or already-complete stream. The caller transmits the returned frame in
    /// order. After a `final_chunk`, the sender refuses further chunks.
    pub fn send_chunk(
        &mut self,
        session: &mut Session,
        data: &[u8],
        final_chunk: bool,
        now_secs: u64,
    ) -> Result<Vec<u8>, StreamError> {
        if self.finished {
            return Err(StreamError::AlreadyFinished);
        }
        if data.len() > MAX_CHUNK_PAYLOAD {
            return Err(StreamError::ResourceLimit);
        }
        if data.is_empty() && !final_chunk {
            return Err(StreamError::InvalidChunk);
        }
        let next_index = self
            .next_index
            .checked_add(1)
            .ok_or(StreamError::ResourceLimit)?;
        if next_index == u64::MAX && !final_chunk {
            return Err(StreamError::ResourceLimit);
        }
        let end = self
            .offset
            .checked_add(data.len() as u64)
            .ok_or(StreamError::ResourceLimit)?;
        match self.total_len {
            Some(total) => {
                if final_chunk && end != total {
                    return Err(StreamError::LengthMismatch);
                }
                if !final_chunk && end >= total {
                    return Err(StreamError::LengthMismatch);
                }
            }
            None => {
                if !final_chunk && data.is_empty() {
                    return Err(StreamError::InvalidChunk);
                }
            }
        }
        let chunk = encode_chunk(
            &self.stream_id,
            self.next_index,
            self.offset,
            self.total_len,
            final_chunk,
            data,
        );
        let frame = session.send_data(&[], &chunk, now_secs)?;
        self.next_index = next_index;
        self.offset = end;
        if final_chunk {
            self.finished = true;
        }
        Ok(frame)
    }

    /// Splits `data` into chunks of at most `chunk_size` and buffers the frames.
    ///
    /// The final fragment is marked as the final chunk. If `data` is empty a
    /// single empty final chunk is sent. This convenience method stores all
    /// encrypted frames in memory; use [`Self::send_chunk`] incrementally for
    /// large or live streams.
    pub fn send_all(
        &mut self,
        session: &mut Session,
        data: &[u8],
        chunk_size: usize,
        now_secs: u64,
    ) -> Result<Vec<Vec<u8>>, StreamError> {
        if chunk_size == 0 || chunk_size > MAX_CHUNK_PAYLOAD {
            return Err(StreamError::ResourceLimit);
        }
        if let Some(total) = self.total_len {
            let remaining = total
                .checked_sub(self.offset)
                .ok_or(StreamError::LengthMismatch)?;
            if remaining != data.len() as u64 {
                return Err(StreamError::LengthMismatch);
            }
        }
        let mut frames = Vec::new();
        if data.is_empty() {
            frames.push(self.send_chunk(session, &[], true, now_secs)?);
            return Ok(frames);
        }
        let mut position = 0;
        while position < data.len() {
            let end = (position + chunk_size).min(data.len());
            let final_chunk = end == data.len();
            frames.push(self.send_chunk(session, &data[position..end], final_chunk, now_secs)?);
            position = end;
        }
        Ok(frames)
    }
}

/// Receives and validates one ordered stream.
pub struct StreamReceiver {
    stream_id: [u8; 16],
    next_index: u64,
    offset: u64,
    total_len: Option<u64>,
    finished: bool,
}

impl StreamReceiver {
    /// Creates a receiver for a stream with a known identifier.
    ///
    /// Passing `expected_total` when the length is known binds the transfer to
    /// that exact length. `None` adopts the length declared by the sender.
    pub fn new(stream_id: [u8; 16], expected_total: Option<u64>) -> Result<Self, StreamError> {
        Self::resume(stream_id, 0, 0, expected_total)
    }

    /// Resumes an interrupted transfer.
    pub fn resume(
        stream_id: [u8; 16],
        next_index: u64,
        next_offset: u64,
        expected_total: Option<u64>,
    ) -> Result<Self, StreamError> {
        validate_checkpoint(next_index, next_offset, expected_total)?;
        Ok(Self {
            stream_id,
            next_index,
            offset: next_offset,
            total_len: expected_total,
            finished: false,
        })
    }

    /// Stream identifier being received.
    #[must_use]
    pub const fn stream_id(&self) -> &[u8; 16] {
        &self.stream_id
    }

    /// Next chunk index expected.
    #[must_use]
    pub const fn next_index(&self) -> u64 {
        self.next_index
    }

    /// Next byte offset expected.
    #[must_use]
    pub const fn next_offset(&self) -> u64 {
        self.offset
    }

    /// Total length, either configured or adopted from the sender.
    #[must_use]
    pub const fn total_len(&self) -> Option<u64> {
        self.total_len
    }

    /// True once the final chunk has been accepted.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.finished
    }

    /// Validates one authenticated message and returns its chunk data.
    ///
    /// Ordering, offset, length, and final-chunk rules are enforced; any
    /// violation is rejected without advancing receiver state.
    pub fn accept(&mut self, message: &ReceivedMessage) -> Result<Vec<u8>, StreamError> {
        if self.finished {
            return Err(StreamError::AlreadyFinished);
        }
        if message.kind() != MessageKind::Data {
            return Err(StreamError::InvalidChunk);
        }
        let header = decode_chunk(message.payload())?;
        if header.stream_id != self.stream_id {
            return Err(StreamError::WrongStream);
        }
        if header.index != self.next_index || header.offset != self.offset {
            return Err(StreamError::UnexpectedChunk);
        }
        if let (Some(expected), Some(declared)) = (self.total_len, header.total_len) {
            if expected != declared {
                return Err(StreamError::LengthMismatch);
            }
        }
        if self.total_len.is_some() && header.total_len.is_none() {
            return Err(StreamError::LengthMismatch);
        }
        let effective_total = self.total_len.or(header.total_len);
        let data = &message.payload()[header.data_offset..];
        if data.is_empty() && !header.final_chunk {
            return Err(StreamError::InvalidChunk);
        }
        let next_index = self
            .next_index
            .checked_add(1)
            .ok_or(StreamError::ResourceLimit)?;
        if next_index == u64::MAX && !header.final_chunk {
            return Err(StreamError::ResourceLimit);
        }
        let end = header
            .offset
            .checked_add(data.len() as u64)
            .ok_or(StreamError::ResourceLimit)?;
        if let Some(total) = effective_total {
            if end > total {
                return Err(StreamError::LengthMismatch);
            }
            if header.final_chunk && end != total {
                return Err(StreamError::LengthMismatch);
            }
            if !header.final_chunk && end >= total {
                return Err(StreamError::LengthMismatch);
            }
        }
        let data = data.to_vec();
        self.next_index = next_index;
        self.offset = end;
        if self.total_len.is_none() {
            self.total_len = effective_total;
        }
        if header.final_chunk {
            self.finished = true;
        }
        Ok(data)
    }

    /// Returns `Ok(())` only when the final chunk was accepted.
    ///
    /// Call this after the expected byte count is reached to detect truncation.
    pub fn verify_complete(&self) -> Result<(), StreamError> {
        if self.finished {
            Ok(())
        } else {
            Err(StreamError::Truncated)
        }
    }
}

fn validate_checkpoint(
    next_index: u64,
    next_offset: u64,
    total_len: Option<u64>,
) -> Result<(), StreamError> {
    if next_index == u64::MAX || total_len == Some(u64::MAX) {
        return Err(StreamError::ResourceLimit);
    }
    if total_len.is_some_and(|total| next_offset > total) {
        return Err(StreamError::LengthMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::UNKNOWN_TOTAL;

    #[test]
    fn empty_stream_uses_known_total_zero_marker() {
        let stream_id = [1u8; 16];
        let encoded = encode_chunk(&stream_id, 0, 0, None, true, &[]);
        let header = decode_chunk(&encoded).unwrap();
        assert_eq!(header.total_len, None);
        assert_eq!(header.data_offset, CHUNK_HEADER_LEN);
    }

    #[test]
    fn unknown_total_sentinel_is_not_a_length() {
        assert_eq!(UNKNOWN_TOTAL, u64::MAX);
    }
}
