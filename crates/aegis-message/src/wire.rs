//! Canonical wire framing for handshakes, transport messages, and inner
//! authenticated payloads.
//!
//! Outer fields are routing hints and are authenticated indirectly: the
//! receiver requires them to match fields inside the Noise-encrypted inner
//! message. Every parser is bounded and rejects trailing bytes.

use crate::{
    error::MessageError,
    identity::{HANDSHAKE_MAGIC, INNER_MAGIC, MESSAGE_MAGIC, WIRE_VERSION},
};

/// Largest Noise handshake or transport message (Noise `MAXMSGLEN`).
pub const MAX_NOISE_MESSAGE: usize = 65_535;
/// Largest metadata field in an inner message.
pub const MAX_METADATA_LEN: usize = 1024;

/// Authenticated message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageKind {
    /// Application data.
    Data = 1,
    /// Rotate the sender's outgoing key after this message.
    Rekey = 2,
    /// Close the session after this message.
    Close = 3,
    /// Liveness probe with no application payload.
    Ping = 4,
}

impl MessageKind {
    fn from_tag(tag: u8) -> Result<Self, MessageError> {
        match tag {
            1 => Ok(Self::Data),
            2 => Ok(Self::Rekey),
            3 => Ok(Self::Close),
            4 => Ok(Self::Ping),
            _ => Err(MessageError::InvalidFrame),
        }
    }

    /// Wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// Decoded inner authenticated message.
#[derive(Debug)]
pub(crate) struct InnerMessage {
    pub(crate) kind: MessageKind,
    pub(crate) session_id: [u8; 16],
    pub(crate) sequence: u64,
    pub(crate) sent_at: u64,
    pub(crate) message_id: [u8; 16],
    pub(crate) metadata: Vec<u8>,
    pub(crate) payload: Vec<u8>,
}

/// Encodes a handshake frame.
pub(crate) fn encode_handshake(message: &[u8]) -> Result<Vec<u8>, MessageError> {
    let length = u16::try_from(message.len()).map_err(|_| MessageError::ResourceLimit)?;
    let mut out = Vec::with_capacity(8 + 1 + 2 + message.len());
    out.extend_from_slice(&HANDSHAKE_MAGIC);
    out.push(WIRE_VERSION);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Decodes a handshake frame.
pub(crate) fn decode_handshake(frame: &[u8]) -> Result<&[u8], MessageError> {
    let mut reader = Reader::new(frame);
    if reader.take(8)? != HANDSHAKE_MAGIC {
        return Err(MessageError::InvalidFrame);
    }
    if reader.u8()? != WIRE_VERSION {
        return Err(MessageError::UnsupportedVersion);
    }
    let length = reader.u16()? as usize;
    let message = reader.take(length)?;
    if !reader.is_empty() {
        return Err(MessageError::InvalidFrame);
    }
    Ok(message)
}

/// Encodes an outer transport frame.
pub(crate) fn encode_message(
    kind: MessageKind,
    session_id: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, MessageError> {
    let length = u16::try_from(ciphertext.len()).map_err(|_| MessageError::ResourceLimit)?;
    let mut out = Vec::with_capacity(8 + 1 + 1 + 16 + 2 + ciphertext.len());
    out.extend_from_slice(&MESSAGE_MAGIC);
    out.push(WIRE_VERSION);
    out.push(kind.tag());
    out.extend_from_slice(session_id);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// Decoded outer transport frame.
#[derive(Debug)]
pub(crate) struct OuterMessage<'a> {
    pub(crate) kind: MessageKind,
    pub(crate) session_id: [u8; 16],
    pub(crate) ciphertext: &'a [u8],
}

/// Decodes an outer transport frame.
pub(crate) fn decode_message(frame: &[u8]) -> Result<OuterMessage<'_>, MessageError> {
    let mut reader = Reader::new(frame);
    if reader.take(8)? != MESSAGE_MAGIC {
        return Err(MessageError::InvalidFrame);
    }
    if reader.u8()? != WIRE_VERSION {
        return Err(MessageError::UnsupportedVersion);
    }
    let kind = MessageKind::from_tag(reader.u8()?)?;
    let session_id = reader.array16()?;
    let length = reader.u16()? as usize;
    let ciphertext = reader.take(length)?;
    if !reader.is_empty() {
        return Err(MessageError::InvalidFrame);
    }
    Ok(OuterMessage {
        kind,
        session_id,
        ciphertext,
    })
}

/// Encodes the authenticated inner message.
pub(crate) fn encode_inner(
    kind: MessageKind,
    session_id: &[u8; 16],
    sequence: u64,
    sent_at: u64,
    message_id: &[u8; 16],
    metadata: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, MessageError> {
    let metadata_len = u16::try_from(metadata.len()).map_err(|_| MessageError::ResourceLimit)?;
    let payload_len = u32::try_from(payload.len()).map_err(|_| MessageError::ResourceLimit)?;
    let mut out =
        Vec::with_capacity(8 + 1 + 1 + 16 + 8 + 8 + 16 + 2 + 4 + metadata.len() + payload.len());
    out.extend_from_slice(&INNER_MAGIC);
    out.push(WIRE_VERSION);
    out.push(kind.tag());
    out.extend_from_slice(session_id);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&sent_at.to_be_bytes());
    out.extend_from_slice(message_id);
    out.extend_from_slice(&metadata_len.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(metadata);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes the authenticated inner message.
pub(crate) fn decode_inner(bytes: &[u8], max_payload: usize) -> Result<InnerMessage, MessageError> {
    let mut reader = Reader::new(bytes);
    if reader.take(8)? != INNER_MAGIC {
        return Err(MessageError::InvalidFrame);
    }
    if reader.u8()? != WIRE_VERSION {
        return Err(MessageError::UnsupportedVersion);
    }
    let kind = MessageKind::from_tag(reader.u8()?)?;
    let session_id = reader.array16()?;
    let sequence = reader.u64()?;
    let sent_at = reader.u64()?;
    let message_id = reader.array16()?;
    let metadata_len = reader.u16()? as usize;
    if metadata_len > MAX_METADATA_LEN {
        return Err(MessageError::ResourceLimit);
    }
    let payload_len = reader.u32()? as usize;
    if payload_len > max_payload {
        return Err(MessageError::ResourceLimit);
    }
    let metadata = reader.take(metadata_len)?.to_vec();
    let payload = reader.take(payload_len)?.to_vec();
    if !reader.is_empty() {
        return Err(MessageError::InvalidFrame);
    }
    Ok(InnerMessage {
        kind,
        session_id,
        sequence,
        sent_at,
        message_id,
        metadata,
        payload,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], MessageError> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(MessageError::InvalidFrame)?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, MessageError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, MessageError> {
        let bytes = self
            .take(2)?
            .try_into()
            .map_err(|_| MessageError::InvalidFrame)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, MessageError> {
        let bytes = self
            .take(4)?
            .try_into()
            .map_err(|_| MessageError::InvalidFrame)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, MessageError> {
        let bytes = self
            .take(8)?
            .try_into()
            .map_err(|_| MessageError::InvalidFrame)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn array16(&mut self) -> Result<[u8; 16], MessageError> {
        self.take(16)?
            .try_into()
            .map_err(|_| MessageError::InvalidFrame)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_roundtrip_and_trailing_rejected() {
        let frame = encode_handshake(b"hello").unwrap();
        assert_eq!(decode_handshake(&frame).unwrap(), b"hello");
        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(
            decode_handshake(&trailing).unwrap_err(),
            MessageError::InvalidFrame
        );
        assert_eq!(
            decode_handshake(&frame[..4]).unwrap_err(),
            MessageError::InvalidFrame
        );
    }

    #[test]
    fn message_and_inner_roundtrip() {
        let session_id = [7u8; 16];
        let frame = encode_message(MessageKind::Data, &session_id, b"ciphertext").unwrap();
        let outer = decode_message(&frame).unwrap();
        assert_eq!(outer.kind, MessageKind::Data);
        assert_eq!(outer.session_id, session_id);
        assert_eq!(outer.ciphertext, b"ciphertext");

        let inner = encode_inner(
            MessageKind::Data,
            &session_id,
            3,
            1000,
            &[4u8; 16],
            b"meta",
            b"body",
        )
        .unwrap();
        let decoded = decode_inner(&inner, 1024).unwrap();
        assert_eq!(decoded.kind, MessageKind::Data);
        assert_eq!(decoded.session_id, session_id);
        assert_eq!(decoded.sequence, 3);
        assert_eq!(decoded.sent_at, 1000);
        assert_eq!(decoded.message_id, [4u8; 16]);
        assert_eq!(decoded.metadata, b"meta");
        assert_eq!(decoded.payload, b"body");
        assert_eq!(
            decode_inner(&inner, 3).unwrap_err(),
            MessageError::ResourceLimit
        );
    }

    #[test]
    fn version_and_kind_are_strict() {
        let mut frame = encode_message(MessageKind::Ping, &[1u8; 16], b"x").unwrap();
        frame[8] = 2;
        assert_eq!(
            decode_message(&frame).unwrap_err(),
            MessageError::UnsupportedVersion
        );
        let mut frame = encode_message(MessageKind::Ping, &[1u8; 16], b"x").unwrap();
        frame[9] = 99;
        assert_eq!(
            decode_message(&frame).unwrap_err(),
            MessageError::InvalidFrame
        );
    }
}
