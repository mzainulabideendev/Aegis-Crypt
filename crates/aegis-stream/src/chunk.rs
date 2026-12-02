//! Authenticated stream-chunk framing.
//!
//! Chunks travel inside the payload of an authenticated messaging session, so
//! the chunk header is confidentiality- and integrity-protected by the Noise
//! transport. The header itself is still parsed defensively and bounded.

use crate::error::StreamError;

/// Magic prefix for a stream chunk.
pub(crate) const CHUNK_MAGIC: [u8; 8] = *b"AEGST1\0\0";
/// Wire version for the chunk header.
pub const CHUNK_VERSION: u8 = 1;
/// Header length in bytes.
pub(crate) const CHUNK_HEADER_LEN: usize = 8 + 1 + 1 + 16 + 8 + 8 + 8;
/// Sentinel for an unknown total length (live streaming).
pub(crate) const UNKNOWN_TOTAL: u64 = u64::MAX;

const FLAG_FINAL: u8 = 0x01;

/// Decoded chunk header.
#[derive(Debug)]
pub(crate) struct ChunkHeader {
    pub(crate) stream_id: [u8; 16],
    pub(crate) index: u64,
    pub(crate) offset: u64,
    pub(crate) total_len: Option<u64>,
    pub(crate) final_chunk: bool,
    pub(crate) data_offset: usize,
}

/// Encodes a chunk around `data`.
pub(crate) fn encode_chunk(
    stream_id: &[u8; 16],
    index: u64,
    offset: u64,
    total_len: Option<u64>,
    final_chunk: bool,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHUNK_HEADER_LEN + data.len());
    out.extend_from_slice(&CHUNK_MAGIC);
    out.push(CHUNK_VERSION);
    out.push(if final_chunk { FLAG_FINAL } else { 0 });
    out.extend_from_slice(stream_id);
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&total_len.unwrap_or(UNKNOWN_TOTAL).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Decodes and validates a chunk header.
pub(crate) fn decode_chunk(bytes: &[u8]) -> Result<ChunkHeader, StreamError> {
    if bytes.len() < CHUNK_HEADER_LEN {
        return Err(StreamError::InvalidChunk);
    }
    if bytes[..8] != CHUNK_MAGIC || bytes[8] != CHUNK_VERSION {
        return Err(StreamError::InvalidChunk);
    }
    let flags = bytes[9];
    if flags & !FLAG_FINAL != 0 {
        return Err(StreamError::InvalidChunk);
    }
    let stream_id = bytes[10..26]
        .try_into()
        .map_err(|_| StreamError::InvalidChunk)?;
    let index = u64::from_be_bytes(
        bytes[26..34]
            .try_into()
            .map_err(|_| StreamError::InvalidChunk)?,
    );
    let offset = u64::from_be_bytes(
        bytes[34..42]
            .try_into()
            .map_err(|_| StreamError::InvalidChunk)?,
    );
    let total_raw = u64::from_be_bytes(
        bytes[42..50]
            .try_into()
            .map_err(|_| StreamError::InvalidChunk)?,
    );
    let total_len = if total_raw == UNKNOWN_TOTAL {
        None
    } else {
        Some(total_raw)
    };
    let final_chunk = flags & FLAG_FINAL != 0;
    if bytes.len() == CHUNK_HEADER_LEN && !final_chunk {
        return Err(StreamError::InvalidChunk);
    }
    Ok(ChunkHeader {
        stream_id,
        index,
        offset,
        total_len,
        final_chunk,
        data_offset: CHUNK_HEADER_LEN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_known_and_unknown_totals() {
        let stream_id = [9u8; 16];
        let encoded = encode_chunk(&stream_id, 3, 96, Some(200), false, b"payload");
        let header = decode_chunk(&encoded).unwrap();
        assert_eq!(header.stream_id, stream_id);
        assert_eq!(header.index, 3);
        assert_eq!(header.offset, 96);
        assert_eq!(header.total_len, Some(200));
        assert!(!header.final_chunk);
        assert_eq!(&encoded[header.data_offset..], b"payload");

        let encoded = encode_chunk(&stream_id, 0, 0, None, true, b"");
        let header = decode_chunk(&encoded).unwrap();
        assert_eq!(header.total_len, None);
        assert!(header.final_chunk);
    }

    #[test]
    fn malformed_headers_rejected() {
        assert_eq!(
            decode_chunk(&[0u8; CHUNK_HEADER_LEN - 1]).unwrap_err(),
            StreamError::InvalidChunk
        );
        let mut encoded = encode_chunk(&[0u8; 16], 0, 0, Some(0), true, b"");
        encoded[8] = 2;
        assert_eq!(
            decode_chunk(&encoded).unwrap_err(),
            StreamError::InvalidChunk
        );
        let mut encoded = encode_chunk(&[0u8; 16], 0, 0, Some(0), true, b"");
        encoded[9] = 0x80;
        assert_eq!(
            decode_chunk(&encoded).unwrap_err(),
            StreamError::InvalidChunk
        );
    }

    #[test]
    fn empty_nonfinal_chunk_is_invalid() {
        let encoded = encode_chunk(&[0u8; 16], 0, 0, Some(1), false, &[]);
        assert_eq!(
            decode_chunk(&encoded).unwrap_err(),
            StreamError::InvalidChunk
        );
    }
}
