//! Canonical binary encoding for protected key records.
//!
//! The encoding is parsed only after the surrounding device or password
//! envelope has authenticated it. Parsing is still strict and bounded: a
//! corrupt payload must not allocate from untrusted lengths or be accepted with
//! trailing data.

use aegis_core::FormatVersion;
use aegis_primitives::aead::NonceState;
use zeroize::Zeroizing;

use crate::{
    key::{IdentityId, KeyAlgorithm, KeyId, KeyMetadata, KeyRecord, KeyStatus, KeyVersion},
    time::Timestamp,
    KeyError,
};

const RECORD_MAGIC: &[u8; 8] = b"AEGKEY1\0";
const RECORD_VERSION: u8 = 1;
const MAX_RECORD_LEN: usize = 64 * 1024;

/// Encodes a key record into its canonical protected representation.
pub(crate) fn encode_record(record: &KeyRecord) -> Vec<u8> {
    let metadata = record.metadata();
    let mut out = Vec::with_capacity(256 + record.public_key().len() + record.secret_bytes().len());
    out.extend_from_slice(RECORD_MAGIC);
    out.push(RECORD_VERSION);
    out.extend_from_slice(metadata.id.as_bytes());
    out.extend_from_slice(metadata.identity_id.as_bytes());
    out.extend_from_slice(&metadata.version.get().to_be_bytes());
    out.push(metadata.algorithm.tag());
    out.push(metadata.status.tag());
    out.extend_from_slice(&metadata.created_at.as_secs().to_be_bytes());
    write_optional_time(&mut out, metadata.not_before);
    write_optional_time(&mut out, metadata.expires_at);
    match metadata.supersedes {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
        None => out.push(0),
    }
    write_optional_time(&mut out, metadata.revoked_at);
    let format = metadata.format_version.to_bytes();
    out.extend_from_slice(&format);
    write_len_prefixed(&mut out, record.public_key());
    out.extend_from_slice(&record.nonce_state().next_counter().to_be_bytes());
    write_len_prefixed(&mut out, record.secret_bytes());
    out
}

/// Decodes a canonical key record.
pub(crate) fn decode_record(bytes: &[u8]) -> Result<KeyRecord, KeyError> {
    if bytes.len() > MAX_RECORD_LEN {
        return Err(KeyError::ResourceLimit);
    }
    let mut reader = Reader::new(bytes);
    if reader.take(8)? != RECORD_MAGIC {
        return Err(KeyError::CorruptRecord);
    }
    if reader.u8()? != RECORD_VERSION {
        return Err(KeyError::CorruptRecord);
    }
    let id = KeyId::from_bytes(reader.array16()?);
    let identity_id = IdentityId::from_bytes(reader.array16()?);
    let version = KeyVersion::new(reader.u32()?).map_err(|_| KeyError::CorruptRecord)?;
    let algorithm = KeyAlgorithm::from_tag(reader.u8()?).map_err(|_| KeyError::CorruptRecord)?;
    let status = KeyStatus::from_tag(reader.u8()?)?;
    let created_at = Timestamp::from_secs(reader.u64()?);
    let not_before = read_optional_time(&mut reader)?;
    let expires_at = read_optional_time(&mut reader)?;
    let supersedes = match reader.u8()? {
        0 => None,
        1 => Some(KeyId::from_bytes(reader.array16()?)),
        _ => return Err(KeyError::CorruptRecord),
    };
    let revoked_at = read_optional_time(&mut reader)?;
    let format_version =
        FormatVersion::from_bytes(reader.array4()?).ok_or(KeyError::CorruptRecord)?;
    let public_key = reader.len_prefixed(MAX_RECORD_LEN)?.to_vec();
    let nonce_counter = reader.u64()?;
    if nonce_counter > aegis_primitives::aead::MAX_MESSAGES_PER_KEY {
        return Err(KeyError::CorruptRecord);
    }
    let secret = Zeroizing::new(reader.len_prefixed(MAX_RECORD_LEN)?.to_vec());
    if !reader.is_empty() {
        return Err(KeyError::CorruptRecord);
    }
    KeyRecord::new(
        KeyMetadata {
            id,
            identity_id,
            version,
            algorithm,
            status,
            created_at,
            not_before,
            expires_at,
            supersedes,
            revoked_at,
            format_version,
        },
        public_key,
        secret,
        NonceState::from_counter(nonce_counter).map_err(|_| KeyError::CorruptRecord)?,
    )
}

fn write_optional_time(out: &mut Vec<u8>, value: Option<Timestamp>) {
    match value {
        Some(timestamp) => {
            out.push(1);
            out.extend_from_slice(&timestamp.as_secs().to_be_bytes());
        }
        None => out.push(0),
    }
}

fn read_optional_time(reader: &mut Reader<'_>) -> Result<Option<Timestamp>, KeyError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(Timestamp::from_secs(reader.u64()?))),
        _ => Err(KeyError::CorruptRecord),
    }
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], KeyError> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(KeyError::CorruptRecord)?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, KeyError> {
        Ok(self.take(1)?[0])
    }

    fn array4(&mut self) -> Result<[u8; 4], KeyError> {
        self.take(4)?
            .try_into()
            .map_err(|_| KeyError::CorruptRecord)
    }

    fn array16(&mut self) -> Result<[u8; 16], KeyError> {
        self.take(16)?
            .try_into()
            .map_err(|_| KeyError::CorruptRecord)
    }

    fn u32(&mut self) -> Result<u32, KeyError> {
        Ok(u32::from_be_bytes(self.array4()?))
    }

    fn u64(&mut self) -> Result<u64, KeyError> {
        let bytes = self
            .take(8)?
            .try_into()
            .map_err(|_| KeyError::CorruptRecord)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn len_prefixed(&mut self, maximum: usize) -> Result<&'a [u8], KeyError> {
        let length = self.u32()? as usize;
        if length > maximum {
            return Err(KeyError::ResourceLimit);
        }
        self.take(length)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
