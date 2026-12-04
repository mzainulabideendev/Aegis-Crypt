//! Strict, bounded parser and encoder for the AegisCrypt file container v1.
//!
//! The file format fixes XChaCha20-Poly1305 as its only content and wrapping
//! AEAD. File input never selects an implementation or permits fallback.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use core::fmt;

/// Eight-byte magic at the beginning of each container.
pub const MAGIC: [u8; 8] = *b"AEGCRYPT";
/// Current container version, encoded as big-endian major/minor u16 values.
pub const VERSION: [u8; 4] = [0, 1, 0, 0];
/// Fixed v1 AEAD identifier: XChaCha20-Poly1305 only.
pub const AEAD_XCHACHA20_POLY1305: u8 = 1;
/// V1 password wrapping profile.
pub const PROFILE_PASSWORD: u8 = 1;
/// V1 X25519 + ML-KEM-768 recipient wrapping profile.
pub const PROFILE_RECIPIENT: u8 = 2;
/// Fixed v1 wrapping ciphertext size: 32-byte DEK plus 16-byte AEAD tag.
pub const WRAPPED_DEK_LEN: usize = 48;
/// ML-KEM-768 ciphertext (1088) followed by ephemeral X25519 public key (32).
pub const HYBRID_KEM_CIPHERTEXT_LEN: usize = 1120;
/// Maximum canonical header size.
pub const MAX_HEADER_LEN: usize = 2048;
/// Maximum encrypted manifest plaintext.
pub const MAX_MANIFEST_LEN: usize = 16 * 1024;
/// Minimum supported content chunk size.
pub const MIN_CHUNK_SIZE: u32 = 64 * 1024;
/// Maximum supported content chunk size.
pub const MAX_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Maximum relative path bytes stored inside the encrypted manifest.
pub const MAX_RELATIVE_PATH_LEN: usize = 4096;
/// Maximum metadata bytes stored inside the encrypted manifest.
pub const MAX_USER_METADATA_LEN: usize = 8 * 1024;

const COMMON_HEADER_LEN: usize = 36;
const PASSWORD_FIELDS_LEN: usize = 16 + 4 + 4 + 4;
const RECIPIENT_FIELDS_LEN: usize = 16 + HYBRID_KEM_CIPHERTEXT_LEN;
const WRAP_FIELDS_LEN: usize = 24 + WRAPPED_DEK_LEN;
const COMMITMENT_LEN: usize = 32;

/// Explicit key-wrapping profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Argon2id-derived wrapping key.
    Password,
    /// X25519 + ML-KEM-768 hybrid-derived wrapping key.
    Recipient,
}

/// Profile-specific fields present before the common wrapped-DEK fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileFields {
    /// Argon2id salt and the only supported parameter set for v1.
    Password {
        salt: [u8; 16],
        memory_kib: u32,
        time_cost: u32,
        lanes: u32,
    },
    /// Recipient key identifier and fixed-length hybrid KEM ciphertext.
    Recipient {
        recipient_id: [u8; 16],
        kem_ciphertext: Box<[u8; HYBRID_KEM_CIPHERTEXT_LEN]>,
    },
}

/// Parsed or constructed v1 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    chunk_size: u32,
    file_id: [u8; 16],
    fields: ProfileFields,
    wrap_nonce: [u8; 24],
    wrapped_dek: [u8; WRAPPED_DEK_LEN],
    commitment: [u8; COMMITMENT_LEN],
}

impl Header {
    /// Constructs a header after validating its fixed profile parameters.
    pub fn new(
        chunk_size: u32,
        file_id: [u8; 16],
        fields: ProfileFields,
        wrap_nonce: [u8; 24],
        wrapped_dek: [u8; WRAPPED_DEK_LEN],
        commitment: [u8; COMMITMENT_LEN],
    ) -> Result<Self, FormatError> {
        validate_chunk_size(chunk_size)?;
        validate_fields(&fields)?;
        if wrap_nonce != [0u8; 24] {
            return Err(FormatError::InvalidNonce);
        }
        Ok(Self {
            chunk_size,
            file_id,
            fields,
            wrap_nonce,
            wrapped_dek,
            commitment,
        })
    }

    /// Selected v1 wrapping profile.
    #[must_use]
    pub const fn profile(&self) -> Profile {
        match &self.fields {
            ProfileFields::Password { .. } => Profile::Password,
            ProfileFields::Recipient { .. } => Profile::Recipient,
        }
    }

    /// Authenticated chunk size.
    #[must_use]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Random per-container identifier.
    #[must_use]
    pub const fn file_id(&self) -> &[u8; 16] {
        &self.file_id
    }

    /// Profile-specific parameters.
    #[must_use]
    pub const fn fields(&self) -> &ProfileFields {
        &self.fields
    }

    /// Nonce used to wrap the DEK.
    #[must_use]
    pub const fn wrap_nonce(&self) -> &[u8; 24] {
        &self.wrap_nonce
    }

    /// Wrapped 32-byte DEK and its 16-byte authentication tag.
    #[must_use]
    pub const fn wrapped_dek(&self) -> &[u8; WRAPPED_DEK_LEN] {
        &self.wrapped_dek
    }

    /// Header key-commitment value.
    #[must_use]
    pub const fn commitment(&self) -> &[u8; COMMITMENT_LEN] {
        &self.commitment
    }

    /// Encodes the canonical authenticated header.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.core_bytes();
        bytes.extend_from_slice(&self.wrap_nonce);
        bytes.extend_from_slice(&self.wrapped_dek);
        bytes.extend_from_slice(&self.commitment);
        bytes
    }

    /// Encodes fields that determine key wrapping, excluding wrapped bytes and
    /// the commitment. These bytes are authenticated by the key-wrap AEAD.
    #[must_use]
    pub fn wrap_context(&self) -> Vec<u8> {
        self.core_bytes()
    }

    /// Encodes the recipient KEM context, which does not include its
    /// encapsulation output and therefore avoids a circular dependency.
    pub fn recipient_kem_context(
        chunk_size: u32,
        file_id: [u8; 16],
        recipient_id: [u8; 16],
    ) -> Result<Vec<u8>, FormatError> {
        validate_chunk_size(chunk_size)?;
        let mut bytes = common_bytes(chunk_size, file_id, PROFILE_RECIPIENT);
        bytes.extend_from_slice(&recipient_id);
        Ok(bytes)
    }

    /// Parses one canonical header without allocating from untrusted lengths.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), FormatError> {
        if bytes.len() < COMMON_HEADER_LEN {
            return Err(FormatError::Truncated);
        }
        if bytes[..8] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        if bytes[8..12] != VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        let profile_id = bytes[12];
        if bytes[13] != AEAD_XCHACHA20_POLY1305 {
            return Err(FormatError::UnsupportedAlgorithm);
        }
        if bytes[14] != 0 || bytes[15] != 0 {
            return Err(FormatError::ReservedField);
        }
        let chunk_size = u32::from_be_bytes(
            bytes[16..20]
                .try_into()
                .map_err(|_| FormatError::Truncated)?,
        );
        validate_chunk_size(chunk_size)?;
        let file_id: [u8; 16] = bytes[20..36]
            .try_into()
            .map_err(|_| FormatError::Truncated)?;

        let (fields, profile_len) = match profile_id {
            PROFILE_PASSWORD => {
                let expected =
                    COMMON_HEADER_LEN + PASSWORD_FIELDS_LEN + WRAP_FIELDS_LEN + COMMITMENT_LEN;
                if bytes.len() < expected {
                    return Err(FormatError::Truncated);
                }
                let salt = bytes[36..52]
                    .try_into()
                    .map_err(|_| FormatError::Truncated)?;
                let memory_kib = read_u32(bytes, 52)?;
                let time_cost = read_u32(bytes, 56)?;
                let lanes = read_u32(bytes, 60)?;
                let fields = ProfileFields::Password {
                    salt,
                    memory_kib,
                    time_cost,
                    lanes,
                };
                validate_fields(&fields)?;
                (fields, PASSWORD_FIELDS_LEN)
            }
            PROFILE_RECIPIENT => {
                let expected =
                    COMMON_HEADER_LEN + RECIPIENT_FIELDS_LEN + WRAP_FIELDS_LEN + COMMITMENT_LEN;
                if bytes.len() < expected {
                    return Err(FormatError::Truncated);
                }
                let recipient_id = bytes[36..52]
                    .try_into()
                    .map_err(|_| FormatError::Truncated)?;
                let kem_ciphertext = Box::new(
                    bytes[52..52 + HYBRID_KEM_CIPHERTEXT_LEN]
                        .try_into()
                        .map_err(|_| FormatError::Truncated)?,
                );
                let fields = ProfileFields::Recipient {
                    recipient_id,
                    kem_ciphertext,
                };
                (fields, RECIPIENT_FIELDS_LEN)
            }
            _ => return Err(FormatError::UnsupportedProfile),
        };
        let wrap_start = COMMON_HEADER_LEN + profile_len;
        let wrap_nonce = bytes[wrap_start..wrap_start + 24]
            .try_into()
            .map_err(|_| FormatError::Truncated)?;
        let wrapped_dek = bytes[wrap_start + 24..wrap_start + 24 + WRAPPED_DEK_LEN]
            .try_into()
            .map_err(|_| FormatError::Truncated)?;
        let commitment = bytes
            [wrap_start + 24 + WRAPPED_DEK_LEN..wrap_start + 24 + WRAPPED_DEK_LEN + COMMITMENT_LEN]
            .try_into()
            .map_err(|_| FormatError::Truncated)?;
        let header_len = wrap_start + WRAP_FIELDS_LEN + COMMITMENT_LEN;
        if header_len > MAX_HEADER_LEN {
            return Err(FormatError::HeaderTooLarge);
        }
        let header = Self::new(
            chunk_size,
            file_id,
            fields,
            wrap_nonce,
            wrapped_dek,
            commitment,
        )?;
        if header.encode().as_slice() != &bytes[..header_len] {
            return Err(FormatError::NonCanonical);
        }
        Ok((header, header_len))
    }

    fn core_bytes(&self) -> Vec<u8> {
        match &self.fields {
            ProfileFields::Password {
                salt,
                memory_kib,
                time_cost,
                lanes,
            } => {
                let mut bytes = common_bytes(self.chunk_size, self.file_id, PROFILE_PASSWORD);
                bytes.extend_from_slice(salt);
                bytes.extend_from_slice(&memory_kib.to_be_bytes());
                bytes.extend_from_slice(&time_cost.to_be_bytes());
                bytes.extend_from_slice(&lanes.to_be_bytes());
                bytes
            }
            ProfileFields::Recipient {
                recipient_id,
                kem_ciphertext,
            } => {
                let mut bytes = common_bytes(self.chunk_size, self.file_id, PROFILE_RECIPIENT);
                bytes.extend_from_slice(recipient_id);
                bytes.extend_from_slice(&kem_ciphertext[..]);
                bytes
            }
        }
    }
}

fn common_bytes(chunk_size: u32, file_id: [u8; 16], profile: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(COMMON_HEADER_LEN);
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&VERSION);
    bytes.push(profile);
    bytes.push(AEAD_XCHACHA20_POLY1305);
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&chunk_size.to_be_bytes());
    bytes.extend_from_slice(&file_id);
    bytes
}

fn validate_fields(fields: &ProfileFields) -> Result<(), FormatError> {
    if let ProfileFields::Password {
        memory_kib,
        time_cost,
        lanes,
        ..
    } = fields
    {
        if *memory_kib != 64 * 1024 || *time_cost != 3 || *lanes != 1 {
            return Err(FormatError::UnsupportedParameters);
        }
    }
    Ok(())
}

/// Rejects unsupported resource profiles and all values not on the allowlist.
pub fn validate_chunk_size(size: u32) -> Result<(), FormatError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&size) || !size.is_multiple_of(MIN_CHUNK_SIZE) {
        return Err(FormatError::InvalidChunkSize);
    }
    Ok(())
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, FormatError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(FormatError::Truncated)?;
    Ok(u32::from_be_bytes(
        slice.try_into().map_err(|_| FormatError::Truncated)?,
    ))
}

/// Clear record type byte in the v1 stream.
pub const RECORD_CHUNK: u8 = 1;
/// Clear final-manifest record type byte in the v1 stream.
pub const RECORD_MANIFEST: u8 = 2;
/// Fixed record header length: type (1), sequence number (8), ciphertext length (4).
pub const RECORD_HEADER_LEN: usize = 13;

/// Strict record header. The type and sequence are authenticated again as AEAD
/// associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Record type: chunk or final manifest.
    pub kind: u8,
    /// Required contiguous sequence number.
    pub index: u64,
    /// Ciphertext length including the AEAD tag.
    pub ciphertext_len: u32,
}

impl RecordHeader {
    /// Encodes a canonical 13-byte record header.
    #[must_use]
    pub fn encode(self) -> [u8; RECORD_HEADER_LEN] {
        let mut bytes = [0u8; RECORD_HEADER_LEN];
        bytes[0] = self.kind;
        bytes[1..9].copy_from_slice(&self.index.to_be_bytes());
        bytes[9..13].copy_from_slice(&self.ciphertext_len.to_be_bytes());
        bytes
    }

    /// Parses a record header.
    pub fn parse(bytes: [u8; RECORD_HEADER_LEN]) -> Result<Self, FormatError> {
        if bytes[0] != RECORD_CHUNK && bytes[0] != RECORD_MANIFEST {
            return Err(FormatError::InvalidRecordType);
        }
        let index = u64::from_be_bytes(bytes[1..9].try_into().map_err(|_| FormatError::Truncated)?);
        let ciphertext_len = u32::from_be_bytes(
            bytes[9..13]
                .try_into()
                .map_err(|_| FormatError::Truncated)?,
        );
        if ciphertext_len < 16 {
            return Err(FormatError::InvalidRecordLength);
        }
        Ok(Self {
            kind: bytes[0],
            index,
            ciphertext_len,
        })
    }
}

/// File metadata authenticated by the encrypted final manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Canonical relative path for folder operations; empty for single-file metadata.
    pub relative_path: String,
    /// Sanitized read/write permission bits only.
    pub permission_bits: u32,
    /// Exact authenticated plaintext byte length.
    pub plaintext_len: u64,
    /// Number of sequential encrypted chunks.
    pub chunk_count: u64,
    /// Application metadata, authenticated and encrypted with the manifest.
    pub user_metadata: Vec<u8>,
}

impl Manifest {
    /// Encodes the canonical manifest body.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let path = self.relative_path.as_bytes();
        if path.len() > MAX_RELATIVE_PATH_LEN || self.user_metadata.len() > MAX_USER_METADATA_LEN {
            return Err(FormatError::ManifestTooLarge);
        }
        let mut bytes = Vec::with_capacity(32 + path.len() + self.user_metadata.len());
        bytes.extend_from_slice(b"MAN1");
        bytes.extend_from_slice(&self.chunk_count.to_be_bytes());
        bytes.extend_from_slice(&self.plaintext_len.to_be_bytes());
        bytes.extend_from_slice(&self.permission_bits.to_be_bytes());
        bytes.extend_from_slice(&(path.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.user_metadata.len() as u32).to_be_bytes());
        bytes.extend_from_slice(path);
        bytes.extend_from_slice(&self.user_metadata);
        if bytes.len() > MAX_MANIFEST_LEN {
            return Err(FormatError::ManifestTooLarge);
        }
        Ok(bytes)
    }

    /// Strictly parses a bounded manifest body.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        const FIXED_LEN: usize = 32;
        if bytes.len() < FIXED_LEN || bytes.len() > MAX_MANIFEST_LEN {
            return Err(FormatError::InvalidManifest);
        }
        if &bytes[..4] != b"MAN1" {
            return Err(FormatError::InvalidManifest);
        }
        let chunk_count = read_u64(bytes, 4)?;
        let plaintext_len = read_u64(bytes, 12)?;
        let permission_bits = read_u32(bytes, 20)?;
        if permission_bits & !0o666 != 0 {
            return Err(FormatError::InvalidManifest);
        }
        let path_len = read_u32(bytes, 24)? as usize;
        let metadata_len = read_u32(bytes, 28)? as usize;
        if path_len > MAX_RELATIVE_PATH_LEN || metadata_len > MAX_USER_METADATA_LEN {
            return Err(FormatError::ManifestTooLarge);
        }
        let expected = FIXED_LEN
            .checked_add(path_len)
            .and_then(|len| len.checked_add(metadata_len))
            .ok_or(FormatError::InvalidManifest)?;
        if expected != bytes.len() {
            return Err(FormatError::InvalidManifest);
        }
        let path = core::str::from_utf8(&bytes[FIXED_LEN..FIXED_LEN + path_len])
            .map_err(|_| FormatError::InvalidManifest)?;
        let user_metadata = bytes[FIXED_LEN + path_len..].to_vec();
        Ok(Self {
            relative_path: path.to_owned(),
            permission_bits,
            plaintext_len,
            chunk_count,
            user_metadata,
        })
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, FormatError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(FormatError::Truncated)?;
    Ok(u64::from_be_bytes(
        slice.try_into().map_err(|_| FormatError::Truncated)?,
    ))
}

/// Strict format parsing/encoding failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// Input ended before a complete field was available.
    Truncated,
    /// Magic does not match.
    InvalidMagic,
    /// Version is not supported.
    UnsupportedVersion,
    /// Profile is not supported.
    UnsupportedProfile,
    /// Algorithm is not allowlisted.
    UnsupportedAlgorithm,
    /// Reserved field must be zero.
    ReservedField,
    /// Chunk size is outside the v1 allowlist.
    InvalidChunkSize,
    /// Argon2 parameter set is not the fixed v1 profile.
    UnsupportedParameters,
    /// The v1 key-wrapping nonce is not the canonical zero counter nonce.
    InvalidNonce,
    /// Header exceeds its hard maximum.
    HeaderTooLarge,
    /// Header bytes are not canonical.
    NonCanonical,
    /// Record marker is invalid.
    InvalidRecordType,
    /// Record ciphertext size is invalid.
    InvalidRecordLength,
    /// Manifest is malformed or has inconsistent lengths.
    InvalidManifest,
    /// Manifest path or metadata exceeds its bound.
    ManifestTooLarge,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated container",
            Self::InvalidMagic => "invalid container magic",
            Self::UnsupportedVersion => "unsupported container version",
            Self::UnsupportedProfile => "unsupported container profile",
            Self::UnsupportedAlgorithm => "unsupported container algorithm",
            Self::ReservedField => "non-zero reserved field",
            Self::InvalidChunkSize => "invalid chunk size",
            Self::UnsupportedParameters => "unsupported cryptographic parameters",
            Self::InvalidNonce => "invalid v1 key-wrapping nonce",
            Self::HeaderTooLarge => "container header too large",
            Self::NonCanonical => "non-canonical container header",
            Self::InvalidRecordType => "invalid container record type",
            Self::InvalidRecordLength => "invalid record length",
            Self::InvalidManifest => "invalid authenticated manifest",
            Self::ManifestTooLarge => "manifest exceeds limits",
        })
    }
}

impl std::error::Error for FormatError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn password_header() -> Header {
        Header::new(
            MIN_CHUNK_SIZE,
            [7; 16],
            ProfileFields::Password {
                salt: [8; 16],
                memory_kib: 64 * 1024,
                time_cost: 3,
                lanes: 1,
            },
            [0; 24],
            [10; WRAPPED_DEK_LEN],
            [11; COMMITMENT_LEN],
        )
        .unwrap()
    }

    #[test]
    fn password_header_roundtrips_canonically() {
        let header = password_header();
        let encoded = header.encode();
        let (parsed, consumed) = Header::parse(&encoded).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(consumed, encoded.len());
        assert_eq!(header.profile(), Profile::Password);
    }

    #[test]
    fn rejects_header_downgrade_and_resource_parameters() {
        let mut encoded = password_header().encode();
        encoded[13] = 99;
        assert_eq!(
            Header::parse(&encoded),
            Err(FormatError::UnsupportedAlgorithm)
        );
        let mut encoded = password_header().encode();
        encoded[55] = 2;
        assert_eq!(
            Header::parse(&encoded),
            Err(FormatError::UnsupportedParameters)
        );
        let mut encoded = password_header().encode();
        encoded[14] = 1;
        assert_eq!(Header::parse(&encoded), Err(FormatError::ReservedField));
        let mut encoded = password_header().encode();
        encoded[64] = 1;
        assert_eq!(Header::parse(&encoded), Err(FormatError::InvalidNonce));
    }

    #[test]
    fn manifest_roundtrip_and_bounds() {
        let manifest = Manifest {
            relative_path: "folder/file.txt".to_owned(),
            permission_bits: 0o640,
            plaintext_len: 17,
            chunk_count: 1,
            user_metadata: vec![3; 4],
        };
        assert_eq!(
            Manifest::parse(&manifest.encode().unwrap()).unwrap(),
            manifest
        );
        let invalid = Manifest {
            permission_bits: 0o777,
            ..manifest
        };
        assert_eq!(
            Manifest::parse(&invalid.encode().unwrap()),
            Err(FormatError::InvalidManifest)
        );
    }

    #[test]
    fn record_header_validates_type_and_length() {
        let record = RecordHeader {
            kind: RECORD_CHUNK,
            index: 42,
            ciphertext_len: 100,
        };
        assert_eq!(RecordHeader::parse(record.encode()).unwrap(), record);
        assert_eq!(
            RecordHeader::parse([0; RECORD_HEADER_LEN]),
            Err(FormatError::InvalidRecordType)
        );
    }
}
