//! Versioned associated data for cryptographic operations.

use aegis_core::{AlgorithmId, FormatVersion};

use crate::{aead::AeadAlgorithm, error::PrimitiveError};

/// Maximum application metadata bound into one operation.
pub const MAX_CONTEXT_METADATA_LEN: usize = 1024 * 1024;

/// The cryptographic purpose associated with an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AeadPurpose {
    /// Bulk data encryption.
    Data = 1,
    /// Wrapping a data-encryption key.
    KeyWrap = 2,
}

/// Cleartext metadata that is authenticated, not encrypted, by the AEAD.
///
/// The encoded AAD binds the format version, exact algorithm, purpose,
/// 16-byte object identifier, and length-prefixed application metadata.
pub struct AeadContext<'a> {
    version: FormatVersion,
    purpose: AeadPurpose,
    object_id: [u8; 16],
    metadata: &'a [u8],
}

impl<'a> AeadContext<'a> {
    /// Builds a context for the currently supported format version.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidContext`] if the version is not
    /// supported or metadata exceeds [`MAX_CONTEXT_METADATA_LEN`].
    pub fn new(
        version: FormatVersion,
        purpose: AeadPurpose,
        object_id: [u8; 16],
        metadata: &'a [u8],
    ) -> Result<Self, PrimitiveError> {
        if version != FormatVersion::CURRENT || metadata.len() > MAX_CONTEXT_METADATA_LEN {
            return Err(PrimitiveError::InvalidContext);
        }
        Ok(Self {
            version,
            purpose,
            object_id,
            metadata,
        })
    }

    pub(crate) fn encode(&self, algorithm: AeadAlgorithm) -> Result<Vec<u8>, PrimitiveError> {
        let algorithm_id = match algorithm {
            AeadAlgorithm::Aes256Gcm => AlgorithmId::Aes256Gcm.as_str().as_bytes(),
            AeadAlgorithm::XChaCha20Poly1305 => AlgorithmId::XChaCha20Poly1305.as_str().as_bytes(),
        };
        let metadata_len =
            u32::try_from(self.metadata.len()).map_err(|_| PrimitiveError::InvalidContext)?;
        let algorithm_len =
            u8::try_from(algorithm_id.len()).map_err(|_| PrimitiveError::InvalidContext)?;
        let mut aad = Vec::with_capacity(
            4 + 1 + algorithm_id.len() + 1 + self.object_id.len() + 4 + self.metadata.len(),
        );
        aad.extend_from_slice(&self.version.to_bytes());
        aad.push(algorithm_len);
        aad.extend_from_slice(algorithm_id);
        aad.push(self.purpose as u8);
        aad.extend_from_slice(&self.object_id);
        aad.extend_from_slice(&metadata_len.to_be_bytes());
        aad.extend_from_slice(self.metadata);
        Ok(aad)
    }
}
