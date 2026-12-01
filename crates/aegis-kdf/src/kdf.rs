//! AegisCrypt Key Derivation Function (KDF) module.
//!
//! This module provides domain-separated HKDF wrappers for deriving keys
//! from a master key or DEK. Each derivation uses a distinct, versioned
//! label to ensure cryptographic separation between different key purposes.
//!
//! # Domain Separation
//!
//! All HKDF calls use labels of the form:
//! ```text
//! "aegis/v{version}/{purpose}"
//! ```
//! where `purpose` is one of:
//! - `enc` → AEAD encryption key
//! - `mac` → metadata/MAC key (if separate from AEAD key)
//! - `nonce` → nonce derivation key (AES-GCM mode)
//! - `wrap` → key-wrapping key
//! - `auth` → authentication tag key
//!
//! This follows the design in `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md` §4.

use core::fmt;
use zeroize::Zeroizing;

use aegis_core::{
    error::AegisError,
    identifiers::{AlgorithmId, FormatVersion},
};
use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

/// Error type for KDF operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfError {
    /// The requested output length is invalid (zero or exceeds RFC 5869 limit).
    InvalidOutputLength { requested: usize, maximum: usize },
    /// The HKDF algorithm is not supported.
    UnsupportedAlgorithm,
    /// One output batch requested the same key purpose more than once.
    DuplicatePurpose,
    /// The caller-supplied domain context is too long.
    InvalidContextLength { provided: usize, maximum: usize },
    /// Underlying HKDF error (extract/expand failed).
    HkdfError,
    /// Format version not supported.
    UnsupportedVersion(u16),
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KdfError::InvalidOutputLength { requested, maximum } => {
                write!(
                    f,
                    "invalid output length: requested {requested}, maximum {maximum}"
                )
            }
            KdfError::UnsupportedAlgorithm => write!(f, "unsupported HKDF algorithm"),
            KdfError::DuplicatePurpose => write!(f, "duplicate KDF purpose"),
            KdfError::InvalidContextLength { provided, maximum } => {
                write!(f, "invalid context length: {provided}, maximum {maximum}")
            }
            KdfError::HkdfError => write!(f, "HKDF operation failed"),
            KdfError::UnsupportedVersion(v) => write!(f, "unsupported format version: {v}"),
        }
    }
}

impl std::error::Error for KdfError {}

impl From<KdfError> for AegisError {
    fn from(e: KdfError) -> Self {
        AegisError::CryptoError(e.to_string())
    }
}

/// Supported HKDF algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HkdfAlg {
    /// HKDF-SHA-256 (RFC 5869).
    Sha256,
    /// HKDF-SHA-512 (RFC 5869).
    Sha512,
}

impl HkdfAlg {
    /// Returns the maximum output length per RFC 5869 (255 * hash_len).
    #[must_use]
    pub const fn max_output_len(self) -> usize {
        match self {
            HkdfAlg::Sha256 => 255 * 32,
            HkdfAlg::Sha512 => 255 * 64,
        }
    }

    /// Returns the hash output length in bytes.
    #[must_use]
    pub const fn hash_len(self) -> usize {
        match self {
            HkdfAlg::Sha256 => 32,
            HkdfAlg::Sha512 => 64,
        }
    }

    /// Returns the corresponding `AlgorithmId`.
    #[must_use]
    pub const fn algorithm_id(self) -> AlgorithmId {
        match self {
            HkdfAlg::Sha256 => AlgorithmId::HkdfSha256,
            HkdfAlg::Sha512 => AlgorithmId::HkdfSha512,
        }
    }
}

/// Purpose for domain-separated key derivation.
///
/// Each purpose maps to a distinct HKDF `info` label, ensuring that
/// keys derived for different purposes are cryptographically independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KdfPurpose {
    /// AEAD encryption key for XChaCha20-Poly1305 or AES-256-GCM.
    Enc,
    /// Separate metadata MAC key (when not using AEAD's built-in authentication).
    Mac,
    /// Nonce derivation key (used for AES-GCM deterministic nonce construction).
    Nonce,
    /// Key-wrapping key (for wrapping DEKs).
    Wrap,
    /// Authentication tag key (for additional authentication).
    Auth,
}

impl KdfPurpose {
    /// Returns the domain-separated label for the given format version and purpose.
    ///
    /// The label format is: `"aegis/v{major}.{minor}/{purpose}"`
    #[must_use]
    pub fn label(self, version: FormatVersion) -> Option<&'static str> {
        match (version.major(), version.minor(), self) {
            (1, 0, KdfPurpose::Enc) => Some("aegis/v1/enc"),
            (1, 0, KdfPurpose::Mac) => Some("aegis/v1/mac"),
            (1, 0, KdfPurpose::Nonce) => Some("aegis/v1/nonce"),
            (1, 0, KdfPurpose::Wrap) => Some("aegis/v1/wrap"),
            (1, 0, KdfPurpose::Auth) => Some("aegis/v1/auth"),
            _ => None,
        }
    }
}

/// Maximum caller-supplied context bound into a derived key.
pub const MAX_KDF_CONTEXT_LEN: usize = 1024;

/// High-level KDF interface for AegisCrypt.
///
/// Provides domain-separated key derivation using HKDF. The `Kdf` struct
/// is constructed with a specific algorithm and format version, then used
/// to derive keys for various purposes from a shared input keying material (IKM).
///
/// # Example
///
/// ```rust
/// use aegis_kdf::{Kdf, HkdfAlg, KdfPurpose};
/// use aegis_core::identifiers::FormatVersion;
///
/// let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
/// let ikm = b"input keying material";
/// let enc_key = kdf.derive(KdfPurpose::Enc, b"salt", ikm, 32).unwrap();
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Kdf {
    algorithm: HkdfAlg,
    version: FormatVersion,
}

/// Provider interface for an explicitly selected HKDF profile.
pub trait KdfProvider {
    /// Stable identifier for the selected HKDF hash.
    fn algorithm_id(&self) -> AlgorithmId;

    /// Derives key bytes for a purpose and explicit operation context.
    fn derive_key(
        &self,
        purpose: KdfPurpose,
        context: &[u8],
        salt: &[u8],
        ikm: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KdfError>;
}

impl Kdf {
    /// Creates a new KDF instance for the given algorithm and format version.
    ///
    /// # Errors
    /// Returns `KdfError::UnsupportedVersion` if the format version is not supported.
    pub fn new(algorithm: HkdfAlg, version: FormatVersion) -> Result<Self, KdfError> {
        if version != FormatVersion::CURRENT {
            return Err(KdfError::UnsupportedVersion(version.major()));
        }
        Ok(Self { algorithm, version })
    }

    /// Derives a key for the given purpose using HKDF.
    ///
    /// # Arguments
    /// - `purpose`: The domain-separated purpose for this key.
    /// - `salt`: Optional salt (can be empty; RFC 5869 permits empty salt).
    /// - `ikm`: Input keying material (e.g., DEK or shared secret).
    /// - `length`: Desired output length in bytes.
    ///
    /// # Errors
    /// Returns `KdfError::InvalidOutputLength` if length is zero or exceeds
    /// the RFC 5869 limit (255 * hash_len).
    ///
    /// # Returns
    /// A `Zeroizing<Vec<u8>>` containing the derived key material.
    pub fn derive(
        &self,
        purpose: KdfPurpose,
        salt: &[u8],
        ikm: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KdfError> {
        self.derive_with_context(purpose, b"", salt, ikm, length)
    }

    /// Derives a key while binding application-specific context in HKDF `info`.
    ///
    /// The encoded `info` includes the stable versioned purpose label and a
    /// length-prefixed context, preventing ambiguous concatenation.
    pub fn derive_with_context(
        &self,
        purpose: KdfPurpose,
        context: &[u8],
        salt: &[u8],
        ikm: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KdfError> {
        if length == 0 || length > self.algorithm.max_output_len() {
            return Err(KdfError::InvalidOutputLength {
                requested: length,
                maximum: self.algorithm.max_output_len(),
            });
        }
        if context.len() > MAX_KDF_CONTEXT_LEN {
            return Err(KdfError::InvalidContextLength {
                provided: context.len(),
                maximum: MAX_KDF_CONTEXT_LEN,
            });
        }
        let Some(info) = encode_info(purpose, self.version, context)? else {
            return Err(KdfError::UnsupportedVersion(self.version.major()));
        };

        let mut okm = Zeroizing::new(vec![0u8; length]);
        match self.algorithm {
            HkdfAlg::Sha256 => {
                let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
                hk.expand(&info, &mut okm)
                    .map_err(|_| KdfError::HkdfError)?;
            }
            HkdfAlg::Sha512 => {
                let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
                hk.expand(&info, &mut okm)
                    .map_err(|_| KdfError::HkdfError)?;
            }
        }
        Ok(okm)
    }

    /// Derives multiple keys in a single call for efficiency.
    ///
    /// This is useful when you need both an encryption key and a MAC key,
    /// for example. It performs a single HKDF-Extract and multiple Expand
    /// operations with different labels.
    ///
    /// # Arguments
    /// - `salt`: Optional salt.
    /// - `ikm`: Input keying material.
    /// - `purposes_and_lengths`: Slice of `(purpose, length)` pairs.
    ///
    /// # Returns
    /// A vector of `Zeroizing<Vec<u8>>` in the same order as the input.
    pub fn derive_multiple(
        &self,
        salt: &[u8],
        ikm: &[u8],
        purposes_and_lengths: &[(KdfPurpose, usize)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KdfError> {
        self.derive_multiple_with_context(b"", salt, ikm, purposes_and_lengths)
    }

    /// Derives distinct outputs while binding a shared application context.
    pub fn derive_multiple_with_context(
        &self,
        context: &[u8],
        salt: &[u8],
        ikm: &[u8],
        purposes_and_lengths: &[(KdfPurpose, usize)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KdfError> {
        if context.len() > MAX_KDF_CONTEXT_LEN {
            return Err(KdfError::InvalidContextLength {
                provided: context.len(),
                maximum: MAX_KDF_CONTEXT_LEN,
            });
        }
        let mut results = Vec::with_capacity(purposes_and_lengths.len());

        for (index, &(purpose, len)) in purposes_and_lengths.iter().enumerate() {
            if len == 0 || len > self.algorithm.max_output_len() {
                return Err(KdfError::InvalidOutputLength {
                    requested: len,
                    maximum: self.algorithm.max_output_len(),
                });
            }
            if purposes_and_lengths[..index]
                .iter()
                .any(|(previous, _)| *previous == purpose)
            {
                return Err(KdfError::DuplicatePurpose);
            }
            if purpose.label(self.version).is_none() {
                return Err(KdfError::UnsupportedVersion(self.version.major()));
            }
        }

        // Single HKDF-Extract, multiple Expands
        match self.algorithm {
            HkdfAlg::Sha256 => {
                let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
                for &(purpose, len) in purposes_and_lengths {
                    let info = encode_info(purpose, self.version, context)?
                        .ok_or(KdfError::UnsupportedVersion(self.version.major()))?;
                    let mut okm = Zeroizing::new(vec![0u8; len]);
                    hk.expand(&info, &mut okm)
                        .map_err(|_| KdfError::HkdfError)?;
                    results.push(okm);
                }
            }
            HkdfAlg::Sha512 => {
                let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
                for &(purpose, len) in purposes_and_lengths {
                    let info = encode_info(purpose, self.version, context)?
                        .ok_or(KdfError::UnsupportedVersion(self.version.major()))?;
                    let mut okm = Zeroizing::new(vec![0u8; len]);
                    hk.expand(&info, &mut okm)
                        .map_err(|_| KdfError::HkdfError)?;
                    results.push(okm);
                }
            }
        }
        Ok(results)
    }

    /// Returns the algorithm used by this KDF.
    #[must_use]
    pub const fn algorithm(&self) -> HkdfAlg {
        self.algorithm
    }

    /// Returns the format version used by this KDF.
    #[must_use]
    pub const fn version(&self) -> FormatVersion {
        self.version
    }
}

impl KdfProvider for Kdf {
    fn algorithm_id(&self) -> AlgorithmId {
        self.algorithm.algorithm_id()
    }

    fn derive_key(
        &self,
        purpose: KdfPurpose,
        context: &[u8],
        salt: &[u8],
        ikm: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KdfError> {
        self.derive_with_context(purpose, context, salt, ikm, length)
    }
}

fn encode_info(
    purpose: KdfPurpose,
    version: FormatVersion,
    context: &[u8],
) -> Result<Option<Vec<u8>>, KdfError> {
    let Some(label) = purpose.label(version) else {
        return Ok(None);
    };
    let context_len = u32::try_from(context.len()).map_err(|_| KdfError::InvalidContextLength {
        provided: context.len(),
        maximum: MAX_KDF_CONTEXT_LEN,
    })?;
    let mut info = Vec::with_capacity(label.len() + 4 + context.len());
    info.extend_from_slice(label.as_bytes());
    info.extend_from_slice(&context_len.to_be_bytes());
    info.extend_from_slice(context);
    Ok(Some(info))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::identifiers::FormatVersion;

    #[test]
    fn kdf_new_valid_version() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        assert_eq!(kdf.algorithm(), HkdfAlg::Sha256);
        assert_eq!(kdf.version(), FormatVersion::CURRENT);
    }

    #[test]
    fn kdf_rejects_unsupported_version() {
        let v = FormatVersion::try_new(2, 0).unwrap();
        assert!(Kdf::new(HkdfAlg::Sha256, v).is_err());
    }

    #[test]
    fn derive_basic() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        let salt = b"salt";
        let ikm = b"input keying material";

        let key = kdf.derive(KdfPurpose::Enc, salt, ikm, 32).unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn derive_different_purposes_independent() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        let salt = b"salt";
        let ikm = b"input keying material";

        let enc_key = kdf.derive(KdfPurpose::Enc, salt, ikm, 32).unwrap();
        let mac_key = kdf.derive(KdfPurpose::Mac, salt, ikm, 32).unwrap();
        let nonce_key = kdf.derive(KdfPurpose::Nonce, salt, ikm, 32).unwrap();

        // Different purposes must produce different outputs
        assert_ne!(&enc_key[..], &mac_key[..]);
        assert_ne!(&enc_key[..], &nonce_key[..]);
        assert_ne!(&mac_key[..], &nonce_key[..]);
    }

    #[test]
    fn derive_rejects_invalid_lengths() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        let salt = b"salt";
        let ikm = b"ikm";

        assert!(kdf.derive(KdfPurpose::Enc, salt, ikm, 0).is_err());
        assert!(kdf
            .derive(KdfPurpose::Enc, salt, ikm, 255 * 32 + 1)
            .is_err());
    }

    #[test]
    fn derive_sha512() {
        let kdf = Kdf::new(HkdfAlg::Sha512, FormatVersion::CURRENT).unwrap();
        let salt = b"salt";
        let ikm = b"ikm";

        let key = kdf.derive(KdfPurpose::Enc, salt, ikm, 64).unwrap();
        assert_eq!(key.len(), 64);
    }

    #[test]
    fn derive_multiple() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        let salt = b"salt";
        let ikm = b"ikm";

        let keys = kdf
            .derive_multiple(
                salt,
                ikm,
                &[
                    (KdfPurpose::Enc, 32),
                    (KdfPurpose::Mac, 32),
                    (KdfPurpose::Nonce, 16),
                ],
            )
            .unwrap();

        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0].len(), 32);
        assert_eq!(keys[1].len(), 32);
        assert_eq!(keys[2].len(), 16);

        // All keys must be distinct
        assert_ne!(&keys[0][..], &keys[1][..]);
        assert_ne!(&keys[0][..], &keys[2][..]);
        assert_ne!(&keys[1][..], &keys[2][..]);
    }

    #[test]
    fn labels_match_spec() {
        // Verify labels match the specification in CRYPTOGRAPHIC_ARCHITECTURE.md §4
        let v1 = FormatVersion::CURRENT;
        assert_eq!(KdfPurpose::Enc.label(v1), Some("aegis/v1/enc"));
        assert_eq!(KdfPurpose::Mac.label(v1), Some("aegis/v1/mac"));
        assert_eq!(KdfPurpose::Nonce.label(v1), Some("aegis/v1/nonce"));
    }

    #[test]
    fn caller_context_is_bound_and_duplicate_purposes_fail_closed() {
        let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT).unwrap();
        let first = kdf
            .derive_with_context(KdfPurpose::Enc, b"object-a", b"salt", b"ikm", 32)
            .unwrap();
        let second = kdf
            .derive_with_context(KdfPurpose::Enc, b"object-b", b"salt", b"ikm", 32)
            .unwrap();
        assert_ne!(&first[..], &second[..]);
        assert!(matches!(
            kdf.derive_multiple(
                b"salt",
                b"ikm",
                &[(KdfPurpose::Enc, 32), (KdfPurpose::Enc, 32)]
            ),
            Err(KdfError::DuplicatePurpose)
        ));
        let metadata = vec![0; MAX_KDF_CONTEXT_LEN + 1];
        assert!(matches!(
            kdf.derive_with_context(KdfPurpose::Enc, &metadata, b"salt", b"ikm", 32),
            Err(KdfError::InvalidContextLength { .. })
        ));
    }

    #[test]
    fn rejects_future_minor_version() {
        let future = FormatVersion::try_new(1, 1).unwrap();
        assert!(matches!(
            Kdf::new(HkdfAlg::Sha256, future),
            Err(KdfError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn algorithm_ids_match() {
        assert_eq!(HkdfAlg::Sha256.algorithm_id(), AlgorithmId::HkdfSha256);
        assert_eq!(HkdfAlg::Sha512.algorithm_id(), AlgorithmId::HkdfSha512);
    }
}
