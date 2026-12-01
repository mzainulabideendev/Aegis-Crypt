//! Authenticated wrapping for 256-bit data-encryption keys.
//!
//! Use a dedicated wrapping key, not a bulk-data encryption key. Derive
//! purpose-separated keys with `aegis-kdf` where the caller has a master key.

use aegis_core::FormatVersion;
use zeroize::Zeroizing;

use crate::{
    aead::{AeadKey, ManagedCiphertext},
    context::{AeadContext, AeadPurpose},
    error::PrimitiveError,
};

/// Context binding a wrapped key to its recipient/object and metadata.
pub struct KeyWrapContext<'a>(AeadContext<'a>);

impl<'a> KeyWrapContext<'a> {
    /// Creates a key-wrap context for a specific object or recipient.
    ///
    /// `object_id` is an application-defined, fixed 16-byte identifier.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidContext`] for unsupported versions or
    /// oversized metadata.
    pub fn new(
        version: FormatVersion,
        object_id: [u8; 16],
        metadata: &'a [u8],
    ) -> Result<Self, PrimitiveError> {
        Ok(Self(AeadContext::new(
            version,
            AeadPurpose::KeyWrap,
            object_id,
            metadata,
        )?))
    }
}

/// Authenticated encrypted data-key material.
///
/// The application/container format must serialize the algorithm identifier,
/// nonce, and ciphertext canonically and authenticate them through the context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKey(ManagedCiphertext);

impl WrappedKey {
    /// Algorithm used to wrap the key.
    #[must_use]
    pub const fn algorithm(&self) -> crate::aead::AeadAlgorithm {
        self.0.algorithm()
    }

    /// Returns the wrapping nonce.
    #[must_use]
    pub fn nonce(&self) -> &[u8] {
        self.0.nonce()
    }

    /// Returns wrapped key bytes (ciphertext and tag).
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        self.0.ciphertext()
    }

    /// Reconstructs a wrapped key from validated, serialized fields.
    ///
    /// # Errors
    /// Returns a length error unless the nonce has the algorithm's exact
    /// length and ciphertext is exactly 32 bytes plus the authentication tag.
    /// The format parser remains responsible for canonical field encoding.
    pub fn from_parts(
        algorithm: crate::aead::AeadAlgorithm,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Self, PrimitiveError> {
        if nonce.len() != algorithm.nonce_len() {
            return Err(PrimitiveError::InvalidNonceLength {
                expected: algorithm.nonce_len(),
                actual: nonce.len(),
            });
        }
        let expected_ciphertext_len = 32 + algorithm.tag_len();
        if ciphertext.len() < expected_ciphertext_len {
            return Err(PrimitiveError::InvalidCiphertextLength {
                minimum: expected_ciphertext_len,
                actual: ciphertext.len(),
            });
        }
        if ciphertext.len() > expected_ciphertext_len {
            return Err(PrimitiveError::InputTooLarge {
                maximum: expected_ciphertext_len,
                actual: ciphertext.len(),
            });
        }
        Ok(Self(ManagedCiphertext {
            algorithm,
            nonce: nonce.to_vec(),
            ciphertext: ciphertext.to_vec(),
        }))
    }
}

/// Wraps a 32-byte data-encryption key under a managed AEAD key.
///
/// # Errors
/// Returns `InvalidKeyLength` unless `data_key` is exactly 32 bytes, or
/// propagates nonce/context/encryption errors.
pub fn wrap_key(
    wrapping_key: &mut AeadKey,
    context: &KeyWrapContext<'_>,
    data_key: &[u8],
) -> Result<WrappedKey, PrimitiveError> {
    if data_key.len() != 32 {
        return Err(PrimitiveError::InvalidKeyLength {
            expected: 32,
            actual: data_key.len(),
        });
    }
    wrapping_key.seal(&context.0, data_key).map(WrappedKey)
}

/// Authenticates and unwraps a 32-byte data-encryption key.
///
/// Authentication and unwrapped-length failures have one error result.
pub fn unwrap_key(
    wrapping_key: &AeadKey,
    context: &KeyWrapContext<'_>,
    wrapped: &WrappedKey,
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    let key = wrapping_key.open(&context.0, &wrapped.0)?;
    if key.len() != 32 {
        return Err(PrimitiveError::AuthenticationFailed);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::AeadAlgorithm;

    #[test]
    fn wraps_key_and_binds_context() {
        let mut wrapping_key = AeadKey::generate(AeadAlgorithm::XChaCha20Poly1305).unwrap();
        let context =
            KeyWrapContext::new(FormatVersion::CURRENT, [1; 16], b"recipient=alice").unwrap();
        let wrapped = wrap_key(&mut wrapping_key, &context, &[7; 32]).unwrap();
        assert_eq!(
            &unwrap_key(&wrapping_key, &context, &wrapped).unwrap()[..],
            &[7; 32]
        );

        let wrong_context =
            KeyWrapContext::new(FormatVersion::CURRENT, [2; 16], b"recipient=alice").unwrap();
        assert_eq!(
            unwrap_key(&wrapping_key, &wrong_context, &wrapped),
            Err(PrimitiveError::AuthenticationFailed)
        );
    }

    #[test]
    fn wrapped_key_rejects_tampering_and_bad_lengths() {
        let mut wrapping_key = AeadKey::generate(AeadAlgorithm::Aes256Gcm).unwrap();
        let context = KeyWrapContext::new(FormatVersion::CURRENT, [0; 16], b"").unwrap();
        let wrapped = wrap_key(&mut wrapping_key, &context, &[9; 32]).unwrap();
        let mut damaged = wrapped.ciphertext().to_vec();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let damaged =
            WrappedKey::from_parts(wrapped.algorithm(), wrapped.nonce(), &damaged).unwrap();
        assert_eq!(
            unwrap_key(&wrapping_key, &context, &damaged),
            Err(PrimitiveError::AuthenticationFailed)
        );
        assert!(wrap_key(&mut wrapping_key, &context, &[0; 31]).is_err());
        assert!(WrappedKey::from_parts(AeadAlgorithm::Aes256Gcm, &[0; 11], &[0; 16]).is_err());
        assert!(WrappedKey::from_parts(AeadAlgorithm::Aes256Gcm, &[0; 12], &[0; 49]).is_err());
    }
}
