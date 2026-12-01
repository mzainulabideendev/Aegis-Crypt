//! Authenticated-encryption wrappers over reviewed implementations.
//!
//! Two reviewed RustCrypto AEADs are exposed behind one small interface:
//!
//! | [`AeadAlgorithm`] | Backend | Key | Nonce | Tag |
//! |---|---|---|---|---|
//! | `XChaCha20Poly1305` | `chacha20poly1305` | 32 B | 24 B | 16 B |
//! | `Aes256Gcm` | `aes-gcm` | 32 B | 12 B | 16 B |
//!
//! The wrappers add no cryptography of their own. Public encryption uses
//! [`AeadKey`], which owns the nonce sequence; raw nonce-based helpers remain
//! private to this crate for known-answer tests and backend dispatch.
//!
//! # Nonce requirements
//!
//! Both algorithms are **catastrophically broken by nonce reuse under the same
//! key**. The managed API uses a unique counter nonce and refuses encryption
//! after its invocation limit. Persist and restore its counter atomically with
//! the key; never roll either value back.
//!
//! # Limits
//!
//! - Ciphertext is `plaintext.len() + 16` bytes.
//! - One-shot operations accept at most 64 MiB of plaintext, to bound memory
//!   use when opening untrusted ciphertext. Larger objects should use chunks.
//! - `open` returns a [`Zeroizing`] buffer so recovered plaintext is wiped on
//!   drop.

use aead::generic_array::GenericArray;
use aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::{context::AeadContext, error::PrimitiveError, random::RandomError};

/// Maximum number of encryption operations under one managed key.
///
/// The limit is deliberately conservative for both backends. Persist and
/// restore the counter atomically with the key; never restore an older value.
pub const MAX_MESSAGES_PER_KEY: u64 = 1 << 32;
/// Maximum plaintext size accepted by one one-shot AEAD operation.
pub const MAX_AEAD_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;

/// The authenticated-encryption algorithms exposed by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// XChaCha20-Poly1305 (`draft-irtf-cfrg-xchacha-03`).
    XChaCha20Poly1305,
    /// AES-256-GCM (NIST SP 800-38D).
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// Canonical identifier used in documentation and formats.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            AeadAlgorithm::XChaCha20Poly1305 => "XCHACHA20-POLY1305",
            AeadAlgorithm::Aes256Gcm => "AES-256-GCM",
        }
    }

    /// Required key length in bytes (32 for both algorithms).
    #[must_use]
    pub const fn key_len(self) -> usize {
        32
    }

    /// Required nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            AeadAlgorithm::XChaCha20Poly1305 => 24,
            AeadAlgorithm::Aes256Gcm => 12,
        }
    }

    /// Authentication tag length in bytes (16 for both algorithms).
    #[must_use]
    pub const fn tag_len(self) -> usize {
        16
    }

    /// Resolves only algorithms implemented by this build.
    #[must_use]
    pub const fn from_id(id: aegis_core::AlgorithmId) -> Option<Self> {
        match id {
            aegis_core::AlgorithmId::Aes256Gcm => Some(Self::Aes256Gcm),
            aegis_core::AlgorithmId::XChaCha20Poly1305 => Some(Self::XChaCha20Poly1305),
            _ => None,
        }
    }

    /// Stable algorithm identifier.
    #[must_use]
    pub const fn algorithm_id(self) -> aegis_core::AlgorithmId {
        match self {
            Self::Aes256Gcm => aegis_core::AlgorithmId::Aes256Gcm,
            Self::XChaCha20Poly1305 => aegis_core::AlgorithmId::XChaCha20Poly1305,
        }
    }
}

/// Persistable monotonic state for a [`AeadKey`].
///
/// This value is not independently authenticated. Store it atomically with its
/// key in rollback-resistant storage; a counter rollback can reuse a nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceState {
    next_counter: u64,
}

impl NonceState {
    /// Creates a state value for controlled restoration from trusted storage.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidNonceState`] above the per-key limit.
    pub fn from_counter(next_counter: u64) -> Result<Self, PrimitiveError> {
        if next_counter > MAX_MESSAGES_PER_KEY {
            return Err(PrimitiveError::InvalidNonceState);
        }
        Ok(Self { next_counter })
    }

    /// Returns the next counter value to be used.
    #[must_use]
    pub const fn next_counter(self) -> u64 {
        self.next_counter
    }
}

/// An authenticated ciphertext and the nonce selected by its managed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedCiphertext {
    pub(crate) algorithm: AeadAlgorithm,
    pub(crate) nonce: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
}

impl ManagedCiphertext {
    /// Reconstructs a validated ciphertext from canonical serialized fields.
    ///
    /// Callers must bind the nonce to their expected sequence and authenticate
    /// all format fields through the supplied [`AeadContext`].
    pub fn from_parts(
        algorithm: AeadAlgorithm,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Self, PrimitiveError> {
        if nonce.len() != algorithm.nonce_len() {
            return Err(PrimitiveError::InvalidNonceLength {
                expected: algorithm.nonce_len(),
                actual: nonce.len(),
            });
        }
        if ciphertext.len() < algorithm.tag_len() {
            return Err(PrimitiveError::InvalidCiphertextLength {
                minimum: algorithm.tag_len(),
                actual: ciphertext.len(),
            });
        }
        if ciphertext.len() > MAX_AEAD_PLAINTEXT_LEN + algorithm.tag_len() {
            return Err(PrimitiveError::InputTooLarge {
                maximum: MAX_AEAD_PLAINTEXT_LEN + algorithm.tag_len(),
                actual: ciphertext.len(),
            });
        }
        Ok(Self {
            algorithm,
            nonce: nonce.to_vec(),
            ciphertext: ciphertext.to_vec(),
        })
    }

    /// Algorithm used to encrypt this value.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Nonce required to open this value.
    #[must_use]
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// Ciphertext including its authentication tag.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

/// A non-cloneable key with a per-key monotonic encryption nonce sequence.
///
/// Newly generated keys start at counter zero. Restored keys must use the
/// latest atomically persisted [`NonceState`], and storage must prevent
/// rollback. Encryption consumes a counter before invoking the backend, so a
/// failed seal never makes that nonce available again.
pub struct AeadKey {
    algorithm: AeadAlgorithm,
    key: Zeroizing<[u8; 32]>,
    next_counter: u64,
}

impl AeadKey {
    /// Generates a fresh 256-bit key and starts its nonce sequence at zero.
    ///
    /// # Errors
    /// Returns [`RandomError`] if the operating-system CSPRNG fails.
    pub fn generate(algorithm: AeadAlgorithm) -> Result<Self, RandomError> {
        let key = Zeroizing::new(crate::random::random_array::<32>()?);
        Ok(Self {
            algorithm,
            key,
            next_counter: 0,
        })
    }

    /// Restores a key and counter from trusted, rollback-resistant storage.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::InvalidKeyLength`] or
    /// [`PrimitiveError::InvalidNonceState`] for invalid input.
    pub fn restore(
        algorithm: AeadAlgorithm,
        key: &[u8],
        state: NonceState,
    ) -> Result<Self, PrimitiveError> {
        if key.len() != 32 {
            return Err(PrimitiveError::InvalidKeyLength {
                expected: 32,
                actual: key.len(),
            });
        }
        if state.next_counter > MAX_MESSAGES_PER_KEY {
            return Err(PrimitiveError::InvalidNonceState);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(key);
        Ok(Self {
            algorithm,
            key: secret,
            next_counter: state.next_counter,
        })
    }

    /// Encrypts with the next unique counter nonce and authenticates `context`.
    ///
    /// # Errors
    /// Returns [`PrimitiveError::NonceExhausted`], [`PrimitiveError::InvalidContext`],
    /// or [`PrimitiveError::EncryptionFailed`].
    pub fn seal(
        &mut self,
        context: &AeadContext<'_>,
        plaintext: &[u8],
    ) -> Result<ManagedCiphertext, PrimitiveError> {
        check_plaintext_len(plaintext.len())?;
        if self.next_counter >= MAX_MESSAGES_PER_KEY {
            return Err(PrimitiveError::NonceExhausted);
        }
        let counter = self.next_counter;
        self.next_counter += 1;
        let nonce = counter_nonce(self.algorithm, counter);
        let aad = context.encode(self.algorithm)?;
        let ciphertext = seal(self.algorithm, &self.key[..], &nonce, &aad, plaintext)?;
        Ok(ManagedCiphertext {
            algorithm: self.algorithm,
            nonce,
            ciphertext,
        })
    }

    /// Authenticates and decrypts without releasing plaintext on failure.
    ///
    /// # Errors
    /// Returns a uniform authentication error for an invalid tag, key, or data.
    pub fn open(
        &self,
        context: &AeadContext<'_>,
        encrypted: &ManagedCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
        if encrypted.algorithm != self.algorithm {
            return Err(PrimitiveError::AlgorithmMismatch);
        }
        let aad = context.encode(self.algorithm)?;
        open(
            self.algorithm,
            &self.key[..],
            &encrypted.nonce,
            &aad,
            &encrypted.ciphertext,
        )
    }

    /// Returns the algorithm allowlisted for this key.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Returns the next nonce counter for atomic persistence.
    #[must_use]
    pub const fn nonce_state(&self) -> NonceState {
        NonceState {
            next_counter: self.next_counter,
        }
    }
}

fn counter_nonce(algorithm: AeadAlgorithm, counter: u64) -> Vec<u8> {
    let mut nonce = vec![0u8; algorithm.nonce_len()];
    let counter_bytes = counter.to_be_bytes();
    let start = nonce.len() - counter_bytes.len();
    nonce[start..].copy_from_slice(&counter_bytes);
    nonce
}

#[cfg(test)]
mod managed_tests {
    use super::*;
    use crate::context::AeadPurpose;
    use aegis_core::FormatVersion;

    fn context(id: [u8; 16]) -> AeadContext<'static> {
        AeadContext::new(
            FormatVersion::CURRENT,
            AeadPurpose::Data,
            id,
            b"file metadata",
        )
        .unwrap()
    }

    #[test]
    fn managed_roundtrip_binds_context_and_uses_unique_nonces() {
        for algorithm in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::XChaCha20Poly1305] {
            let mut key = AeadKey::generate(algorithm).unwrap();
            let first = key.seal(&context([1; 16]), b"").unwrap();
            let second = key.seal(&context([1; 16]), b"boundary").unwrap();
            assert_ne!(first.nonce(), second.nonce());
            assert!(key.open(&context([1; 16]), &first).unwrap().is_empty());
            assert_eq!(
                key.open(&context([2; 16]), &second),
                Err(PrimitiveError::AuthenticationFailed)
            );
            assert_eq!(key.nonce_state().next_counter(), 2);
        }
    }

    #[test]
    fn managed_nonce_counter_persists_and_fails_closed_at_limit() {
        let key_bytes = [3u8; 32];
        let state = NonceState::from_counter(MAX_MESSAGES_PER_KEY - 1).unwrap();
        let mut key = AeadKey::restore(AeadAlgorithm::Aes256Gcm, &key_bytes, state).unwrap();
        let encrypted = key
            .seal(&context([4; 16]), b"last allowed operation")
            .unwrap();
        assert_eq!(
            encrypted.nonce(),
            &[0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(key.nonce_state().next_counter(), MAX_MESSAGES_PER_KEY);
        assert_eq!(
            key.seal(&context([4; 16]), b"must fail"),
            Err(PrimitiveError::NonceExhausted)
        );
        assert!(NonceState::from_counter(MAX_MESSAGES_PER_KEY + 1).is_err());
    }

    #[test]
    fn provider_keeps_nonce_management_and_algorithm_selection_explicit() {
        let provider = AeadAlgorithm::Aes256Gcm;
        let mut key = provider.generate_key().unwrap();
        let context = context([9; 16]);
        let ciphertext = provider.seal(&mut key, &context, b"provider path").unwrap();
        assert_eq!(
            &provider.open(&key, &context, &ciphertext).unwrap()[..],
            b"provider path"
        );
        assert_eq!(
            AeadAlgorithm::XChaCha20Poly1305.open(&key, &context, &ciphertext),
            Err(PrimitiveError::AlgorithmMismatch)
        );
    }

    #[test]
    fn one_shot_message_size_limit_is_enforced_at_the_boundary() {
        assert!(check_plaintext_len(MAX_AEAD_PLAINTEXT_LEN).is_ok());
        assert_eq!(
            check_plaintext_len(MAX_AEAD_PLAINTEXT_LEN + 1),
            Err(PrimitiveError::InputTooLarge {
                maximum: MAX_AEAD_PLAINTEXT_LEN,
                actual: MAX_AEAD_PLAINTEXT_LEN + 1,
            })
        );
    }

    #[test]
    fn context_rejects_unsupported_version_and_oversized_metadata() {
        let future = FormatVersion::try_new(2, 0).unwrap();
        assert!(matches!(
            AeadContext::new(future, AeadPurpose::Data, [0; 16], b""),
            Err(PrimitiveError::InvalidContext)
        ));
        let metadata = vec![0; crate::context::MAX_CONTEXT_METADATA_LEN + 1];
        assert!(matches!(
            AeadContext::new(
                FormatVersion::CURRENT,
                AeadPurpose::Data,
                [0; 16],
                &metadata
            ),
            Err(PrimitiveError::InvalidContext)
        ));
    }
}

/// Interface implemented by an allowlisted authenticated-encryption provider.
///
/// The interface intentionally does not accept caller-supplied nonces or raw
/// key bytes. Provider selection is explicit; callers must never negotiate or
/// silently fall back to another algorithm.
pub trait AeadProvider: Sync {
    /// Exact algorithm supplied by this provider.
    fn algorithm(&self) -> AeadAlgorithm;

    /// Generates a fresh key for this provider.
    fn generate_key(&self) -> Result<AeadKey, RandomError>;

    /// Encrypts with the managed key nonce sequence and explicit context.
    fn seal(
        &self,
        key: &mut AeadKey,
        context: &AeadContext<'_>,
        plaintext: &[u8],
    ) -> Result<ManagedCiphertext, PrimitiveError>;

    /// Authenticates and decrypts with the same explicit context.
    fn open(
        &self,
        key: &AeadKey,
        context: &AeadContext<'_>,
        ciphertext: &ManagedCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, PrimitiveError>;
}

impl AeadProvider for AeadAlgorithm {
    fn algorithm(&self) -> AeadAlgorithm {
        *self
    }

    fn generate_key(&self) -> Result<AeadKey, RandomError> {
        AeadKey::generate(*self)
    }

    fn seal(
        &self,
        key: &mut AeadKey,
        context: &AeadContext<'_>,
        plaintext: &[u8],
    ) -> Result<ManagedCiphertext, PrimitiveError> {
        if key.algorithm() != *self {
            return Err(PrimitiveError::AlgorithmMismatch);
        }
        key.seal(context, plaintext)
    }

    fn open(
        &self,
        key: &AeadKey,
        context: &AeadContext<'_>,
        ciphertext: &ManagedCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
        if key.algorithm() != *self {
            return Err(PrimitiveError::AlgorithmMismatch);
        }
        key.open(context, ciphertext)
    }
}

fn check_key_and_nonce(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
) -> Result<(), PrimitiveError> {
    if key.len() != algorithm.key_len() {
        return Err(PrimitiveError::InvalidKeyLength {
            expected: algorithm.key_len(),
            actual: key.len(),
        });
    }
    if nonce.len() != algorithm.nonce_len() {
        return Err(PrimitiveError::InvalidNonceLength {
            expected: algorithm.nonce_len(),
            actual: nonce.len(),
        });
    }
    Ok(())
}

fn check_plaintext_len(length: usize) -> Result<(), PrimitiveError> {
    if length > MAX_AEAD_PLAINTEXT_LEN {
        return Err(PrimitiveError::InputTooLarge {
            maximum: MAX_AEAD_PLAINTEXT_LEN,
            actual: length,
        });
    }
    Ok(())
}

/// Encrypts `plaintext` and returns `ciphertext || tag`.
///
/// # Errors
/// Returns [`PrimitiveError::InvalidKeyLength`] or
/// [`PrimitiveError::InvalidNonceLength`] on a size mismatch, and
/// [`PrimitiveError::EncryptionFailed`] if the backend fails.
fn seal(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    check_key_and_nonce(algorithm, key, nonce)?;
    check_plaintext_len(plaintext.len())?;
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let result = match algorithm {
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher =
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                    PrimitiveError::InvalidKeyLength {
                        expected: algorithm.key_len(),
                        actual: key.len(),
                    }
                })?;
            let nonce = GenericArray::from_slice(nonce);
            cipher.encrypt(nonce, payload)
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| {
                PrimitiveError::InvalidKeyLength {
                    expected: algorithm.key_len(),
                    actual: key.len(),
                }
            })?;
            let nonce = GenericArray::from_slice(nonce);
            cipher.encrypt(nonce, payload)
        }
    };
    result.map_err(|_| PrimitiveError::EncryptionFailed)
}

/// Verifies and decrypts `ciphertext || tag`.
///
/// Returns the recovered plaintext in a [`Zeroizing`] buffer.
///
/// # Errors
/// Returns [`PrimitiveError::InvalidKeyLength`],
/// [`PrimitiveError::InvalidNonceLength`], or
/// [`PrimitiveError::InvalidCiphertextLength`] on a size mismatch, and
/// [`PrimitiveError::AuthenticationFailed`] for any authentication failure.
/// The failure reason is deliberately uniform.
fn open(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    check_key_and_nonce(algorithm, key, nonce)?;
    if ciphertext.len() < algorithm.tag_len() {
        return Err(PrimitiveError::InvalidCiphertextLength {
            minimum: algorithm.tag_len(),
            actual: ciphertext.len(),
        });
    }
    let maximum = MAX_AEAD_PLAINTEXT_LEN + algorithm.tag_len();
    if ciphertext.len() > maximum {
        return Err(PrimitiveError::InputTooLarge {
            maximum,
            actual: ciphertext.len(),
        });
    }
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let result = match algorithm {
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher =
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                    PrimitiveError::InvalidKeyLength {
                        expected: algorithm.key_len(),
                        actual: key.len(),
                    }
                })?;
            let nonce = GenericArray::from_slice(nonce);
            cipher.decrypt(nonce, payload)
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| {
                PrimitiveError::InvalidKeyLength {
                    expected: algorithm.key_len(),
                    actual: key.len(),
                }
            })?;
            let nonce = GenericArray::from_slice(nonce);
            cipher.decrypt(nonce, payload)
        }
    };
    result
        .map(Zeroizing::new)
        .map_err(|_| PrimitiveError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::decode;

    struct XChaChaKat {
        plaintext: Vec<u8>,
        aad: Vec<u8>,
        key: Vec<u8>,
        nonce: Vec<u8>,
        expected: Vec<u8>,
    }

    fn kat_xchacha() -> XChaChaKat {
        // draft-irtf-cfrg-xchacha-03, Appendix A.3.1.
        let plaintext = decode(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
             73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
             6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
             637265656e20776f756c642062652069742e",
        )
        .unwrap();
        let aad = decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let key =
            decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let nonce = decode("404142434445464748494a4b4c4d4e4f5051525354555657").unwrap();
        let expected = decode(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e\
             c0875924c1c7987947deafd8780acf49",
        )
        .unwrap();
        XChaChaKat {
            plaintext,
            aad,
            key,
            nonce,
            expected,
        }
    }

    #[test]
    fn xchacha_known_answer() {
        let XChaChaKat {
            plaintext,
            aad,
            key,
            nonce,
            expected,
        } = kat_xchacha();
        let sealed = seal(
            AeadAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            &aad,
            &plaintext,
        )
        .unwrap();
        assert_eq!(sealed, expected);

        let opened = open(
            AeadAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            &aad,
            &sealed,
        )
        .unwrap();
        assert_eq!(&opened[..], &plaintext[..]);
    }

    #[test]
    fn aes_gcm_known_answer() {
        // NIST GCM test case 13: AES-256, K = 0^32, IV = 0^12, empty plaintext.
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let sealed = seal(AeadAlgorithm::Aes256Gcm, &key, &nonce, b"", b"").unwrap();
        assert_eq!(hex::encode(&sealed), "530f8afbc74536b9a963b4f1c4cb738b");
        let opened = open(AeadAlgorithm::Aes256Gcm, &key, &nonce, b"", &sealed).unwrap();
        assert!(opened.is_empty());
    }

    #[test]
    fn tampering_is_rejected() {
        let XChaChaKat {
            plaintext,
            aad,
            key,
            nonce,
            ..
        } = kat_xchacha();
        let mut sealed = seal(
            AeadAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            &aad,
            &plaintext,
        )
        .unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert_eq!(
            open(
                AeadAlgorithm::XChaCha20Poly1305,
                &key,
                &nonce,
                &aad,
                &sealed
            ),
            Err(PrimitiveError::AuthenticationFailed)
        );
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let XChaChaKat {
            plaintext,
            aad,
            key,
            nonce,
            ..
        } = kat_xchacha();
        let sealed = seal(
            AeadAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            &aad,
            &plaintext,
        )
        .unwrap();
        let mut wrong = aad.clone();
        wrong[0] ^= 0x01;
        assert_eq!(
            open(
                AeadAlgorithm::XChaCha20Poly1305,
                &key,
                &nonce,
                &wrong,
                &sealed
            ),
            Err(PrimitiveError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_bad_sizes() {
        let key = [0u8; 32];
        assert_eq!(
            seal(
                AeadAlgorithm::XChaCha20Poly1305,
                &key[..16],
                &[0u8; 24],
                b"",
                b""
            ),
            Err(PrimitiveError::InvalidKeyLength {
                expected: 32,
                actual: 16
            })
        );
        assert_eq!(
            seal(AeadAlgorithm::Aes256Gcm, &key, &[0u8; 24], b"", b""),
            Err(PrimitiveError::InvalidNonceLength {
                expected: 12,
                actual: 24
            })
        );
        assert_eq!(
            open(AeadAlgorithm::Aes256Gcm, &key, &[0u8; 12], b"", &[0u8; 8]),
            Err(PrimitiveError::InvalidCiphertextLength {
                minimum: 16,
                actual: 8
            })
        );
    }

    #[test]
    fn algorithm_properties() {
        for alg in [AeadAlgorithm::XChaCha20Poly1305, AeadAlgorithm::Aes256Gcm] {
            assert_eq!(alg.key_len(), 32);
            assert_eq!(alg.tag_len(), 16);
            assert!(!alg.id().is_empty());
        }
        assert_eq!(AeadAlgorithm::XChaCha20Poly1305.nonce_len(), 24);
        assert_eq!(AeadAlgorithm::Aes256Gcm.nonce_len(), 12);
    }
}
