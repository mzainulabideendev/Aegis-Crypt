//! Authenticated-encryption wrappers over reviewed implementations.
//!
//! Two reviewed RustCrypto AEADs are exposed behind one small interface:
//!
//! | [`AeadAlgorithm`] | Backend | Key | Nonce | Tag |
//! |---|---|---|---|---|
//! | `XChaCha20Poly1305` | `chacha20poly1305` | 32 B | 24 B | 16 B |
//! | `Aes256Gcm` | `aes-gcm` | 32 B | 12 B | 16 B |
//!
//! The wrappers add no cryptography of their own. They validate lengths,
//! delegate to the backend, and return uniformly typed errors.
//!
//! # Nonce requirements
//!
//! Both algorithms are **catastrophically broken by nonce reuse under the same
//! key**. These wrappers do not track or detect reuse. The caller must:
//!
//! - use a fresh random nonce for every message under a given key, or
//! - derive nonces deterministically from a counter that never repeats.
//!
//! XChaCha20-Poly1305's 24-byte nonce is wide enough for random generation;
//! AES-256-GCM's 12-byte nonce requires a counter or a disciplined random
//! strategy with a hard message-count limit.
//!
//! # Limits
//!
//! - Ciphertext is `plaintext.len() + 16` bytes.
//! - Inputs larger than the caller's memory budget are rejected by the
//!   allocator, not by these wrappers; callers should enforce their own size
//!   limits before calling.
//! - `open` returns a [`Zeroizing`] buffer so recovered plaintext is wiped on
//!   drop.

use aead::generic_array::GenericArray;
use aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::error::PrimitiveError;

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

/// Encrypts `plaintext` and returns `ciphertext || tag`.
///
/// # Errors
/// Returns [`PrimitiveError::InvalidKeyLength`] or
/// [`PrimitiveError::InvalidNonceLength`] on a size mismatch, and
/// [`PrimitiveError::EncryptionFailed`] if the backend fails.
pub fn seal(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PrimitiveError> {
    check_key_and_nonce(algorithm, key, nonce)?;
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
pub fn open(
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
