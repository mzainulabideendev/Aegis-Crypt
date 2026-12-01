//! Hash, HMAC, and HKDF wrappers over reviewed implementations.
//!
//! These wrappers expose SHA-256, SHA-512, SHA3-256, and SHA3-512 from the
//! RustCrypto `sha2` and `sha3` crates, HMAC from `hmac`, and HKDF from
//! `hkdf`. No hash compression function is implemented here.
//!
//! | [`HashAlgorithm`] | Output | Backend |
//! |---|---|---|
//! | `Sha256` | 32 B | `sha2` |
//! | `Sha512` | 64 B | `sha2` |
//! | `Sha3_256` | 32 B | `sha3` |
//! | `Sha3_512` | 64 B | `sha3` |
//!
//! # Limits
//!
//! - HKDF output is limited to `255 * hash_len` bytes by RFC 5869.
//! - HMAC accepts a key of any length; empty keys are permitted by the
//!   construction but discouraged and not special-cased.
//! - `hash` and `hmac` return ordinary `Vec<u8>` values. Callers handling
//!   secret inputs should wrap outputs in `SecretBytes` / `Zeroizing` as
//!   appropriate.

use digest::Digest;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::error::PrimitiveError;

/// Hash algorithms exposed by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-512 (FIPS 180-4).
    Sha512,
    /// SHA3-256 (FIPS 202).
    Sha3_256,
    /// SHA3-512 (FIPS 202).
    Sha3_512,
}

impl HashAlgorithm {
    /// Canonical identifier used in documentation and formats.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "SHA-256",
            HashAlgorithm::Sha512 => "SHA-512",
            HashAlgorithm::Sha3_256 => "SHA3-256",
            HashAlgorithm::Sha3_512 => "SHA3-512",
        }
    }

    /// Digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            HashAlgorithm::Sha256 | HashAlgorithm::Sha3_256 => 32,
            HashAlgorithm::Sha512 | HashAlgorithm::Sha3_512 => 64,
        }
    }
}

/// Hashes `data` with the selected algorithm.
#[must_use]
pub fn hash(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha256 => sha2::Sha256::digest(data).to_vec(),
        HashAlgorithm::Sha512 => sha2::Sha512::digest(data).to_vec(),
        HashAlgorithm::Sha3_256 => sha3::Sha3_256::digest(data).to_vec(),
        HashAlgorithm::Sha3_512 => sha3::Sha3_512::digest(data).to_vec(),
    }
}

/// Computes HMAC over `data` with `key` and the selected hash.
///
/// # Errors
/// Returns [`PrimitiveError::InvalidMacKey`] if the backend rejects the key
/// length (the standard HMAC construction accepts any length).
pub fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    match algorithm {
        HashAlgorithm::Sha256 => hmac_sha256(key, data),
        HashAlgorithm::Sha512 => hmac_sha512(key, data),
        HashAlgorithm::Sha3_256 => hmac_sha3_256(key, data),
        HashAlgorithm::Sha3_512 => hmac_sha3_512(key, data),
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| PrimitiveError::InvalidMacKey)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key)
        .map_err(|_| PrimitiveError::InvalidMacKey)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha3_256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let mut mac = <Hmac<sha3::Sha3_256> as Mac>::new_from_slice(key)
        .map_err(|_| PrimitiveError::InvalidMacKey)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha3_512(key: &[u8], data: &[u8]) -> Result<Vec<u8>, PrimitiveError> {
    let mut mac = <Hmac<sha3::Sha3_512> as Mac>::new_from_slice(key)
        .map_err(|_| PrimitiveError::InvalidMacKey)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// The hash functions permitted as the HKDF hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HkdfAlgorithm {
    /// HKDF with HMAC-SHA-256 (RFC 5869).
    Sha256,
    /// HKDF with HMAC-SHA-512 (RFC 5869).
    Sha512,
}

impl HkdfAlgorithm {
    /// Canonical identifier used in documentation and formats.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            HkdfAlgorithm::Sha256 => "HKDF-SHA-256",
            HkdfAlgorithm::Sha512 => "HKDF-SHA-512",
        }
    }

    /// Underlying digest length in bytes.
    #[must_use]
    pub const fn hash_len(self) -> usize {
        match self {
            HkdfAlgorithm::Sha256 => 32,
            HkdfAlgorithm::Sha512 => 64,
        }
    }

    /// Maximum output length in bytes (`255 * hash_len`).
    #[must_use]
    pub const fn max_output_len(self) -> usize {
        255 * self.hash_len()
    }
}

/// HKDF-Extract-then-Expand (RFC 5869).
///
/// Returns the output keying material in a [`Zeroizing`] buffer.
///
/// # Errors
/// Returns [`PrimitiveError::InvalidOutputLength`] when `length` is zero or
/// exceeds `255 * hash_len`.
pub fn hkdf(
    algorithm: HkdfAlgorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, PrimitiveError> {
    if length == 0 || length > algorithm.max_output_len() {
        return Err(PrimitiveError::InvalidOutputLength {
            requested: length,
            maximum: algorithm.max_output_len(),
        });
    }
    let mut okm = Zeroizing::new(vec![0u8; length]);
    match algorithm {
        HkdfAlgorithm::Sha256 => {
            let hk = Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
            hk.expand(info, &mut okm)
                .map_err(|_| PrimitiveError::InvalidOutputLength {
                    requested: length,
                    maximum: algorithm.max_output_len(),
                })?;
        }
        HkdfAlgorithm::Sha512 => {
            let hk = Hkdf::<sha2::Sha512>::new(Some(salt), ikm);
            hk.expand(info, &mut okm)
                .map_err(|_| PrimitiveError::InvalidOutputLength {
                    requested: length,
                    maximum: algorithm.max_output_len(),
                })?;
        }
    }
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::decode;

    #[test]
    fn sha2_known_answers() {
        assert_eq!(
            hex::encode(hash(HashAlgorithm::Sha256, b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(hash(HashAlgorithm::Sha512, b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn sha3_known_answers() {
        assert_eq!(
            hex::encode(hash(HashAlgorithm::Sha3_256, b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex::encode(hash(HashAlgorithm::Sha3_512, b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        let out = hmac(
            HashAlgorithm::Sha256,
            b"Jefe",
            b"what do ya want for nothing?",
        )
        .unwrap();
        assert_eq!(
            hex::encode(out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = decode("000102030405060708090a0b0c").unwrap();
        let info = decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf(HkdfAlgorithm::Sha256, &salt, &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(&okm[..]),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_rejects_bad_lengths() {
        assert!(matches!(
            hkdf(HkdfAlgorithm::Sha256, b"salt", b"ikm", b"info", 0),
            Err(PrimitiveError::InvalidOutputLength { requested: 0, .. })
        ));
        assert!(matches!(
            hkdf(
                HkdfAlgorithm::Sha256,
                b"salt",
                b"ikm",
                b"info",
                255 * 32 + 1
            ),
            Err(PrimitiveError::InvalidOutputLength { .. })
        ));
    }

    #[test]
    fn hash_properties() {
        for alg in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha3_256,
            HashAlgorithm::Sha3_512,
        ] {
            assert_eq!(hash(alg, b"x").len(), alg.output_len());
            assert_ne!(hash(alg, b"x"), hash(alg, b"y"));
        }
        assert_eq!(HkdfAlgorithm::Sha256.max_output_len(), 255 * 32);
        assert_eq!(HkdfAlgorithm::Sha512.max_output_len(), 255 * 64);
    }
}
