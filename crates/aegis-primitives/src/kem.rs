//! Thin wrappers around standardized KEM and key-agreement backends.

use ml_kem::{
    kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey},
    EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::PrimitiveError;

/// ML-KEM-768 encoded public key size (FIPS 203).
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
/// ML-KEM-768 encoded private key size (FIPS 203).
pub const ML_KEM_768_PRIVATE_KEY_LEN: usize = 2400;
/// ML-KEM-768 ciphertext size (FIPS 203).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// X25519 public and private key size (RFC 7748).
pub const X25519_KEY_LEN: usize = 32;

/// ML-KEM-768 key pair; private material is zeroized when dropped.
pub struct MlKem768KeyPair {
    public_key: [u8; ML_KEM_768_PUBLIC_KEY_LEN],
    private_key: Zeroizing<[u8; ML_KEM_768_PRIVATE_KEY_LEN]>,
}

impl MlKem768KeyPair {
    /// Borrows the encoded public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8; ML_KEM_768_PUBLIC_KEY_LEN] {
        &self.public_key
    }

    /// Borrows the encoded private key for secure storage.
    #[must_use]
    pub fn private_key(&self) -> &[u8; ML_KEM_768_PRIVATE_KEY_LEN] {
        &self.private_key
    }
}

/// Generates an ML-KEM-768 key pair with the caller's cryptographic RNG.
pub fn ml_kem_768_generate(mut rng: impl CryptoRngCore) -> Result<MlKem768KeyPair, PrimitiveError> {
    let (private, public) = MlKem768::generate(&mut rng);
    let public_bytes = public.as_bytes();
    let private_bytes = private.as_bytes();
    let mut public_key = [0u8; ML_KEM_768_PUBLIC_KEY_LEN];
    let mut private_key = Zeroizing::new([0u8; ML_KEM_768_PRIVATE_KEY_LEN]);
    public_key.copy_from_slice(public_bytes.as_slice());
    private_key.copy_from_slice(private_bytes.as_slice());
    Ok(MlKem768KeyPair {
        public_key,
        private_key,
    })
}

/// Encapsulates a fresh 32-byte shared secret to an ML-KEM-768 public key.
pub fn ml_kem_768_encapsulate(
    public_key: &[u8; ML_KEM_768_PUBLIC_KEY_LEN],
    mut rng: impl CryptoRngCore,
) -> Result<([u8; ML_KEM_768_CIPHERTEXT_LEN], Zeroizing<[u8; 32]>), PrimitiveError> {
    let public_key = EncapsulationKey::<MlKem768Params>::from_bytes(public_key.into());
    let (ciphertext, mut shared_secret) = public_key
        .encapsulate(&mut rng)
        .map_err(|_| PrimitiveError::BackendFailure)?;
    let mut encoded_ciphertext = [0u8; ML_KEM_768_CIPHERTEXT_LEN];
    encoded_ciphertext.copy_from_slice(ciphertext.as_ref());
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(shared_secret.as_ref());
    shared_secret.zeroize();
    Ok((encoded_ciphertext, secret))
}

/// Decapsulates an ML-KEM-768 ciphertext.
///
/// The standardized algorithm uses implicit rejection for invalid ciphertext
/// encodings of the correct length; callers must authenticate later protocol
/// data before accepting the derived key.
pub fn ml_kem_768_decapsulate(
    private_key: &[u8; ML_KEM_768_PRIVATE_KEY_LEN],
    ciphertext: &[u8; ML_KEM_768_CIPHERTEXT_LEN],
) -> Result<Zeroizing<[u8; 32]>, PrimitiveError> {
    let private_key = DecapsulationKey::<MlKem768Params>::from_bytes(private_key.into());
    let ciphertext = (*ciphertext).into();
    let mut shared_secret = private_key
        .decapsulate(&ciphertext)
        .map_err(|_| PrimitiveError::BackendFailure)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(shared_secret.as_ref());
    shared_secret.zeroize();
    Ok(secret)
}

/// X25519 key pair; private material is zeroized when dropped.
pub struct X25519KeyPair {
    public_key: [u8; X25519_KEY_LEN],
    private_key: Zeroizing<[u8; X25519_KEY_LEN]>,
}

impl X25519KeyPair {
    /// Borrows the encoded public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.public_key
    }

    /// Borrows the private key for secure storage.
    #[must_use]
    pub fn private_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.private_key
    }
}

/// Generates an X25519 key pair using the caller's cryptographic RNG.
pub fn x25519_generate(mut rng: impl CryptoRngCore) -> X25519KeyPair {
    let mut private_key = Zeroizing::new([0u8; X25519_KEY_LEN]);
    rng.fill_bytes(&mut private_key[..]);
    let secret = StaticSecret::from(*private_key);
    let public_key = *PublicKey::from(&secret).as_bytes();
    X25519KeyPair {
        public_key,
        private_key,
    }
}

/// Derives the X25519 public key for an encoded private key.
#[must_use]
pub fn x25519_public_from_private(private_key: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    let private_key = StaticSecret::from(*private_key);
    *PublicKey::from(&private_key).as_bytes()
}

/// Computes the X25519 shared secret, rejecting non-contributory inputs.
pub fn x25519_shared_secret(
    private_key: &[u8; X25519_KEY_LEN],
    public_key: &[u8; X25519_KEY_LEN],
) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, PrimitiveError> {
    let private_key = StaticSecret::from(*private_key);
    let public_key = PublicKey::from(*public_key);
    let shared = private_key.diffie_hellman(&public_key);
    if shared.as_bytes().iter().all(|byte| *byte == 0) {
        return Err(PrimitiveError::NonContributoryKey);
    }
    let mut secret = Zeroizing::new([0u8; X25519_KEY_LEN]);
    secret.copy_from_slice(shared.as_bytes());
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hash, HashAlgorithm};
    use rand_core::{CryptoRng, Error as RngError, RngCore};

    struct FixedRng {
        bytes: [u8; 32],
        offset: usize,
    }

    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, output: &mut [u8]) {
            for byte in output {
                *byte = self.bytes[self.offset % self.bytes.len()];
                self.offset += 1;
            }
        }

        fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), RngError> {
            self.fill_bytes(output);
            Ok(())
        }
    }

    impl CryptoRng for FixedRng {}

    #[test]
    fn ml_kem_768_matches_nist_acvp_encapsulation_vector() {
        // NIST ACVP-Server, FIPS 203 encap/decap internalProjection,
        // commit 65370b8, ML-KEM-768 test case 26.
        let public_key: &[u8; ML_KEM_768_PUBLIC_KEY_LEN] =
            include_bytes!("../../../tests/vectors/mlkem768-acvp-tc26-ek.bin");
        let randomness =
            hex::decode("2CE74AD291133518FE60C7DF5D251B9D82ADD48462FF505C6E547E949E6B6BF7")
                .unwrap();
        let mut rng = FixedRng {
            bytes: randomness.try_into().unwrap(),
            offset: 0,
        };
        let (ciphertext, shared_secret) = ml_kem_768_encapsulate(public_key, &mut rng).unwrap();
        let ciphertext_digest = hash(HashAlgorithm::Sha256, &ciphertext);

        assert_eq!(
            hex::encode(ciphertext_digest),
            "ac57163b80ead205b8323e1402b8ca66bece40d8df9994b12d43bbb4f6e19bf4"
        );
        assert_eq!(
            hex::encode(&shared_secret[..]),
            "2696d28e9c61c2a01ce9b1608dcb9d292785a0cd58efb7fe13b1de95f0db55b3"
        );
    }

    #[test]
    fn x25519_matches_rfc_7748_shared_secret_vector() {
        let private =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let public =
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap();
        let private: [u8; X25519_KEY_LEN] = private.try_into().unwrap();
        let public: [u8; X25519_KEY_LEN] = public.try_into().unwrap();

        let shared = x25519_shared_secret(&private, &public).unwrap();
        assert_eq!(
            hex::encode(&shared[..]),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn x25519_public_key_derives_from_private_key() {
        let mut rng = rand_core::OsRng;
        let keypair = x25519_generate(&mut rng);
        assert_eq!(
            x25519_public_from_private(keypair.private_key()),
            *keypair.public_key()
        );
    }
}
