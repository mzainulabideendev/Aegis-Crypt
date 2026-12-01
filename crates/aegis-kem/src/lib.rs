//! AegisCrypt Key Encapsulation Mechanism (KEM) module.
//!
//! This module provides hybrid KEM interfaces combining ML-KEM-768 with
//! X25519 for secure key exchange, adhering to the AegisCrypt hybrid
//! design philosophy.

use zeroize::Zeroizing;
use x25519_dalek::{PublicKey, StaticSecret};
use rand_core::CryptoRngCore;
use ml_kem::{kem::{EncapsulationKey, DecapsulationKey}, MlKem768Params, EncodedSizeUser};
use ml_kem::kem::{Encapsulate, Decapsulate};

/// Error type for KEM operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemError {
    /// KEM encapsulation failed.
    EncapsulationFailed,
    /// KEM decapsulation failed (invalid ciphertext).
    DecapsulationFailed,
    /// Invalid key material or key pair.
    InvalidKey,
}

impl core::fmt::Display for KemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KemError::EncapsulationFailed => write!(f, "KEM encapsulation failed"),
            KemError::DecapsulationFailed => write!(f, "KEM decapsulation failed"),
            KemError::InvalidKey => write!(f, "invalid key material"),
        }
    }
}

impl std::error::Error for KemError {}

/// Hybrid KEM result: (shared_secret, ciphertext).
pub struct KemResult {
    pub shared_secret: Zeroizing<Vec<u8>>,
    pub ciphertext: Vec<u8>,
}

/// Hybrid KEM implementation (ML-KEM-768 + X25519).
pub struct HybridKem;

impl HybridKem {
    /// Encapsulates a shared secret using a hybrid KEM.
    pub fn encapsulate(
        recipient_pk_mlkem: &[u8; 1184],
        recipient_pk_x25519: &[u8; 32],
        mut rng: impl CryptoRngCore,
    ) -> Result<KemResult, KemError> {
        // 1. ML-KEM encapsulation
        let pk = EncapsulationKey::<MlKem768Params>::from_bytes(recipient_pk_mlkem.into());
        let (ct_mlkem, ss_mlkem) = pk.encapsulate(&mut rng).map_err(|_| KemError::EncapsulationFailed)?;

        // 2. X25519 encapsulation
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let ephemeral_secret = StaticSecret::from(bytes);
        let ephemeral_public = PublicKey::from(&ephemeral_secret);
        let recipient_pk_x25519 = PublicKey::from(*recipient_pk_x25519);
        let ss_x25519 = ephemeral_secret.diffie_hellman(&recipient_pk_x25519);

        // 3. Hybridize
        let mut shared_secret = Zeroizing::new(Vec::new());
        shared_secret.extend_from_slice(ss_mlkem.as_ref());
        shared_secret.extend_from_slice(ss_x25519.as_bytes());

        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(ct_mlkem.as_ref());
        ciphertext.extend_from_slice(ephemeral_public.as_bytes());

        Ok(KemResult { shared_secret, ciphertext })
    }

    /// Decapsulates a shared secret using a hybrid KEM.
    pub fn decapsulate(
        sk_mlkem: &[u8; 2400],
        sk_x25519: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KemError> {
        if ciphertext.len() != 1088 + 32 {
            return Err(KemError::DecapsulationFailed);
        }

        let (ct_mlkem_bytes, ct_x25519_bytes) = ciphertext.split_at(1088);

        // 1. ML-KEM decapsulation
        let dk = DecapsulationKey::<MlKem768Params>::from_bytes(sk_mlkem.into());
        let ct_mlkem_arr: &[u8; 1088] = ct_mlkem_bytes.try_into().map_err(|_| KemError::DecapsulationFailed)?;
        let ct_mlkem = ct_mlkem_arr.into();
        let ss_mlkem = dk.decapsulate(&ct_mlkem).map_err(|_| KemError::DecapsulationFailed)?;

        // 2. X25519 decapsulation
        let sk_x25519 = StaticSecret::from(*sk_x25519);
        let ephemeral_pk_x25519_bytes: [u8; 32] = ct_x25519_bytes.try_into().map_err(|_| KemError::DecapsulationFailed)?;
        let ephemeral_pk_x25519 = PublicKey::from(ephemeral_pk_x25519_bytes);
        let ss_x25519 = sk_x25519.diffie_hellman(&ephemeral_pk_x25519);

        // 3. Combine shared secrets
        let mut shared_secret = Zeroizing::new(Vec::new());
        shared_secret.extend_from_slice(ss_mlkem.as_ref());
        shared_secret.extend_from_slice(ss_x25519.as_bytes());

        Ok(shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use ml_kem::KemCore;

    #[test]
    fn test_hybrid_kem_roundtrip() {
        let mut rng = OsRng;
        let (dk_mlkem, ek_mlkem) = ml_kem::MlKem768::generate(&mut rng);

        let mut sk_x25519_bytes = [0u8; 32];
        rng.fill_bytes(&mut sk_x25519_bytes);
        let sk_x25519 = StaticSecret::from(sk_x25519_bytes);
        let pk_x25519 = PublicKey::from(&sk_x25519);

        let ek_mlkem_bytes: [u8; 1184] = ek_mlkem.as_bytes().as_slice().try_into().unwrap();
        let dk_mlkem_bytes: [u8; 2400] = dk_mlkem.as_bytes().as_slice().try_into().unwrap();
        let pk_x25519_bytes: [u8; 32] = *pk_x25519.as_bytes();

        let enc_res = HybridKem::encapsulate(&ek_mlkem_bytes, &pk_x25519_bytes, &mut rng).unwrap();
        let dec_ss = HybridKem::decapsulate(&dk_mlkem_bytes, &sk_x25519_bytes, &enc_res.ciphertext).unwrap();

        assert_eq!(enc_res.shared_secret, dec_ss);
    }
}
