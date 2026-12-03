//! Hybrid ML-KEM-768 and X25519 key establishment.
//!
//! Standardized primitive operations are delegated to `aegis-primitives`.
//! The HKDF combiner and transcript encoding are AegisCrypt-specific
//! composition and require independent cryptographic review before production
//! use; this crate does not claim that such review has occurred.

#![forbid(unsafe_code)]

use aegis_core::AlgorithmId;
use aegis_primitives::{
    hash::{hash, HashAlgorithm},
    hkdf,
    kem::{
        ml_kem_768_decapsulate, ml_kem_768_encapsulate, x25519_generate, x25519_shared_secret,
        ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PRIVATE_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN,
        X25519_KEY_LEN,
    },
    HkdfAlgorithm,
};
use rand_core::CryptoRngCore;
use zeroize::Zeroizing;

/// Maximum protocol context included in the hybrid KDF transcript.
pub const MAX_KEM_CONTEXT_LEN: usize = 1024;
const HYBRID_CIPHERTEXT_LEN: usize = ML_KEM_768_CIPHERTEXT_LEN + X25519_KEY_LEN;

/// Error type for KEM operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KemError {
    /// KEM encapsulation failed.
    EncapsulationFailed,
    /// KEM decapsulation failed or ciphertext length was invalid.
    DecapsulationFailed,
    /// Invalid or non-contributory key material.
    InvalidKey,
    /// Required transcript context was malformed or exceeded its limit.
    InvalidContext,
}

impl core::fmt::Display for KemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KemError::EncapsulationFailed => f.write_str("KEM encapsulation failed"),
            KemError::DecapsulationFailed => f.write_str("KEM decapsulation failed"),
            KemError::InvalidKey => f.write_str("invalid key material"),
            KemError::InvalidContext => f.write_str("invalid KEM context"),
        }
    }
}

impl std::error::Error for KemError {}

/// Hybrid KEM result.
pub struct KemResult {
    shared_secret: Zeroizing<Vec<u8>>,
    ciphertext: Vec<u8>,
}

impl KemResult {
    /// Borrows the 32-byte hybrid secret.
    #[must_use]
    pub fn shared_secret(&self) -> &[u8] {
        &self.shared_secret
    }

    /// Returns `ML-KEM-768 ciphertext || ephemeral X25519 public key`.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

/// Hybrid key encapsulation using ML-KEM-768 and X25519.
pub struct HybridKem;

/// Provider contract for explicit KEM selection.
///
/// The generic RNG keeps the interface statically dispatched. A future
/// algorithm must receive its own identifier and explicit call site; this
/// interface does not negotiate or downgrade.
pub trait KemProvider {
    /// Stable identifier for the exact hybrid construction.
    fn algorithm_id(&self) -> AlgorithmId;

    /// Encapsulates a key using this provider.
    fn encapsulate<R: CryptoRngCore>(
        &self,
        recipient_pk_mlkem: &[u8; ML_KEM_768_PUBLIC_KEY_LEN],
        recipient_pk_x25519: &[u8; X25519_KEY_LEN],
        context: &[u8],
        rng: &mut R,
    ) -> Result<KemResult, KemError>;

    /// Decapsulates a key using this provider.
    fn decapsulate(
        &self,
        sk_mlkem: &[u8; ML_KEM_768_PRIVATE_KEY_LEN],
        sk_x25519: &[u8; X25519_KEY_LEN],
        ciphertext: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KemError>;
}

impl HybridKem {
    /// Encapsulates a shared secret and binds it to a caller-supplied protocol
    /// context.
    ///
    /// # Errors
    /// Returns an error for invalid context, non-contributory X25519 keys, or
    /// backend encapsulation failure.
    pub fn encapsulate(
        recipient_pk_mlkem: &[u8; ML_KEM_768_PUBLIC_KEY_LEN],
        recipient_pk_x25519: &[u8; X25519_KEY_LEN],
        context: &[u8],
        mut rng: impl CryptoRngCore,
    ) -> Result<KemResult, KemError> {
        validate_context(context)?;
        let (ct_mlkem, ss_mlkem) = ml_kem_768_encapsulate(recipient_pk_mlkem, &mut rng)
            .map_err(|_| KemError::EncapsulationFailed)?;
        let ephemeral = x25519_generate(&mut rng);
        let ss_x25519 = x25519_shared_secret(ephemeral.private_key(), recipient_pk_x25519)
            .map_err(|_| KemError::InvalidKey)?;

        let mut ciphertext = Vec::with_capacity(HYBRID_CIPHERTEXT_LEN);
        ciphertext.extend_from_slice(&ct_mlkem);
        ciphertext.extend_from_slice(ephemeral.public_key());
        let shared_secret = combine(&ss_mlkem, &ss_x25519, &ciphertext, context)?;

        Ok(KemResult {
            shared_secret,
            ciphertext,
        })
    }

    /// Decapsulates the fixed-layout hybrid ciphertext using the same context.
    ///
    /// ML-KEM uses implicit rejection for malformed-but-correct-length
    /// ciphertexts; callers must authenticate subsequent protocol data before
    /// accepting the derived key.
    ///
    /// # Errors
    /// Returns a uniform decapsulation error for malformed ciphertext and
    /// non-contributory X25519 public inputs.
    pub fn decapsulate(
        sk_mlkem: &[u8; ML_KEM_768_PRIVATE_KEY_LEN],
        sk_x25519: &[u8; X25519_KEY_LEN],
        ciphertext: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KemError> {
        validate_context(context)?;
        if ciphertext.len() != HYBRID_CIPHERTEXT_LEN {
            return Err(KemError::DecapsulationFailed);
        }
        let (ct_mlkem, ct_x25519) = ciphertext.split_at(ML_KEM_768_CIPHERTEXT_LEN);
        let ct_mlkem: &[u8; ML_KEM_768_CIPHERTEXT_LEN] = ct_mlkem
            .try_into()
            .map_err(|_| KemError::DecapsulationFailed)?;
        let ct_x25519: &[u8; X25519_KEY_LEN] = ct_x25519
            .try_into()
            .map_err(|_| KemError::DecapsulationFailed)?;

        let ss_mlkem = ml_kem_768_decapsulate(sk_mlkem, ct_mlkem)
            .map_err(|_| KemError::DecapsulationFailed)?;
        let ss_x25519 = x25519_shared_secret(sk_x25519, ct_x25519)
            .map_err(|_| KemError::DecapsulationFailed)?;
        combine(&ss_mlkem, &ss_x25519, ciphertext, context)
    }
}

impl KemProvider for HybridKem {
    fn algorithm_id(&self) -> AlgorithmId {
        AlgorithmId::X25519MlKem768Hybrid
    }

    fn encapsulate<R: CryptoRngCore>(
        &self,
        recipient_pk_mlkem: &[u8; ML_KEM_768_PUBLIC_KEY_LEN],
        recipient_pk_x25519: &[u8; X25519_KEY_LEN],
        context: &[u8],
        rng: &mut R,
    ) -> Result<KemResult, KemError> {
        HybridKem::encapsulate(recipient_pk_mlkem, recipient_pk_x25519, context, rng)
    }

    fn decapsulate(
        &self,
        sk_mlkem: &[u8; ML_KEM_768_PRIVATE_KEY_LEN],
        sk_x25519: &[u8; X25519_KEY_LEN],
        ciphertext: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KemError> {
        HybridKem::decapsulate(sk_mlkem, sk_x25519, ciphertext, context)
    }
}

fn validate_context(context: &[u8]) -> Result<(), KemError> {
    if context.is_empty() || context.len() > MAX_KEM_CONTEXT_LEN {
        return Err(KemError::InvalidContext);
    }
    Ok(())
}

fn combine(
    mlkem_secret: &[u8; 32],
    x25519_secret: &[u8; X25519_KEY_LEN],
    ciphertext: &[u8],
    context: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KemError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(mlkem_secret);
    ikm[32..].copy_from_slice(x25519_secret);

    let transcript_hash = hash(HashAlgorithm::Sha256, ciphertext);
    let context_len = u32::try_from(context.len()).map_err(|_| KemError::InvalidContext)?;
    let algorithm = AlgorithmId::X25519MlKem768Hybrid.as_str().as_bytes();
    let mut info = Vec::with_capacity(13 + algorithm.len() + 4 + context.len());
    info.extend_from_slice(b"aegis/v1/kem/");
    info.extend_from_slice(algorithm);
    info.extend_from_slice(&context_len.to_be_bytes());
    info.extend_from_slice(context);
    hkdf(HkdfAlgorithm::Sha256, &transcript_hash, &ikm[..], &info, 32)
        .map_err(|_| KemError::EncapsulationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_primitives::kem::{ml_kem_768_generate, x25519_generate};
    use rand_core::OsRng;

    #[test]
    fn hybrid_kem_roundtrip_and_context_binding() {
        let mut rng = OsRng;
        let mlkem = ml_kem_768_generate(&mut rng).unwrap();
        let x25519 = x25519_generate(&mut rng);

        let enc = HybridKem::encapsulate(
            mlkem.public_key(),
            x25519.public_key(),
            b"test-kem-context",
            &mut rng,
        )
        .unwrap();
        let dec = HybridKem::decapsulate(
            mlkem.private_key(),
            x25519.private_key(),
            enc.ciphertext(),
            b"test-kem-context",
        )
        .unwrap();
        assert_eq!(enc.shared_secret(), &dec[..]);

        let wrong_context = HybridKem::decapsulate(
            mlkem.private_key(),
            x25519.private_key(),
            enc.ciphertext(),
            b"other-context",
        )
        .unwrap();
        assert_ne!(&dec[..], &wrong_context[..]);

        let mut corrupted = enc.ciphertext().to_vec();
        corrupted[0] ^= 1;
        let rejected_implicitly = HybridKem::decapsulate(
            mlkem.private_key(),
            x25519.private_key(),
            &corrupted,
            b"test-kem-context",
        )
        .unwrap();
        assert_ne!(&dec[..], &rejected_implicitly[..]);
        assert_eq!(HybridKem.algorithm_id(), AlgorithmId::X25519MlKem768Hybrid);
    }

    #[test]
    fn rejects_malformed_hybrid_ciphertext_lengths() {
        let private_mlkem = [0u8; ML_KEM_768_PRIVATE_KEY_LEN];
        let private_x25519 = [0u8; X25519_KEY_LEN];
        assert_eq!(
            HybridKem::decapsulate(
                &private_mlkem,
                &private_x25519,
                &[0; HYBRID_CIPHERTEXT_LEN - 1],
                b"context"
            ),
            Err(KemError::DecapsulationFailed)
        );
        assert_eq!(
            HybridKem::decapsulate(
                &private_mlkem,
                &private_x25519,
                &[0; HYBRID_CIPHERTEXT_LEN + 1],
                b"context"
            ),
            Err(KemError::DecapsulationFailed)
        );
    }

    #[test]
    fn rejects_bad_context_and_non_contributory_x25519_key() {
        let mut rng = OsRng;
        let mlkem = ml_kem_768_generate(&mut rng).unwrap();
        assert!(matches!(
            HybridKem::encapsulate(
                mlkem.public_key(),
                &[0; X25519_KEY_LEN],
                b"context",
                &mut rng
            ),
            Err(KemError::InvalidKey)
        ));
        assert!(matches!(
            HybridKem::encapsulate(mlkem.public_key(), &[1; X25519_KEY_LEN], b"", &mut rng),
            Err(KemError::InvalidContext)
        ));
    }
}
