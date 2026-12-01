//! Explicitly selected digital-signature provider interfaces.

use core::fmt;

use aegis_core::AlgorithmId;
use zeroize::Zeroizing;

#[cfg(feature = "ml-dsa-provider")]
use crate::random::random_array;
use crate::random::RandomError;

/// Signature algorithms recognized by the production identifier registry.
///
/// Provider selection is explicit. There is no negotiation or fallback from a
/// missing algorithm to another signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// NIST ML-DSA-65, FIPS 204, category 3.
    MlDsa65,
    /// NIST SLH-DSA-SHA2-128s, FIPS 205, category 1.
    SlhDsaSha2_128s,
}

impl SignatureAlgorithm {
    /// Stable identifier for this signature parameter set.
    #[must_use]
    pub const fn algorithm_id(self) -> AlgorithmId {
        match self {
            Self::MlDsa65 => AlgorithmId::MlDsa65,
            Self::SlhDsaSha2_128s => AlgorithmId::SlhDsaSha2_128s,
        }
    }

    /// Returns the enabled provider, or rejects algorithms not built in.
    pub fn provider(self) -> Result<&'static dyn SignatureProvider, SignatureError> {
        match self {
            #[cfg(feature = "ml-dsa-provider")]
            Self::MlDsa65 => Ok(&ML_DSA_65_PROVIDER),
            #[cfg(not(feature = "ml-dsa-provider"))]
            Self::MlDsa65 => Err(SignatureError::ProviderUnavailable),
            Self::SlhDsaSha2_128s => Err(SignatureError::ProviderUnavailable),
        }
    }
}

/// Non-secret signature operation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// The selected algorithm has no provider enabled in this build.
    ProviderUnavailable,
    /// Signing or verification key encoding is malformed.
    InvalidKey,
    /// Context exceeds the selected standard's length limit.
    InvalidContext,
    /// The signing backend failed.
    SigningFailed,
    /// Signature verification failed.
    VerificationFailed,
    /// The operating-system CSPRNG failed.
    RandomnessFailed,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProviderUnavailable => "signature provider unavailable",
            Self::InvalidKey => "invalid signature key",
            Self::InvalidContext => "invalid signature context",
            Self::SigningFailed => "signature operation failed",
            Self::VerificationFailed => "signature verification failed",
            Self::RandomnessFailed => "operating-system randomness unavailable",
        })
    }
}

impl std::error::Error for SignatureError {}

impl From<RandomError> for SignatureError {
    fn from(_: RandomError) -> Self {
        Self::RandomnessFailed
    }
}

/// Secret signing material that is zeroized when dropped.
pub struct SigningKeyMaterial(Zeroizing<Vec<u8>>);

impl SigningKeyMaterial {
    /// Borrows the encoded secret key for secure persistence by a key manager.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SigningKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyMaterial")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// A freshly generated signature key pair.
pub struct SignatureKeyPair {
    signing_key: SigningKeyMaterial,
    verifying_key: Vec<u8>,
}

impl SignatureKeyPair {
    /// Borrows the zeroizing private key representation.
    #[must_use]
    pub fn signing_key(&self) -> &SigningKeyMaterial {
        &self.signing_key
    }

    /// Borrows the public key representation.
    #[must_use]
    pub fn verifying_key(&self) -> &[u8] {
        &self.verifying_key
    }
}

impl fmt::Debug for SignatureKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureKeyPair")
            .field("signing_key", &self.signing_key)
            .field("verifying_key_len", &self.verifying_key.len())
            .finish()
    }
}

/// Provider interface for a single, explicitly allowlisted signature algorithm.
pub trait SignatureProvider: Sync {
    /// Stable algorithm name.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Generates a signing/verifying key pair using the OS CSPRNG.
    fn generate_keypair(&self) -> Result<SignatureKeyPair, SignatureError>;

    /// Signs a message under an explicit protocol context.
    fn sign(
        &self,
        signing_key: &[u8],
        context: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, SignatureError>;

    /// Verifies a signature under the same explicit context.
    fn verify(
        &self,
        verifying_key: &[u8],
        context: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError>;
}

#[cfg(feature = "ml-dsa-provider")]
struct MlDsa65Provider;

#[cfg(feature = "ml-dsa-provider")]
static ML_DSA_65_PROVIDER: MlDsa65Provider = MlDsa65Provider;

#[cfg(feature = "ml-dsa-provider")]
impl SignatureProvider for MlDsa65Provider {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::MlDsa65
    }

    fn generate_keypair(&self) -> Result<SignatureKeyPair, SignatureError> {
        use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};

        let mut seed = Zeroizing::new(Seed::default());
        seed[..].copy_from_slice(&random_array::<32>()?);
        let signing_key = SigningKey::<MlDsa65>::from_seed(&seed);
        let verifying_key = signing_key.verifying_key();
        Ok(SignatureKeyPair {
            signing_key: SigningKeyMaterial(Zeroizing::new(seed[..].to_vec())),
            verifying_key: verifying_key.encode().as_slice().to_vec(),
        })
    }

    fn sign(
        &self,
        signing_key: &[u8],
        context: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, SignatureError> {
        use ml_dsa::{MlDsa65, Seed, SigningKey};

        if signing_key.len() != 32 {
            return Err(SignatureError::InvalidKey);
        }
        if context.len() > 255 {
            return Err(SignatureError::InvalidContext);
        }
        let mut seed = Zeroizing::new(Seed::default());
        seed[..].copy_from_slice(signing_key);
        let signing_key = SigningKey::<MlDsa65>::from_seed(&seed);
        let signature = signing_key
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| SignatureError::SigningFailed)?;
        Ok(signature.encode().as_slice().to_vec())
    }

    fn verify(
        &self,
        verifying_key: &[u8],
        context: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError> {
        use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

        if context.len() > 255 {
            return Err(SignatureError::InvalidContext);
        }
        let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key)
            .map_err(|_| SignatureError::InvalidKey)?;
        let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_key);
        let signature = Signature::<MlDsa65>::try_from(signature)
            .map_err(|_| SignatureError::VerificationFailed)?;
        if verifying_key.verify_with_context(message, context, &signature) {
            Ok(())
        } else {
            Err(SignatureError::VerificationFailed)
        }
    }
}

#[cfg(all(test, feature = "ml-dsa-provider"))]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_roundtrip_and_context_binding() {
        let provider = SignatureAlgorithm::MlDsa65.provider().unwrap();
        let pair = provider.generate_keypair().unwrap();
        let signature = provider
            .sign(pair.signing_key().as_bytes(), b"protocol-v1", b"message")
            .unwrap();
        provider
            .verify(pair.verifying_key(), b"protocol-v1", b"message", &signature)
            .unwrap();
        assert_eq!(
            provider.verify(
                pair.verifying_key(),
                b"other-protocol",
                b"message",
                &signature
            ),
            Err(SignatureError::VerificationFailed)
        );
        assert_eq!(
            provider.sign(pair.signing_key().as_bytes(), &[0; 256], b"message"),
            Err(SignatureError::InvalidContext)
        );
    }

    #[test]
    fn slh_dsa_is_not_silently_selected() {
        assert!(matches!(
            SignatureAlgorithm::SlhDsaSha2_128s.provider(),
            Err(SignatureError::ProviderUnavailable)
        ));
    }
}
