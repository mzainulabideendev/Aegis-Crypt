//! Key identifiers, versioned metadata, and protected key records.

use core::fmt;

use aegis_core::{AlgorithmId, FormatVersion, SecretBytes};
use aegis_primitives::{
    aead::{AeadAlgorithm, NonceState},
    hash::{hash, HashAlgorithm},
    kem::{ML_KEM_768_PRIVATE_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN, X25519_KEY_LEN},
};
use zeroize::Zeroizing;

use crate::{time::Timestamp, KeyError};

/// Algorithm of an AEAD key used for symmetric protection.
pub const AEAD_KEY_LEN: usize = 32;
/// Encoded private material for the recipient hybrid key pair.
pub const RECIPIENT_PRIVATE_KEY_LEN: usize = ML_KEM_768_PRIVATE_KEY_LEN + X25519_KEY_LEN;
/// Encoded public material for the recipient hybrid key pair.
pub const RECIPIENT_PUBLIC_KEY_LEN: usize = ML_KEM_768_PUBLIC_KEY_LEN + X25519_KEY_LEN;

/// Stable 128-bit key identifier generated from the operating-system CSPRNG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; 16]);

impl KeyId {
    /// Constructs an identifier from canonical bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Parses a 32-character hexadecimal identifier.
    pub fn parse_hex(value: &str) -> Result<Self, KeyError> {
        let bytes = hex::decode(value).map_err(|_| KeyError::InvalidParameter)?;
        let bytes: [u8; 16] = bytes.try_into().map_err(|_| KeyError::InvalidParameter)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Stable 128-bit identity identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityId([u8; 16]);

impl IdentityId {
    /// Constructs an identity identifier from canonical bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Parses a 32-character hexadecimal identity identifier.
    pub fn parse_hex(value: &str) -> Result<Self, KeyError> {
        let bytes = hex::decode(value).map_err(|_| KeyError::InvalidParameter)?;
        let bytes: [u8; 16] = bytes.try_into().map_err(|_| KeyError::InvalidParameter)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Monotonic generation number within a key lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct KeyVersion(u32);

impl KeyVersion {
    /// First version of a key lineage.
    pub const INITIAL: Self = Self(1);

    /// Constructs a version; zero is reserved and rejected.
    pub fn new(value: u32) -> Result<Self, KeyError> {
        if value == 0 {
            return Err(KeyError::InvalidParameter);
        }
        Ok(Self(value))
    }

    /// Returns the numeric value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Returns the next version, or `None` on overflow.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

impl fmt::Display for KeyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Algorithm and purpose of a stored key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// Symmetric AEAD key.
    Aead(AeadAlgorithm),
    /// X25519 + ML-KEM-768 recipient key pair.
    RecipientHybrid,
}

impl KeyAlgorithm {
    /// Stable algorithm identifier used by public exports.
    #[must_use]
    pub const fn algorithm_id(self) -> AlgorithmId {
        match self {
            Self::Aead(algorithm) => algorithm.algorithm_id(),
            Self::RecipientHybrid => AlgorithmId::X25519MlKem768Hybrid,
        }
    }

    /// Exact required private-key length.
    #[must_use]
    pub const fn private_key_len(self) -> usize {
        match self {
            Self::Aead(_) => AEAD_KEY_LEN,
            Self::RecipientHybrid => RECIPIENT_PRIVATE_KEY_LEN,
        }
    }

    /// Exact required public-key length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Aead(_) => 0,
            Self::RecipientHybrid => RECIPIENT_PUBLIC_KEY_LEN,
        }
    }

    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::Aead(AeadAlgorithm::Aes256Gcm) => 1,
            Self::Aead(AeadAlgorithm::XChaCha20Poly1305) => 2,
            Self::RecipientHybrid => 3,
            Self::Aead(_) => 0,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Result<Self, KeyError> {
        match tag {
            1 => Ok(Self::Aead(AeadAlgorithm::Aes256Gcm)),
            2 => Ok(Self::Aead(AeadAlgorithm::XChaCha20Poly1305)),
            3 => Ok(Self::RecipientHybrid),
            _ => Err(KeyError::UnsupportedAlgorithm),
        }
    }
}

/// Lifecycle state of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStatus {
    /// Normal operational state.
    Active,
    /// Not yet inside the validity window.
    NotYetValid,
    /// Replaced by a newer version; retained only for migration.
    Rotated,
    /// Explicitly revoked and unusable.
    Revoked,
    /// Known or suspected compromise; unusable.
    Compromised,
    /// Validity window has elapsed; usable only for historical decryption.
    Expired,
}

impl KeyStatus {
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::NotYetValid => 1,
            Self::Rotated => 2,
            Self::Revoked => 3,
            Self::Compromised => 4,
            Self::Expired => 5,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Result<Self, KeyError> {
        match tag {
            0 => Ok(Self::Active),
            1 => Ok(Self::NotYetValid),
            2 => Ok(Self::Rotated),
            3 => Ok(Self::Revoked),
            4 => Ok(Self::Compromised),
            5 => Ok(Self::Expired),
            _ => Err(KeyError::CorruptRecord),
        }
    }
}

/// Non-secret metadata for a key record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    /// Stable key identifier.
    pub id: KeyId,
    /// Owning identity.
    pub identity_id: IdentityId,
    /// Version within the lineage.
    pub version: KeyVersion,
    /// Algorithm and purpose.
    pub algorithm: KeyAlgorithm,
    /// Current lifecycle state.
    pub status: KeyStatus,
    /// Creation time.
    pub created_at: Timestamp,
    /// Earliest permitted use.
    pub not_before: Option<Timestamp>,
    /// First time at which use is rejected.
    pub expires_at: Option<Timestamp>,
    /// Prior key replaced by this version.
    pub supersedes: Option<KeyId>,
    /// Time of revocation or compromise, when applicable.
    pub revoked_at: Option<Timestamp>,
    /// Record format version.
    pub format_version: FormatVersion,
}

impl KeyMetadata {
    pub(crate) fn validate(&self) -> Result<(), KeyError> {
        if self.version.get() == 0 {
            return Err(KeyError::InvalidParameter);
        }
        if self.format_version != FormatVersion::CURRENT {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        if let (Some(start), Some(end)) = (self.not_before, self.expires_at) {
            if end <= start {
                return Err(KeyError::InvalidParameter);
            }
        }
        if matches!(self.status, KeyStatus::Revoked | KeyStatus::Compromised)
            && self.revoked_at.is_none()
        {
            return Err(KeyError::InvalidParameter);
        }
        Ok(())
    }

    /// Returns the time-dependent effective state.
    ///
    /// Terminal explicit states (revoked/compromised) take precedence over
    /// rotation and expiry. Expiry takes precedence over a stale `Active`
    /// stored flag.
    #[must_use]
    pub fn status_at(&self, now: Timestamp) -> KeyStatus {
        match self.status {
            KeyStatus::NotYetValid => KeyStatus::NotYetValid,
            KeyStatus::Revoked => KeyStatus::Revoked,
            KeyStatus::Compromised => KeyStatus::Compromised,
            KeyStatus::Rotated => KeyStatus::Rotated,
            KeyStatus::Expired => KeyStatus::Expired,
            KeyStatus::Active => {
                if let Some(start) = self.not_before {
                    if now < start {
                        return KeyStatus::NotYetValid;
                    }
                }
                if let Some(end) = self.expires_at {
                    if now >= end {
                        return KeyStatus::Expired;
                    }
                }
                KeyStatus::Active
            }
        }
    }

    /// Returns `Err` unless the key is currently usable.
    pub fn require_usable(&self, now: Timestamp) -> Result<(), KeyError> {
        if let Some(start) = self.not_before {
            if now < start {
                return Err(KeyError::NotYetValid);
            }
        }
        match self.status_at(now) {
            KeyStatus::Active => Ok(()),
            KeyStatus::NotYetValid => Err(KeyError::NotYetValid),
            KeyStatus::Expired => Err(KeyError::Expired),
            KeyStatus::Revoked => Err(KeyError::Revoked),
            KeyStatus::Compromised => Err(KeyError::Compromised),
            KeyStatus::Rotated => Err(KeyError::Rotated),
        }
    }
}

/// SHA-256 fingerprint of the canonical public key representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyFingerprint([u8; 32]);

impl KeyFingerprint {
    /// Constructs a fingerprint from canonical bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the fingerprint bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A key record whose private bytes are zeroized on drop.
pub struct KeyRecord {
    metadata: KeyMetadata,
    public_key: Vec<u8>,
    secret: SecretBytes,
    nonce_state: NonceState,
}

impl KeyRecord {
    /// Constructs and validates a key record.
    pub fn new(
        metadata: KeyMetadata,
        public_key: Vec<u8>,
        secret: Zeroizing<Vec<u8>>,
        nonce_state: NonceState,
    ) -> Result<Self, KeyError> {
        metadata.validate()?;
        let expected_secret = metadata.algorithm.private_key_len();
        if secret.len() != expected_secret {
            return Err(KeyError::InvalidKeyLength {
                expected: expected_secret,
                actual: secret.len(),
            });
        }
        if public_key.len() != metadata.algorithm.public_key_len() {
            return Err(KeyError::InvalidKeyLength {
                expected: metadata.algorithm.public_key_len(),
                actual: public_key.len(),
            });
        }
        let mut secret = secret;
        let secret = SecretBytes::from_vec(std::mem::take(&mut *secret))
            .map_err(|_| KeyError::InvalidKeyMaterial)?;
        Ok(Self {
            metadata,
            public_key,
            secret,
            nonce_state,
        })
    }

    /// Non-secret metadata.
    #[must_use]
    pub const fn metadata(&self) -> &KeyMetadata {
        &self.metadata
    }

    /// Public key bytes (empty for symmetric AEAD keys).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Borrows private key material for a narrowly scoped operation.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    /// Next nonce counter persisted with this key.
    #[must_use]
    pub const fn nonce_state(&self) -> NonceState {
        self.nonce_state
    }

    /// Recomputes the public-key fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> KeyFingerprint {
        fingerprint_for(self.metadata.algorithm, &self.public_key)
    }

    /// Returns a public-only export of this record.
    #[must_use]
    pub fn public_export(&self) -> PublicKeyExport {
        PublicKeyExport {
            metadata: self.metadata.clone(),
            public_key: self.public_key.clone(),
            fingerprint: self.fingerprint(),
        }
    }

    pub(crate) fn with_metadata(&self, metadata: KeyMetadata) -> Result<Self, KeyError> {
        let secret = Zeroizing::new(self.secret_bytes().to_vec());
        Self::new(metadata, self.public_key.clone(), secret, self.nonce_state)
    }
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRecord")
            .field("metadata", &self.metadata)
            .field("public_key_len", &self.public_key.len())
            .field("secret_len", &self.secret.len())
            .field("nonce_state", &self.nonce_state)
            .finish()
    }
}

/// Public-only key export safe to store or transmit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyExport {
    /// Non-secret metadata.
    pub metadata: KeyMetadata,
    /// Public key bytes.
    pub public_key: Vec<u8>,
    /// Fingerprint of the public bytes.
    pub fingerprint: KeyFingerprint,
}

/// Computes the fingerprint over a domain-separated public representation.
#[must_use]
pub fn fingerprint_for(algorithm: KeyAlgorithm, public_key: &[u8]) -> KeyFingerprint {
    let mut input = Vec::with_capacity(32 + public_key.len());
    input.extend_from_slice(b"aegis/v1/key-fingerprint/");
    input.extend_from_slice(algorithm.algorithm_id().as_str().as_bytes());
    input.extend_from_slice(&[0]);
    input.extend_from_slice(public_key);
    let digest = hash(HashAlgorithm::Sha256, &input);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest[..32]);
    KeyFingerprint(bytes)
}
