//! Key lifecycle and secure-storage provider interfaces.
//!
//! No in-memory or file-based storage backend is supplied: callers must select
//! a platform-backed store and satisfy its atomicity and rollback requirements.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use core::fmt;

use aegis_core::{AlgorithmId, FormatVersion, SecretBytes};
use aegis_primitives::random::{fill_random, RandomError};
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState},
    context::AeadContext,
    error::PrimitiveError,
    kem::ML_KEM_768_PRIVATE_KEY_LEN,
};
use zeroize::Zeroizing;

/// Stable identifier for a key stored by a [`KeyStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; 16]);

impl KeyId {
    /// Constructs an identifier from its canonical 16-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Non-secret key metadata stored alongside key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMetadata {
    /// Stable key identifier.
    pub id: KeyId,
    /// Allowlisted algorithm for which this key was generated.
    pub algorithm: AlgorithmId,
    /// Format/key-record version.
    pub version: FormatVersion,
    /// Key identifier replaced by this record, if this is a rotation.
    pub supersedes: Option<KeyId>,
}

/// A key record with secret bytes zeroized when dropped.
pub struct KeyRecord {
    metadata: KeyMetadata,
    secret: SecretBytes,
    nonce_state: NonceState,
}

impl KeyRecord {
    /// Metadata that is safe to log or display.
    #[must_use]
    pub const fn metadata(&self) -> KeyMetadata {
        self.metadata
    }

    /// Borrows key material for a narrowly scoped cryptographic operation.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    /// Next nonce counter currently persisted for this key.
    #[must_use]
    pub const fn nonce_state(&self) -> NonceState {
        self.nonce_state
    }
}

impl fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRecord")
            .field("metadata", &self.metadata)
            .field("secret", &self.secret)
            .finish()
    }
}

/// Safe, non-secret storage failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreError {
    /// The requested key does not exist.
    NotFound,
    /// A generated identifier already exists.
    AlreadyExists,
    /// The backing store failed.
    BackendFailure,
    /// The per-key encryption invocation limit was reached.
    NonceExhausted,
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "key not found",
            Self::AlreadyExists => "key identifier already exists",
            Self::BackendFailure => "key storage operation failed",
            Self::NonceExhausted => "key nonce sequence exhausted",
        })
    }
}

impl std::error::Error for KeyStoreError {}

/// Platform secure-storage provider contract.
///
/// Implementations must make `store` and `delete` atomic, prevent stale nonce
/// state from being restored with a key, and never expose key material in
/// diagnostics. The core deliberately provides no insecure fallback store.
pub trait KeyStore {
    /// Stores a new key record; must fail if its identifier already exists.
    fn store(&mut self, record: KeyRecord) -> Result<(), KeyStoreError>;

    /// Retrieves a key record into zeroizing process memory.
    fn load(&self, id: KeyId) -> Result<KeyRecord, KeyStoreError>;

    /// Removes key material irrecoverably when the platform supports it.
    fn delete(&mut self, id: KeyId) -> Result<(), KeyStoreError>;

    /// Atomically reserves and durably advances the key's nonce counter before
    /// returning the previous counter value. Must reject stale/rollback state.
    fn reserve_nonce(&mut self, id: KeyId) -> Result<u64, KeyStoreError>;
}

/// Key lifecycle service bound to a concrete secure-store provider.
pub struct KeyManager<S> {
    store: S,
}

impl<S: KeyStore> KeyManager<S> {
    /// Uses the supplied secure-store implementation.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Creates a fresh 256-bit AEAD key under the current version.
    ///
    /// # Errors
    /// Returns a safe error if randomness or secure storage fails.
    pub fn create_aead_key(
        &mut self,
        algorithm: AlgorithmId,
    ) -> Result<KeyMetadata, KeyManagerError> {
        if !matches!(
            algorithm,
            AlgorithmId::Aes256Gcm | AlgorithmId::XChaCha20Poly1305
        ) {
            return Err(KeyManagerError::UnsupportedAlgorithm);
        }
        let record = self.new_record(algorithm, None)?;
        let metadata = record.metadata;
        self.store.store(record).map_err(KeyManagerError::Store)?;
        Ok(metadata)
    }

    /// Creates a replacement key while retaining the old record for migration.
    ///
    /// The old key is not deleted; callers must re-encrypt or re-wrap dependent
    /// data before explicit deletion.
    pub fn rotate_aead_key(&mut self, old: KeyId) -> Result<KeyMetadata, KeyManagerError> {
        let old_record = self.load(old)?;
        if !matches!(
            old_record.metadata.algorithm,
            AlgorithmId::Aes256Gcm | AlgorithmId::XChaCha20Poly1305
        ) {
            return Err(KeyManagerError::UnsupportedAlgorithm);
        }
        let record = self.new_record(old_record.metadata.algorithm, Some(old))?;
        let metadata = record.metadata;
        self.store.store(record).map_err(KeyManagerError::Store)?;
        Ok(metadata)
    }

    /// Stores secret key material generated by an explicit algorithm provider.
    ///
    /// The caller transfers the zeroizing buffer to the manager. Only
    /// allowlisted key algorithms and their exact private-key lengths are
    /// accepted; this method does not generate or validate provider keypairs.
    pub fn store_key_material(
        &mut self,
        algorithm: AlgorithmId,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<KeyMetadata, KeyManagerError> {
        let record = self.new_record_with_secret(algorithm, None, secret)?;
        let metadata = record.metadata;
        self.store.store(record).map_err(KeyManagerError::Store)?;
        Ok(metadata)
    }

    /// Rotates an existing key record using provider-generated secret bytes.
    ///
    /// The old record is retained for migration; the replacement must use the
    /// same algorithm and exact key length.
    pub fn rotate_key_material(
        &mut self,
        old: KeyId,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<KeyMetadata, KeyManagerError> {
        let old_record = self.load(old)?;
        let record =
            self.new_record_with_secret(old_record.metadata.algorithm, Some(old), secret)?;
        let metadata = record.metadata;
        self.store.store(record).map_err(KeyManagerError::Store)?;
        Ok(metadata)
    }

    /// Loads a key by its opaque identifier.
    pub fn load(&self, id: KeyId) -> Result<KeyRecord, KeyManagerError> {
        let record = self.store.load(id).map_err(KeyManagerError::Store)?;
        if record.metadata.version != FormatVersion::CURRENT {
            return Err(KeyManagerError::UnsupportedAlgorithm);
        }
        let expected = expected_secret_key_len(record.metadata.algorithm)
            .ok_or(KeyManagerError::UnsupportedAlgorithm)?;
        if record.secret_bytes().len() != expected {
            return Err(KeyManagerError::InvalidKeyLength {
                expected,
                actual: record.secret_bytes().len(),
            });
        }
        Ok(record)
    }

    /// Deletes a key after the caller has migrated all dependent data.
    pub fn delete(&mut self, id: KeyId) -> Result<(), KeyManagerError> {
        self.store.delete(id).map_err(KeyManagerError::Store)
    }

    /// Encrypts using the store's atomic, durable nonce reservation.
    ///
    /// The counter is committed before the AEAD operation. Failed encryption
    /// therefore burns the reserved nonce rather than making it reusable.
    pub fn encrypt_aead(
        &mut self,
        id: KeyId,
        context: &AeadContext<'_>,
        plaintext: &[u8],
    ) -> Result<ManagedCiphertext, KeyManagerError> {
        let record = self.load(id)?;
        let algorithm = AeadAlgorithm::from_id(record.metadata.algorithm)
            .ok_or(KeyManagerError::UnsupportedAlgorithm)?;
        let reserved_counter = self
            .store
            .reserve_nonce(id)
            .map_err(KeyManagerError::Store)?;
        let nonce_state =
            NonceState::from_counter(reserved_counter).map_err(KeyManagerError::Primitive)?;
        let mut key = AeadKey::restore(algorithm, record.secret_bytes(), nonce_state)
            .map_err(KeyManagerError::Primitive)?;
        key.seal(context, plaintext)
            .map_err(KeyManagerError::Primitive)
    }

    /// Authenticates and decrypts with a stored key.
    pub fn decrypt_aead(
        &self,
        id: KeyId,
        context: &AeadContext<'_>,
        ciphertext: &ManagedCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, KeyManagerError> {
        let record = self.load(id)?;
        let algorithm = AeadAlgorithm::from_id(record.metadata.algorithm)
            .ok_or(KeyManagerError::UnsupportedAlgorithm)?;
        let key = AeadKey::restore(algorithm, record.secret_bytes(), record.nonce_state)
            .map_err(KeyManagerError::Primitive)?;
        key.open(context, ciphertext)
            .map_err(KeyManagerError::Primitive)
    }

    /// Returns the owned platform store.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    fn new_record(
        &self,
        algorithm: AlgorithmId,
        supersedes: Option<KeyId>,
    ) -> Result<KeyRecord, KeyManagerError> {
        if !matches!(
            algorithm,
            AlgorithmId::Aes256Gcm | AlgorithmId::XChaCha20Poly1305
        ) {
            return Err(KeyManagerError::UnsupportedAlgorithm);
        }
        let mut secret = Zeroizing::new(vec![0u8; 32]);
        fill_random(&mut secret[..]).map_err(KeyManagerError::Randomness)?;
        self.new_record_with_secret(algorithm, supersedes, secret)
    }

    fn new_record_with_secret(
        &self,
        algorithm: AlgorithmId,
        supersedes: Option<KeyId>,
        mut secret: Zeroizing<Vec<u8>>,
    ) -> Result<KeyRecord, KeyManagerError> {
        let expected =
            expected_secret_key_len(algorithm).ok_or(KeyManagerError::UnsupportedAlgorithm)?;
        if secret.len() != expected {
            return Err(KeyManagerError::InvalidKeyLength {
                expected,
                actual: secret.len(),
            });
        }
        let mut id = [0u8; 16];
        fill_random(&mut id).map_err(KeyManagerError::Randomness)?;
        let secret = SecretBytes::from_vec(std::mem::take(&mut *secret))
            .map_err(|_| KeyManagerError::Internal)?;
        Ok(KeyRecord {
            metadata: KeyMetadata {
                id: KeyId(id),
                algorithm,
                version: FormatVersion::CURRENT,
                supersedes,
            },
            secret,
            nonce_state: NonceState::from_counter(0).map_err(KeyManagerError::Primitive)?,
        })
    }
}

/// Key lifecycle failure that excludes secret material and backend details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyManagerError {
    /// The algorithm is not accepted for this key-management operation.
    UnsupportedAlgorithm,
    /// Key material did not have the selected algorithm's exact private-key length.
    InvalidKeyLength {
        /// Required length in bytes.
        expected: usize,
        /// Supplied length in bytes.
        actual: usize,
    },
    /// Secure-store operation failed.
    Store(KeyStoreError),
    /// Cryptographic operation failed.
    Primitive(PrimitiveError),
    /// OS randomness was unavailable.
    Randomness(RandomError),
    /// Internal key-record validation failed.
    Internal,
}

impl fmt::Display for KeyManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm => f.write_str("unsupported key algorithm"),
            Self::InvalidKeyLength { expected, actual } => write!(
                f,
                "invalid key length: expected {expected} bytes, got {actual}"
            ),
            Self::Store(error) => error.fmt(f),
            Self::Primitive(error) => error.fmt(f),
            Self::Randomness(error) => error.fmt(f),
            Self::Internal => f.write_str("key operation failed"),
        }
    }
}

impl std::error::Error for KeyManagerError {}

fn expected_secret_key_len(algorithm: AlgorithmId) -> Option<usize> {
    match algorithm {
        AlgorithmId::Aes256Gcm
        | AlgorithmId::XChaCha20Poly1305
        | AlgorithmId::X25519
        | AlgorithmId::MlDsa65 => Some(32),
        AlgorithmId::MlKem768 => Some(ML_KEM_768_PRIVATE_KEY_LEN),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct TestStore(HashMap<KeyId, KeyRecord>);

    impl KeyStore for TestStore {
        fn store(&mut self, record: KeyRecord) -> Result<(), KeyStoreError> {
            let id = record.metadata.id;
            if self.0.contains_key(&id) {
                return Err(KeyStoreError::AlreadyExists);
            }
            self.0.insert(id, record);
            Ok(())
        }

        fn load(&self, id: KeyId) -> Result<KeyRecord, KeyStoreError> {
            let record = self.0.get(&id).ok_or(KeyStoreError::NotFound)?;
            let secret = SecretBytes::from_slice(record.secret_bytes())
                .map_err(|_| KeyStoreError::BackendFailure)?;
            Ok(KeyRecord {
                metadata: record.metadata,
                secret,
                nonce_state: record.nonce_state,
            })
        }

        fn delete(&mut self, id: KeyId) -> Result<(), KeyStoreError> {
            self.0
                .remove(&id)
                .map(|_| ())
                .ok_or(KeyStoreError::NotFound)
        }

        fn reserve_nonce(&mut self, id: KeyId) -> Result<u64, KeyStoreError> {
            let record = self.0.get_mut(&id).ok_or(KeyStoreError::NotFound)?;
            let counter = record.nonce_state.next_counter();
            if counter >= aegis_primitives::aead::MAX_MESSAGES_PER_KEY {
                return Err(KeyStoreError::NonceExhausted);
            }
            record.nonce_state =
                NonceState::from_counter(counter + 1).map_err(|_| KeyStoreError::BackendFailure)?;
            Ok(counter)
        }
    }

    #[test]
    fn key_lifecycle_rotates_without_destroying_old_material() {
        let mut manager = KeyManager::new(TestStore::default());
        let first = manager
            .create_aead_key(AlgorithmId::XChaCha20Poly1305)
            .unwrap();
        let first_record = manager.load(first.id).unwrap();
        assert_eq!(first_record.secret_bytes().len(), 32);

        let second = manager.rotate_aead_key(first.id).unwrap();
        assert_eq!(second.supersedes, Some(first.id));
        assert_ne!(second.id, first.id);
        assert!(manager.load(first.id).is_ok());
        manager.delete(first.id).unwrap();
        assert!(matches!(
            manager.load(first.id),
            Err(KeyManagerError::Store(KeyStoreError::NotFound))
        ));
    }

    #[test]
    fn key_lifecycle_rejects_non_aead_algorithms() {
        let mut manager = KeyManager::new(TestStore::default());
        assert_eq!(
            manager.create_aead_key(AlgorithmId::MlKem768),
            Err(KeyManagerError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn stores_and_rotates_provider_generated_key_material() {
        let mut manager = KeyManager::new(TestStore::default());
        let first = manager
            .store_key_material(AlgorithmId::X25519, Zeroizing::new(vec![5; 32]))
            .unwrap();
        assert_eq!(manager.load(first.id).unwrap().secret_bytes().len(), 32);

        let second = manager
            .rotate_key_material(first.id, Zeroizing::new(vec![6; 32]))
            .unwrap();
        assert_eq!(second.supersedes, Some(first.id));
        assert!(manager.load(first.id).is_ok());
        assert!(manager.load(second.id).is_ok());

        assert_eq!(
            manager.store_key_material(AlgorithmId::MlKem768, Zeroizing::new(vec![0; 32])),
            Err(KeyManagerError::InvalidKeyLength {
                expected: ML_KEM_768_PRIVATE_KEY_LEN,
                actual: 32,
            })
        );
    }

    #[test]
    fn persistent_nonce_reservations_are_unique_and_context_bound() {
        let mut manager = KeyManager::new(TestStore::default());
        let metadata = manager.create_aead_key(AlgorithmId::Aes256Gcm).unwrap();
        let context = AeadContext::new(
            FormatVersion::CURRENT,
            aegis_primitives::AeadPurpose::Data,
            [8; 16],
            b"authenticated header",
        )
        .unwrap();
        let first = manager.encrypt_aead(metadata.id, &context, b"").unwrap();
        let second = manager
            .encrypt_aead(metadata.id, &context, b"boundary")
            .unwrap();
        assert_ne!(first.nonce(), second.nonce());
        assert!(manager
            .decrypt_aead(metadata.id, &context, &first)
            .unwrap()
            .is_empty());
        assert_eq!(
            manager
                .load(metadata.id)
                .unwrap()
                .nonce_state()
                .next_counter(),
            2
        );
    }
}
