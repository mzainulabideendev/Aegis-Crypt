//! High-level key lifecycle, wrapping, export, backup, and recovery.
//!
//! The manager is deliberately bound to an explicit [`KeyStore`]. It never
//! creates a file-backed or in-memory store on its own, so a caller cannot
//! accidentally persist private keys without platform protection.
//!
//! Every state change is explicit: rotation creates a new version and marks the
//! previous record `Rotated`; revocation and compromise are terminal; validity
//! windows are evaluated against an injected clock. Use of a revoked,
//! compromised, expired, or not-yet-valid key fails closed.

use aegis_core::FormatVersion;
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState},
    context::AeadContext,
    kem::{ml_kem_768_generate, x25519_generate, ML_KEM_768_PRIVATE_KEY_LEN, X25519_KEY_LEN},
    random::random_array,
};
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::{
    backup::KeyBackup,
    envelope::{PasswordEnvelope, PasswordKdfParams, RecipientEnvelope, RecipientPublicKey},
    key::{
        fingerprint_for, IdentityId, KeyAlgorithm, KeyFingerprint, KeyId, KeyMetadata, KeyRecord,
        KeyStatus, KeyVersion, PublicKeyExport, RECIPIENT_PRIVATE_KEY_LEN,
        RECIPIENT_PUBLIC_KEY_LEN,
    },
    platform::{DeviceProtector, ProtectionContext, ProtectionPurpose},
    record::{decode_record, encode_record},
    store::{KeyStore, SecureDeletion},
    time::{Clock, KeyValidity, SystemClock, Timestamp},
    KeyError, KeyStoreError,
};

const PRIVATE_EXPORT_MAGIC: &[u8; 8] = b"AEGPKX1\0";
const PRIVATE_EXPORT_VERSION: u8 = 1;
const PUBLIC_EXPORT_MAGIC: &[u8; 8] = b"AEGPUB1\0";
const PUBLIC_EXPORT_VERSION: u8 = 1;
const MAX_EXPORT_LEN: usize = 64 * 1024;
const MAX_BACKUP_RECORDS: usize = 10_000;

/// Key lifecycle service bound to a concrete secure store and clock.
pub struct KeyManager<S> {
    store: S,
    clock: Box<dyn Clock>,
}

impl<S: KeyStore> KeyManager<S> {
    /// Creates a manager using the operating-system wall clock.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self {
            store,
            clock: Box::new(SystemClock),
        }
    }

    /// Creates a manager with an explicit trusted clock.
    #[must_use]
    pub fn with_clock<C: Clock + 'static>(store: S, clock: C) -> Self {
        Self {
            store,
            clock: Box::new(clock),
        }
    }

    /// Returns the manager's current notion of time.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Returns the owned store.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// Lists non-secret metadata for every stored key.
    pub fn list(&self) -> Result<Vec<KeyMetadata>, KeyError> {
        self.store.list().map_err(KeyError::from)
    }

    /// Creates a fresh 256-bit AEAD key.
    pub fn create_aead_key(
        &mut self,
        identity_id: IdentityId,
        algorithm: AeadAlgorithm,
        validity: KeyValidity,
    ) -> Result<KeyMetadata, KeyError> {
        validity.validate()?;
        let now = self.now();
        let metadata = self.fresh_metadata(
            identity_id,
            KeyAlgorithm::Aead(algorithm),
            now,
            validity,
            KeyVersion::INITIAL,
            None,
        )?;
        let secret = random_secret(32)?;
        let record = KeyRecord::new(metadata, Vec::new(), secret, zero_state()?)?;
        let metadata = record.metadata().clone();
        self.store.store(record).map_err(KeyError::from)?;
        Ok(metadata)
    }

    /// Creates a fresh X25519 + ML-KEM-768 recipient key pair.
    pub fn create_recipient_key(
        &mut self,
        identity_id: IdentityId,
        validity: KeyValidity,
    ) -> Result<KeyMetadata, KeyError> {
        validity.validate()?;
        let now = self.now();
        let metadata = self.fresh_metadata(
            identity_id,
            KeyAlgorithm::RecipientHybrid,
            now,
            validity,
            KeyVersion::INITIAL,
            None,
        )?;
        let (public, secret) = generate_recipient_keypair()?;
        let record = KeyRecord::new(metadata, public, secret, zero_state()?)?;
        let metadata = record.metadata().clone();
        self.store.store(record).map_err(KeyError::from)?;
        Ok(metadata)
    }

    /// Loads and validates a key record by identifier.
    pub fn load(&self, id: KeyId) -> Result<KeyRecord, KeyError> {
        self.load_checked(id)
    }

    /// Returns the effective state of a key at the manager's current time.
    pub fn status(&self, id: KeyId) -> Result<KeyStatus, KeyError> {
        Ok(self.load_checked(id)?.metadata().status_at(self.now()))
    }

    /// Rotates a key, creating a new version and retaining the old record.
    ///
    /// Revoked and compromised keys cannot be rotated. Expired keys may be
    /// rotated so a recovered deployment can resume operation without losing
    /// historical decryptability.
    pub fn rotate(&mut self, id: KeyId) -> Result<KeyMetadata, KeyError> {
        let old = self.load_checked(id)?;
        if matches!(
            old.metadata().status,
            KeyStatus::Revoked | KeyStatus::Compromised
        ) {
            return Err(terminal_error(old.metadata().status));
        }
        let metadata = old.metadata();
        let next_version = metadata.version.next().ok_or(KeyError::InvalidParameter)?;
        let replacement_metadata = KeyMetadata {
            id: new_key_id()?,
            identity_id: metadata.identity_id,
            version: next_version,
            algorithm: metadata.algorithm,
            status: KeyStatus::Active,
            created_at: self.now(),
            not_before: metadata.not_before,
            expires_at: metadata.expires_at,
            supersedes: Some(id),
            revoked_at: None,
            format_version: FormatVersion::CURRENT,
        };
        let (public, secret) = match metadata.algorithm {
            KeyAlgorithm::Aead(_) => (Vec::new(), random_secret(32)?),
            KeyAlgorithm::RecipientHybrid => {
                let (public, secret) = generate_recipient_keypair()?;
                (public, secret)
            }
        };
        let replacement = KeyRecord::new(replacement_metadata, public, secret, zero_state()?)?;
        let replacement_metadata = replacement.metadata().clone();
        self.store.store(replacement).map_err(KeyError::from)?;

        let mut retired = metadata.clone();
        retired.status = KeyStatus::Rotated;
        self.store
            .update_metadata(retired)
            .map_err(KeyError::from)?;
        Ok(replacement_metadata)
    }

    /// Irreversibly revokes a key. If `compromised` is set, the key is marked
    /// compromised instead of merely revoked.
    pub fn revoke(&mut self, id: KeyId, compromised: bool) -> Result<KeyMetadata, KeyError> {
        let record = self.load_checked(id)?;
        if matches!(
            record.metadata().status,
            KeyStatus::Revoked | KeyStatus::Compromised
        ) {
            return Err(terminal_error(record.metadata().status));
        }
        let mut metadata = record.metadata().clone();
        metadata.status = if compromised {
            KeyStatus::Compromised
        } else {
            KeyStatus::Revoked
        };
        metadata.revoked_at = Some(self.now());
        self.store
            .update_metadata(metadata.clone())
            .map_err(KeyError::from)?;
        Ok(metadata)
    }

    /// Replaces a key's validity window.
    pub fn set_validity(
        &mut self,
        id: KeyId,
        validity: KeyValidity,
    ) -> Result<KeyMetadata, KeyError> {
        validity.validate()?;
        let record = self.load_checked(id)?;
        if matches!(
            record.metadata().status,
            KeyStatus::Revoked | KeyStatus::Compromised
        ) {
            return Err(terminal_error(record.metadata().status));
        }
        let mut metadata = record.metadata().clone();
        metadata.not_before = validity.not_before;
        metadata.expires_at = validity.expires_at;
        self.store
            .update_metadata(metadata.clone())
            .map_err(KeyError::from)?;
        Ok(metadata)
    }

    /// Deletes a key and reports what secure deletion could achieve.
    pub fn delete(&mut self, id: KeyId) -> Result<SecureDeletion, KeyError> {
        self.store.delete(id).map_err(KeyError::from)
    }

    /// Encrypts with a stored AEAD key, reserving a durable nonce first.
    pub fn encrypt(
        &mut self,
        id: KeyId,
        context: &AeadContext<'_>,
        plaintext: &[u8],
    ) -> Result<ManagedCiphertext, KeyError> {
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        let algorithm = match record.metadata().algorithm {
            KeyAlgorithm::Aead(algorithm) => algorithm,
            KeyAlgorithm::RecipientHybrid => return Err(KeyError::UnsupportedAlgorithm),
        };
        let reserved = self.store.reserve_nonce(id).map_err(KeyError::from)?;
        let nonce_state = NonceState::from_counter(reserved).map_err(|_| KeyError::Internal)?;
        let mut key = AeadKey::restore(algorithm, record.secret_bytes(), nonce_state)
            .map_err(|_| KeyError::CryptoFailure)?;
        key.seal(context, plaintext)
            .map_err(|_| KeyError::CryptoFailure)
    }

    /// Authenticates and decrypts with a stored AEAD key.
    pub fn decrypt(
        &self,
        id: KeyId,
        context: &AeadContext<'_>,
        ciphertext: &ManagedCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        let algorithm = match record.metadata().algorithm {
            KeyAlgorithm::Aead(algorithm) => algorithm,
            KeyAlgorithm::RecipientHybrid => return Err(KeyError::UnsupportedAlgorithm),
        };
        let key = AeadKey::restore(algorithm, record.secret_bytes(), zero_state()?)
            .map_err(|_| KeyError::CryptoFailure)?;
        key.open(context, ciphertext)
            .map_err(|_| KeyError::AuthenticationFailed)
    }

    /// Exports only public metadata and public key bytes.
    pub fn export_public(&self, id: KeyId) -> Result<Vec<u8>, KeyError> {
        let record = self.load_checked(id)?;
        Ok(encode_public_export(&record.public_export()))
    }

    /// Decodes and validates a public export. It does not import private state.
    pub fn decode_public_export(bytes: &[u8]) -> Result<PublicKeyExport, KeyError> {
        decode_public_export(bytes)
    }

    /// Converts a public export into an envelope recipient.
    pub fn recipient_from_export(export: &PublicKeyExport) -> Result<RecipientPublicKey, KeyError> {
        RecipientPublicKey::from_export(export)
    }

    /// Seals a private key export with a native device protector.
    ///
    /// This is intended for transfer between stores on the same device or user
    /// profile. Cross-device recovery must use an encrypted backup instead.
    pub fn export_private(
        &self,
        id: KeyId,
        protector: &dyn DeviceProtector,
        device_binding: [u8; 32],
    ) -> Result<Vec<u8>, KeyError> {
        let record = self.load_checked(id)?;
        if matches!(
            record.metadata().status,
            KeyStatus::Revoked | KeyStatus::Compromised
        ) {
            return Err(terminal_error(record.metadata().status));
        }
        let encoded = encode_record(&record);
        let context = ProtectionContext {
            purpose: ProtectionPurpose::PrivateKeyExport,
            key_id: id,
            device_binding,
        };
        let sealed = protector.seal(&context, &encoded).map_err(KeyError::from)?;
        let mut out = Vec::with_capacity(8 + 1 + 16 + 4 + sealed.len());
        out.extend_from_slice(PRIVATE_EXPORT_MAGIC);
        out.push(PRIVATE_EXPORT_VERSION);
        out.extend_from_slice(id.as_bytes());
        write_bytes(&mut out, &sealed);
        Ok(out)
    }

    /// Imports a sealed private key export, refusing identifier conflicts.
    pub fn import_private(
        &mut self,
        bytes: &[u8],
        protector: &dyn DeviceProtector,
        device_binding: [u8; 32],
    ) -> Result<KeyMetadata, KeyError> {
        if bytes.len() > MAX_EXPORT_LEN {
            return Err(KeyError::ResourceLimit);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != PRIVATE_EXPORT_MAGIC || reader.u8()? != PRIVATE_EXPORT_VERSION {
            return Err(KeyError::CorruptBackup);
        }
        let id = KeyId::from_bytes(reader.array16()?);
        let sealed = reader.length_prefixed(MAX_EXPORT_LEN)?;
        if !reader.is_empty() {
            return Err(KeyError::CorruptBackup);
        }
        let context = ProtectionContext {
            purpose: ProtectionPurpose::PrivateKeyExport,
            key_id: id,
            device_binding,
        };
        let encoded = protector.unseal(&context, sealed).map_err(KeyError::from)?;
        let record = decode_record(&encoded).map_err(|_| KeyError::CorruptBackup)?;
        if record.metadata().id != id {
            return Err(KeyError::CorruptBackup);
        }
        if record.metadata().status == KeyStatus::Compromised {
            return Err(KeyError::Compromised);
        }
        let metadata = record.metadata().clone();
        self.store.store(record).map_err(KeyError::from)?;
        Ok(metadata)
    }

    /// Wraps a stored 32-byte data key with a password.
    pub fn wrap_with_password(
        &self,
        id: KeyId,
        password: &[u8],
        params: PasswordKdfParams,
    ) -> Result<PasswordEnvelope, KeyError> {
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        PasswordEnvelope::wrap_with_params(id, record.secret_bytes(), password, params)
    }

    /// Unwraps a password envelope and verifies it matches the stored key.
    pub fn unwrap_with_password(
        &self,
        id: KeyId,
        password: &[u8],
        envelope: &PasswordEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if envelope.object_id() != id {
            return Err(KeyError::CorruptBackup);
        }
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        let unwrapped = envelope.unwrap(password)?;
        if !aegis_core::secret::constant_time_eq(&unwrapped[..], record.secret_bytes()) {
            return Err(KeyError::AuthenticationFailed);
        }
        Ok(unwrapped)
    }

    /// Wraps a stored 32-byte data key for several recipients.
    pub fn wrap_for_recipients(
        &self,
        id: KeyId,
        recipients: &[RecipientPublicKey],
    ) -> Result<RecipientEnvelope, KeyError> {
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        RecipientEnvelope::wrap(id, record.secret_bytes(), recipients)
    }

    /// Unwraps a recipient envelope using a stored hybrid recipient key.
    pub fn unwrap_for_recipients(
        &self,
        id: KeyId,
        envelope: &RecipientEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let record = self.load_checked(id)?;
        self.require_usable(&record)?;
        if record.metadata().algorithm != KeyAlgorithm::RecipientHybrid {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        let (mlkem, x25519) = split_recipient_private(record.secret_bytes())?;
        let recipient_id = *record.metadata().id.as_bytes();
        // The wrapped data key is a separate key from the recipient key, so
        // there is no stored value to compare against here. Authentication of
        // the entry happens inside the hybrid KEM and AEAD unwrap.
        envelope.unwrap(&recipient_id, mlkem, x25519)
    }

    /// Encrypts every stored key record into a password-protected backup.
    pub fn backup_password(
        &self,
        password: &[u8],
        params: PasswordKdfParams,
    ) -> Result<KeyBackup, KeyError> {
        let payload = self.encode_all_records()?;
        KeyBackup::create_password_with_params(&payload, password, params)
    }

    /// Encrypts every stored key record for the supplied recipients.
    pub fn backup_recipients(
        &self,
        recipients: &[RecipientPublicKey],
    ) -> Result<KeyBackup, KeyError> {
        let payload = self.encode_all_records()?;
        KeyBackup::create_recipient(&payload, recipients)
    }

    /// Restores all records from a password backup without overwriting keys.
    pub fn restore_password(
        &mut self,
        backup: &KeyBackup,
        password: &[u8],
    ) -> Result<Vec<KeyMetadata>, KeyError> {
        let payload = backup.open_password(password)?;
        self.import_payload(&payload)
    }

    /// Restores all records from a recipient backup without overwriting keys.
    pub fn restore_recipients(
        &mut self,
        backup: &KeyBackup,
        recipient_id: &[u8; 16],
    ) -> Result<Vec<KeyMetadata>, KeyError> {
        let record = self.load_checked(KeyId::from_bytes(*recipient_id))?;
        if record.metadata().algorithm != KeyAlgorithm::RecipientHybrid {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        let (mlkem, x25519) = split_recipient_private(record.secret_bytes())?;
        let payload = backup.open_recipient(recipient_id, mlkem, x25519)?;
        self.import_payload(&payload)
    }

    fn import_payload(&mut self, payload: &[u8]) -> Result<Vec<KeyMetadata>, KeyError> {
        let mut reader = Reader::new(payload);
        let count = reader.u32()? as usize;
        if count > MAX_BACKUP_RECORDS {
            return Err(KeyError::ResourceLimit);
        }
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let encoded = reader.length_prefixed(MAX_EXPORT_LEN)?;
            let record = decode_record(encoded).map_err(|_| KeyError::CorruptBackup)?;
            records.push(record);
        }
        if !reader.is_empty() {
            return Err(KeyError::CorruptBackup);
        }
        let mut restored = Vec::with_capacity(records.len());
        for record in records {
            match self.store.load(record.metadata().id) {
                Ok(existing) => {
                    // Recovery is idempotent only for a byte-identical record.
                    // A different key under the same identifier is a conflict,
                    // never a silent overwrite.
                    if same_record(&existing, &record) {
                        restored.push(record.metadata().clone());
                        continue;
                    }
                    return Err(KeyError::AlreadyExists);
                }
                Err(KeyStoreError::NotFound) => {}
                Err(error) => return Err(KeyError::from(error)),
            }
            restored.push(record.metadata().clone());
            self.store.store(record).map_err(KeyError::from)?;
        }
        Ok(restored)
    }

    fn encode_all_records(&self) -> Result<Vec<u8>, KeyError> {
        let metadata = self.list()?;
        if metadata.len() > MAX_BACKUP_RECORDS {
            return Err(KeyError::ResourceLimit);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(
            &u32::try_from(metadata.len())
                .map_err(|_| KeyError::ResourceLimit)?
                .to_be_bytes(),
        );
        for item in metadata {
            let record = self.load_checked(item.id)?;
            let encoded = encode_record(&record);
            write_bytes(&mut payload, &encoded);
        }
        Ok(payload)
    }

    fn load_checked(&self, id: KeyId) -> Result<KeyRecord, KeyError> {
        let record = self.store.load(id).map_err(KeyError::from)?;
        if record.metadata().format_version != FormatVersion::CURRENT || record.metadata().id != id
        {
            return Err(KeyError::CorruptRecord);
        }
        let expected = record.metadata().algorithm.private_key_len();
        if record.secret_bytes().len() != expected {
            return Err(KeyError::InvalidKeyLength {
                expected,
                actual: record.secret_bytes().len(),
            });
        }
        if record.public_key().len() != record.metadata().algorithm.public_key_len() {
            return Err(KeyError::InvalidKeyMaterial);
        }
        Ok(record)
    }

    fn require_usable(&self, record: &KeyRecord) -> Result<(), KeyError> {
        record.metadata().require_usable(self.now())
    }

    #[allow(clippy::too_many_arguments)]
    fn fresh_metadata(
        &self,
        identity_id: IdentityId,
        algorithm: KeyAlgorithm,
        created_at: Timestamp,
        validity: KeyValidity,
        version: KeyVersion,
        supersedes: Option<KeyId>,
    ) -> Result<KeyMetadata, KeyError> {
        Ok(KeyMetadata {
            id: new_key_id()?,
            identity_id,
            version,
            algorithm,
            status: KeyStatus::Active,
            created_at,
            not_before: validity.not_before,
            expires_at: validity.expires_at,
            supersedes,
            revoked_at: None,
            format_version: FormatVersion::CURRENT,
        })
    }
}

/// Returns the canonical error for a terminal lifecycle state.
fn terminal_error(status: KeyStatus) -> KeyError {
    match status {
        KeyStatus::Revoked => KeyError::Revoked,
        KeyStatus::Compromised => KeyError::Compromised,
        KeyStatus::Expired => KeyError::Expired,
        KeyStatus::Rotated => KeyError::Rotated,
        KeyStatus::NotYetValid => KeyError::NotYetValid,
        KeyStatus::Active => KeyError::InvalidParameter,
    }
}

fn new_key_id() -> Result<KeyId, KeyError> {
    random_array::<16>()
        .map(KeyId::from_bytes)
        .map_err(|_| KeyError::Randomness)
}

fn random_secret(length: usize) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut secret = Zeroizing::new(vec![0u8; length]);
    aegis_primitives::random::fill_random(&mut secret[..]).map_err(|_| KeyError::Randomness)?;
    Ok(secret)
}

fn zero_state() -> Result<NonceState, KeyError> {
    NonceState::from_counter(0).map_err(|_| KeyError::Internal)
}

fn generate_recipient_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), KeyError> {
    let mlkem = ml_kem_768_generate(OsRng).map_err(|_| KeyError::CryptoFailure)?;
    let x25519 = x25519_generate(OsRng);
    let mut public = Vec::with_capacity(RECIPIENT_PUBLIC_KEY_LEN);
    public.extend_from_slice(mlkem.public_key());
    public.extend_from_slice(x25519.public_key());
    let mut secret = Zeroizing::new(Vec::with_capacity(RECIPIENT_PRIVATE_KEY_LEN));
    secret.extend_from_slice(&mlkem.private_key()[..]);
    secret.extend_from_slice(&x25519.private_key()[..]);
    Ok((public, secret))
}

fn same_record(left: &KeyRecord, right: &KeyRecord) -> bool {
    left.metadata() == right.metadata()
        && left.public_key() == right.public_key()
        && aegis_core::secret::constant_time_eq(left.secret_bytes(), right.secret_bytes())
}

fn split_recipient_private(secret: &[u8]) -> Result<(&[u8], &[u8]), KeyError> {
    if secret.len() != RECIPIENT_PRIVATE_KEY_LEN {
        return Err(KeyError::InvalidKeyLength {
            expected: RECIPIENT_PRIVATE_KEY_LEN,
            actual: secret.len(),
        });
    }
    let (mlkem, x25519) = secret.split_at(ML_KEM_768_PRIVATE_KEY_LEN);
    debug_assert_eq!(x25519.len(), X25519_KEY_LEN);
    Ok((mlkem, x25519))
}

fn encode_public_export(export: &PublicKeyExport) -> Vec<u8> {
    let metadata = &export.metadata;
    let mut out = Vec::with_capacity(128 + export.public_key.len());
    out.extend_from_slice(PUBLIC_EXPORT_MAGIC);
    out.push(PUBLIC_EXPORT_VERSION);
    out.extend_from_slice(metadata.id.as_bytes());
    out.extend_from_slice(metadata.identity_id.as_bytes());
    out.extend_from_slice(&metadata.version.get().to_be_bytes());
    out.push(metadata.algorithm.tag());
    out.push(metadata.status.tag());
    out.extend_from_slice(&metadata.created_at.as_secs().to_be_bytes());
    write_optional_time(&mut out, metadata.not_before);
    write_optional_time(&mut out, metadata.expires_at);
    match metadata.supersedes {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
        None => out.push(0),
    }
    write_optional_time(&mut out, metadata.revoked_at);
    out.extend_from_slice(&metadata.format_version.to_bytes());
    out.extend_from_slice(export.fingerprint.as_bytes());
    write_bytes(&mut out, &export.public_key);
    out
}

fn decode_public_export(bytes: &[u8]) -> Result<PublicKeyExport, KeyError> {
    if bytes.len() > MAX_EXPORT_LEN {
        return Err(KeyError::ResourceLimit);
    }
    let mut reader = Reader::new(bytes);
    if reader.take(8)? != PUBLIC_EXPORT_MAGIC || reader.u8()? != PUBLIC_EXPORT_VERSION {
        return Err(KeyError::InvalidKeyMaterial);
    }
    let id = KeyId::from_bytes(reader.array16()?);
    let identity_id = IdentityId::from_bytes(reader.array16()?);
    let version = KeyVersion::new(reader.u32()?).map_err(|_| KeyError::InvalidKeyMaterial)?;
    let algorithm =
        KeyAlgorithm::from_tag(reader.u8()?).map_err(|_| KeyError::UnsupportedAlgorithm)?;
    let status = KeyStatus::from_tag(reader.u8()?).map_err(|_| KeyError::InvalidKeyMaterial)?;
    let created_at = Timestamp::from_secs(reader.u64()?);
    let not_before = read_optional_time(&mut reader)?;
    let expires_at = read_optional_time(&mut reader)?;
    let supersedes = match reader.u8()? {
        0 => None,
        1 => Some(KeyId::from_bytes(reader.array16()?)),
        _ => return Err(KeyError::InvalidKeyMaterial),
    };
    let revoked_at = read_optional_time(&mut reader)?;
    let format_version =
        FormatVersion::from_bytes(reader.array4()?).ok_or(KeyError::InvalidKeyMaterial)?;
    let fingerprint = KeyFingerprint::from_bytes(reader.array32()?);
    let public_key = reader.length_prefixed(MAX_EXPORT_LEN)?.to_vec();
    if !reader.is_empty() {
        return Err(KeyError::InvalidKeyMaterial);
    }
    let metadata = KeyMetadata {
        id,
        identity_id,
        version,
        algorithm,
        status,
        created_at,
        not_before,
        expires_at,
        supersedes,
        revoked_at,
        format_version,
    };
    metadata
        .validate()
        .map_err(|_| KeyError::InvalidKeyMaterial)?;
    if public_key.len() != algorithm.public_key_len() {
        return Err(KeyError::InvalidKeyLength {
            expected: algorithm.public_key_len(),
            actual: public_key.len(),
        });
    }
    if fingerprint_for(algorithm, &public_key).as_bytes() != fingerprint.as_bytes() {
        return Err(KeyError::InvalidKeyMaterial);
    }
    Ok(PublicKeyExport {
        metadata,
        public_key,
        fingerprint,
    })
}

fn write_optional_time(out: &mut Vec<u8>, value: Option<Timestamp>) {
    match value {
        Some(timestamp) => {
            out.push(1);
            out.extend_from_slice(&timestamp.as_secs().to_be_bytes());
        }
        None => out.push(0),
    }
}

fn read_optional_time(reader: &mut Reader<'_>) -> Result<Option<Timestamp>, KeyError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(Timestamp::from_secs(reader.u64()?))),
        _ => Err(KeyError::InvalidKeyMaterial),
    }
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], KeyError> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(KeyError::CorruptBackup)?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, KeyError> {
        Ok(self.take(1)?[0])
    }

    fn array4(&mut self) -> Result<[u8; 4], KeyError> {
        self.take(4)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)
    }

    fn array16(&mut self) -> Result<[u8; 16], KeyError> {
        self.take(16)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)
    }

    fn array32(&mut self) -> Result<[u8; 32], KeyError> {
        self.take(32)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)
    }

    fn u32(&mut self) -> Result<u32, KeyError> {
        Ok(u32::from_be_bytes(self.array4()?))
    }

    fn u64(&mut self) -> Result<u64, KeyError> {
        let bytes = self
            .take(8)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn length_prefixed(&mut self, maximum: usize) -> Result<&'a [u8], KeyError> {
        let length = self.u32()? as usize;
        if length > maximum {
            return Err(KeyError::ResourceLimit);
        }
        self.take(length)
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
}
