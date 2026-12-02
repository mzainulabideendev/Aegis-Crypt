//! Secure-store contracts and concrete protected stores.
//!
//! [`SealedFileStore`] persists only platform-sealed key records. It never
//! writes plaintext private keys or passwords. [`InMemoryKeyStore`] exists for
//! tests and explicitly does not persist.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use aegis_primitives::{aead::NonceState, random::fill_random, random::random_array};
use zeroize::Zeroizing;

use crate::{
    key::{KeyId, KeyMetadata, KeyRecord},
    platform::{native_protector, DeviceProtector, ProtectionContext, ProtectionPurpose},
    record::{decode_record, encode_record},
    KeyStoreError,
};

const SEALED_MAGIC: &[u8; 8] = b"AEGSEAL1";
const MAX_SEALED_FILE: u64 = 1024 * 1024;

/// Result of deleting a key from a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureDeletion {
    /// The record no longer exists in the store.
    pub removed: bool,
    /// Best-effort overwrite of ordinary storage was attempted.
    pub overwrite_attempted: bool,
    /// Provider-side key material (Keychain/Keystore item) was destroyed.
    pub provider_copy_destroyed: bool,
    /// Whether the platform guarantees physical erasure.
    ///
    /// This is currently `false` on every supported platform. Flash wear
    /// levelling, copy-on-write filesystems, snapshots, and backups can retain
    /// old bytes.
    pub physically_guaranteed: bool,
}

/// Platform-backed key storage contract.
///
/// Implementations must:
/// - never expose private key material in diagnostics;
/// - authenticate records before returning them;
/// - make `store`/`update_metadata` durable and atomic where the platform allows;
/// - reserve nonce counters durably before returning them;
/// - fail closed on corrupt or rolled-back state.
pub trait KeyStore {
    /// Stores a new record; fails if the identifier already exists.
    fn store(&mut self, record: KeyRecord) -> Result<(), KeyStoreError>;

    /// Loads and authenticates a record.
    fn load(&self, id: KeyId) -> Result<KeyRecord, KeyStoreError>;

    /// Deletes a record and any provider-side item.
    fn delete(&mut self, id: KeyId) -> Result<SecureDeletion, KeyStoreError>;

    /// Atomically reserves the next nonce counter and returns the previous one.
    fn reserve_nonce(&mut self, id: KeyId) -> Result<u64, KeyStoreError>;

    /// Lists non-secret metadata for all records.
    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError>;

    /// Replaces metadata for an existing record without changing its secret.
    fn update_metadata(&mut self, metadata: KeyMetadata) -> Result<(), KeyStoreError>;

    /// Returns true when the identifier exists.
    fn contains(&self, id: KeyId) -> bool {
        self.load(id).is_ok()
    }
}

/// Non-persistent store for tests and ephemeral process state.
///
/// Private keys are held only in process memory. Do not use this for durable
/// storage; it intentionally provides no device binding or at-rest protection.
#[derive(Default)]
pub struct InMemoryKeyStore {
    records: HashMap<KeyId, KeyRecord>,
}

impl InMemoryKeyStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of records currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True when the store contains no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn store(&mut self, record: KeyRecord) -> Result<(), KeyStoreError> {
        let id = record.metadata().id;
        if self.records.contains_key(&id) {
            return Err(KeyStoreError::AlreadyExists);
        }
        self.records.insert(id, record);
        Ok(())
    }

    fn load(&self, id: KeyId) -> Result<KeyRecord, KeyStoreError> {
        let record = self.records.get(&id).ok_or(KeyStoreError::NotFound)?;
        let secret = Zeroizing::new(record.secret_bytes().to_vec());
        KeyRecord::new(
            record.metadata().clone(),
            record.public_key().to_vec(),
            secret,
            record.nonce_state(),
        )
        .map_err(|_| KeyStoreError::Corrupt)
    }

    fn delete(&mut self, id: KeyId) -> Result<SecureDeletion, KeyStoreError> {
        self.records
            .remove(&id)
            .map(|_| SecureDeletion {
                removed: true,
                overwrite_attempted: false,
                provider_copy_destroyed: false,
                physically_guaranteed: false,
            })
            .ok_or(KeyStoreError::NotFound)
    }

    fn reserve_nonce(&mut self, id: KeyId) -> Result<u64, KeyStoreError> {
        let record = self.records.get_mut(&id).ok_or(KeyStoreError::NotFound)?;
        let counter = record.nonce_state().next_counter();
        if counter >= aegis_primitives::aead::MAX_MESSAGES_PER_KEY {
            return Err(KeyStoreError::NonceExhausted);
        }
        let metadata = record.metadata().clone();
        let public = record.public_key().to_vec();
        let secret = Zeroizing::new(record.secret_bytes().to_vec());
        let replacement = KeyRecord::new(
            metadata,
            public,
            secret,
            NonceState::from_counter(counter + 1).map_err(|_| KeyStoreError::BackendFailure)?,
        )
        .map_err(|_| KeyStoreError::Corrupt)?;
        self.records.insert(id, replacement);
        Ok(counter)
    }

    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError> {
        let mut values: Vec<_> = self
            .records
            .values()
            .map(|record| record.metadata().clone())
            .collect();
        values.sort_by_key(|metadata| metadata.id);
        Ok(values)
    }

    fn update_metadata(&mut self, metadata: KeyMetadata) -> Result<(), KeyStoreError> {
        let record = self
            .records
            .get(&metadata.id)
            .ok_or(KeyStoreError::NotFound)?;
        let replacement = record
            .with_metadata(metadata)
            .map_err(|_| KeyStoreError::Corrupt)?;
        self.records.insert(replacement.metadata().id, replacement);
        Ok(())
    }
}

/// File-backed store whose records are sealed by a native device protector.
///
/// Each `.rec` file contains the canonical record inside a platform envelope.
/// The index directory must be private to the user. A copied file is useless on
/// another device for DPAPI/Keychain/Keystore-bound providers.
pub struct SealedFileStore {
    root: PathBuf,
    protector: Box<dyn DeviceProtector>,
    device_binding: [u8; 32],
}

impl SealedFileStore {
    /// Opens or creates a sealed store with an explicit protector.
    pub fn new(
        root: impl Into<PathBuf>,
        protector: impl DeviceProtector + 'static,
        device_binding: [u8; 32],
    ) -> Result<Self, KeyStoreError> {
        let store = Self {
            root: root.into(),
            protector: Box::new(protector),
            device_binding,
        };
        store.create_root()?;
        Ok(store)
    }

    /// Opens a sealed store using the native protector for this target.
    pub fn with_native_protector(
        root: impl Into<PathBuf>,
        device_binding: [u8; 32],
    ) -> Result<Self, KeyStoreError> {
        Self::new(root, native_protector()?, device_binding)
    }

    /// Opens a sealed store with an already-dyn protector.
    pub fn with_boxed_protector(
        root: impl Into<PathBuf>,
        protector: Box<dyn DeviceProtector>,
        device_binding: [u8; 32],
    ) -> Result<Self, KeyStoreError> {
        let store = Self {
            root: root.into(),
            protector,
            device_binding,
        };
        store.create_root()?;
        Ok(store)
    }

    /// Root directory containing sealed records.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Name of the active protector.
    #[must_use]
    pub fn protector_name(&self) -> &'static str {
        self.protector.name()
    }

    fn create_root(&self) -> Result<(), KeyStoreError> {
        fs::create_dir_all(&self.root).map_err(|_| KeyStoreError::BackendFailure)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                .map_err(|_| KeyStoreError::BackendFailure)?;
        }
        Ok(())
    }

    fn path_for(&self, id: KeyId) -> PathBuf {
        self.root.join(format!("{id}.rec"))
    }

    fn context(&self, purpose: ProtectionPurpose, id: KeyId) -> ProtectionContext {
        ProtectionContext {
            purpose,
            key_id: id,
            device_binding: self.device_binding,
        }
    }

    fn write_record(&self, record: &KeyRecord, replace: bool) -> Result<(), KeyStoreError> {
        let id = record.metadata().id;
        let path = self.path_for(id);
        if !replace && path.exists() {
            return Err(KeyStoreError::AlreadyExists);
        }
        let encoded = encode_record(record);
        let sealed = self
            .protector
            .seal(&self.context(ProtectionPurpose::KeyRecord, id), &encoded)?;
        let mut bytes = Vec::with_capacity(SEALED_MAGIC.len() + sealed.len());
        bytes.extend_from_slice(SEALED_MAGIC);
        bytes.extend_from_slice(&sealed);
        write_atomic(&path, &bytes)
    }

    fn read_sealed(&self, id: KeyId) -> Result<Vec<u8>, KeyStoreError> {
        let path = self.path_for(id);
        let metadata = fs::metadata(&path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => KeyStoreError::NotFound,
            _ => KeyStoreError::BackendFailure,
        })?;
        if !metadata.is_file() || metadata.len() > MAX_SEALED_FILE {
            return Err(KeyStoreError::Corrupt);
        }
        let bytes = fs::read(&path).map_err(|_| KeyStoreError::BackendFailure)?;
        if bytes.len() < SEALED_MAGIC.len() || &bytes[..SEALED_MAGIC.len()] != SEALED_MAGIC {
            return Err(KeyStoreError::Corrupt);
        }
        Ok(bytes[SEALED_MAGIC.len()..].to_vec())
    }

    fn decode_record(&self, requested: KeyId, sealed: &[u8]) -> Result<KeyRecord, KeyStoreError> {
        let encoded = self.protector.unseal(
            &self.context(ProtectionPurpose::KeyRecord, requested),
            sealed,
        )?;
        let record = decode_record(&encoded).map_err(|_| KeyStoreError::Corrupt)?;
        if record.metadata().id != requested {
            return Err(KeyStoreError::Corrupt);
        }
        Ok(record)
    }
}

impl KeyStore for SealedFileStore {
    fn store(&mut self, record: KeyRecord) -> Result<(), KeyStoreError> {
        self.write_record(&record, false)
    }

    fn load(&self, id: KeyId) -> Result<KeyRecord, KeyStoreError> {
        let sealed = self.read_sealed(id)?;
        self.decode_record(id, &sealed)
    }

    fn delete(&mut self, id: KeyId) -> Result<SecureDeletion, KeyStoreError> {
        let sealed = self.read_sealed(id)?;
        let provider_copy_destroyed = self
            .protector
            .destroy(&self.context(ProtectionPurpose::KeyRecord, id), &sealed)
            .is_ok()
            && self.protector.destroys_provider_copy();
        secure_remove_file(&self.path_for(id)).map_err(|_| KeyStoreError::SecureDeletionFailed)?;
        Ok(SecureDeletion {
            removed: true,
            overwrite_attempted: true,
            provider_copy_destroyed,
            physically_guaranteed: false,
        })
    }

    fn reserve_nonce(&mut self, id: KeyId) -> Result<u64, KeyStoreError> {
        let record = self.load(id)?;
        let counter = record.nonce_state().next_counter();
        if counter >= aegis_primitives::aead::MAX_MESSAGES_PER_KEY {
            return Err(KeyStoreError::NonceExhausted);
        }
        let metadata = record.metadata().clone();
        let public = record.public_key().to_vec();
        let secret = Zeroizing::new(record.secret_bytes().to_vec());
        let replacement = KeyRecord::new(
            metadata,
            public,
            secret,
            NonceState::from_counter(counter + 1).map_err(|_| KeyStoreError::BackendFailure)?,
        )
        .map_err(|_| KeyStoreError::Corrupt)?;
        self.write_record(&replacement, true)?;
        Ok(counter)
    }

    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError> {
        let mut output = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| KeyStoreError::BackendFailure)? {
            let entry = entry.map_err(|_| KeyStoreError::BackendFailure)?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("rec") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            let Ok(id) = KeyId::parse_hex(stem) else {
                continue;
            };
            let sealed = self.read_sealed(id)?;
            output.push(self.decode_record(id, &sealed)?.metadata().clone());
        }
        output.sort_by_key(|metadata| metadata.id);
        Ok(output)
    }

    fn update_metadata(&mut self, metadata: KeyMetadata) -> Result<(), KeyStoreError> {
        let record = self.load(metadata.id)?;
        let replacement = record
            .with_metadata(metadata)
            .map_err(|_| KeyStoreError::Corrupt)?;
        self.write_record(&replacement, true)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), KeyStoreError> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(KeyStoreError::BackendFailure);
    }
    let mut last_error = None;
    for _ in 0..8 {
        let random = random_array::<12>().map_err(|_| KeyStoreError::BackendFailure)?;
        let temp = parent.join(format!(".aegis-key-{}.tmp", hex::encode(random)));
        let created = OpenOptions::new().write(true).create_new(true).open(&temp);
        let mut file = match created {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                continue;
            }
            Err(error) => {
                last_error = Some(error);
                break;
            }
        };
        let result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, path)?;
            sync_parent(path)?;
            Ok(())
        })();
        if result.is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&temp);
        return Err(KeyStoreError::BackendFailure);
    }
    let _ = last_error;
    Err(KeyStoreError::BackendFailure)
}

fn secure_remove_file(path: &Path) -> io::Result<()> {
    if let Ok(metadata) = fs::metadata(path) {
        if metadata.is_file() {
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                let mut remaining = metadata.len();
                let mut buffer = [0u8; 8192];
                while remaining > 0 {
                    let amount = remaining.min(buffer.len() as u64) as usize;
                    if fill_random(&mut buffer[..amount]).is_err() {
                        break;
                    }
                    // Best effort only: a failed overwrite does not prevent the
                    // subsequent unlink from removing the directory entry.
                    if file.write_all(&buffer[..amount]).is_err() {
                        break;
                    }
                    remaining -= amount as u64;
                }
                let _ = file.sync_all();
            }
            let _ = fs::set_permissions(path, fs::metadata(path)?.permissions());
        }
    }
    fs::remove_file(path)?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

#[allow(dead_code)]
fn read_exact_bounded(file: &mut File, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut limited = file.take(max + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(bytes)
}
