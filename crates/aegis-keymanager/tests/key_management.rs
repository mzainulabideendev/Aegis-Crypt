//! End-to-end Phase 6 key-management tests.

use std::sync::{Arc, Mutex};

use aegis_core::FormatVersion;
use aegis_keymanager::{
    Clock, DeviceProtector, FixedClock, IdentityId, InMemoryKeyStore, KeyAlgorithm, KeyBackup,
    KeyError, KeyId, KeyManager, KeyStatus, KeyValidity, PasswordKdfParams, ProtectionContext,
    ProtectionPurpose, Timestamp,
};
use aegis_primitives::{aead::AeadAlgorithm, context::AeadContext, AeadPurpose};
use zeroize::Zeroizing;

fn identity() -> IdentityId {
    IdentityId::from_bytes([7; 16])
}

fn manager_at(now: u64) -> KeyManager<InMemoryKeyStore> {
    KeyManager::with_clock(
        InMemoryKeyStore::new(),
        FixedClock::new(Timestamp::from_secs(now)),
    )
}

fn context() -> AeadContext<'static> {
    AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        [9; 16],
        b"phase-6 test",
    )
    .unwrap()
}

fn low_cost() -> PasswordKdfParams {
    PasswordKdfParams::low_cost()
}

/// Test-only reversible protector. It provides no confidentiality and
/// exists solely to exercise the device-protection contract.
struct TestProtector;

impl DeviceProtector for TestProtector {
    fn name(&self) -> &'static str {
        "test protector"
    }

    fn seal(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, aegis_keymanager::KeyStoreError> {
        let mut out = Vec::new();
        out.extend_from_slice(b"TESTP1\0\0");
        out.extend_from_slice(context.key_id.as_bytes());
        out.extend_from_slice(&context.device_binding);
        out.extend_from_slice(plaintext);
        Ok(out)
    }

    fn unseal(
        &self,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, aegis_keymanager::KeyStoreError> {
        if sealed.len() < 8 + 16 + 32
            || &sealed[..8] != b"TESTP1\0\0"
            || &sealed[8..24] != context.key_id.as_bytes()
            || sealed[24..56] != context.device_binding
        {
            return Err(aegis_keymanager::KeyStoreError::Corrupt);
        }
        Ok(Zeroizing::new(sealed[56..].to_vec()))
    }
}

#[test]
fn create_encrypt_rotate_revoke_and_delete() {
    let mut manager = manager_at(100);
    let first = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let sealed = manager.encrypt(first.id, &context(), b"secret").unwrap();
    assert_eq!(
        &manager.decrypt(first.id, &context(), &sealed).unwrap()[..],
        b"secret"
    );

    let second = manager.rotate(first.id).unwrap();
    assert_eq!(second.supersedes, Some(first.id));
    assert_eq!(second.version.get(), 2);
    assert_eq!(manager.status(first.id).unwrap(), KeyStatus::Rotated);
    assert_eq!(second.identity_id, first.identity_id);
    assert_eq!(
        manager.encrypt(first.id, &context(), b"no"),
        Err(KeyError::Rotated)
    );

    let third = manager.rotate(second.id).unwrap();
    assert_eq!(third.version.get(), 3);
    let revoked = manager.revoke(third.id, false).unwrap();
    assert_eq!(revoked.status, KeyStatus::Revoked);
    assert_eq!(
        manager.encrypt(third.id, &context(), b"no"),
        Err(KeyError::Revoked)
    );
    assert_eq!(manager.revoke(third.id, true), Err(KeyError::Revoked));

    let deletion = manager.delete(first.id).unwrap();
    assert!(deletion.removed);
    assert!(!deletion.physically_guaranteed);
    assert_eq!(manager.delete(first.id), Err(KeyError::NotFound));
}

#[test]
fn compromised_key_is_terminal_for_use_and_rotation() {
    let mut manager = manager_at(100);
    let metadata = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::Aes256Gcm,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let compromised = manager.revoke(metadata.id, true).unwrap();
    assert_eq!(compromised.status, KeyStatus::Compromised);
    assert_eq!(
        manager.encrypt(metadata.id, &context(), b"no"),
        Err(KeyError::Compromised)
    );
    assert_eq!(manager.rotate(metadata.id), Err(KeyError::Compromised));
}

#[test]
fn expired_and_not_yet_valid_keys_fail_closed() {
    let clock = Arc::new(Mutex::new(Timestamp::from_secs(100)));
    let manual = ManualClock(clock.clone());
    let mut manager = KeyManager::with_clock(InMemoryKeyStore::new(), manual);
    let validity = KeyValidity::for_seconds(Timestamp::from_secs(100), 10).unwrap();
    let metadata = manager
        .create_aead_key(identity(), AeadAlgorithm::XChaCha20Poly1305, validity)
        .unwrap();
    let sealed = manager.encrypt(metadata.id, &context(), b"live").unwrap();
    *clock.lock().unwrap() = Timestamp::from_secs(110);
    assert_eq!(manager.status(metadata.id).unwrap(), KeyStatus::Expired);
    assert_eq!(
        manager.encrypt(metadata.id, &context(), b"no"),
        Err(KeyError::Expired)
    );
    assert_eq!(
        manager.decrypt(metadata.id, &context(), &sealed),
        Err(KeyError::Expired)
    );

    *clock.lock().unwrap() = Timestamp::from_secs(50);
    let future = KeyValidity::between(Timestamp::from_secs(60), Timestamp::from_secs(90)).unwrap();
    let pending = manager
        .create_aead_key(identity(), AeadAlgorithm::XChaCha20Poly1305, future)
        .unwrap();
    assert_eq!(
        manager.encrypt(pending.id, &context(), b"no"),
        Err(KeyError::NotYetValid)
    );
    assert_eq!(
        KeyValidity::between(Timestamp::from_secs(90), Timestamp::from_secs(90)),
        Err(KeyError::InvalidParameter)
    );
    assert!(KeyValidity::for_seconds(Timestamp::from_secs(u64::MAX - 1), 10).is_err());
}

struct ManualClock(Arc<Mutex<Timestamp>>);

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[test]
fn public_export_rejects_tampering_and_imports_recipients() {
    let mut manager = manager_at(100);
    let metadata = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let encoded = manager.export_public(metadata.id).unwrap();
    let export = KeyManager::<InMemoryKeyStore>::decode_public_export(&encoded).unwrap();
    assert_eq!(export.metadata.id, metadata.id);
    assert_eq!(export.metadata.algorithm, KeyAlgorithm::RecipientHybrid);
    let recipient = KeyManager::<InMemoryKeyStore>::recipient_from_export(&export).unwrap();
    assert_eq!(recipient.id, *metadata.id.as_bytes());

    let mut damaged = encoded.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert_eq!(
        KeyManager::<InMemoryKeyStore>::decode_public_export(&damaged),
        Err(KeyError::InvalidKeyMaterial)
    );
    assert!(KeyManager::<InMemoryKeyStore>::decode_public_export(&encoded[..10]).is_err());
}

#[test]
fn multi_recipient_envelope_and_password_wrapping() {
    let mut manager = manager_at(100);
    let data_key = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let first = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let second = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let first_public = KeyManager::<InMemoryKeyStore>::recipient_from_export(
        &KeyManager::<InMemoryKeyStore>::decode_public_export(
            &manager.export_public(first.id).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let second_public = KeyManager::<InMemoryKeyStore>::recipient_from_export(
        &KeyManager::<InMemoryKeyStore>::decode_public_export(
            &manager.export_public(second.id).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();

    let envelope = manager
        .wrap_for_recipients(data_key.id, &[first_public, second_public])
        .unwrap();
    assert_eq!(envelope.entries().len(), 2);
    let opened = manager.unwrap_for_recipients(first.id, &envelope).unwrap();
    assert_eq!(opened.len(), 32);
    assert!(manager.unwrap_for_recipients(second.id, &envelope).is_ok());

    let decoded = aegis_keymanager::RecipientEnvelope::decode(&envelope.encode()).unwrap();
    assert!(manager.unwrap_for_recipients(first.id, &decoded).is_ok());
    manager.revoke(first.id, false).unwrap();
    assert_eq!(
        manager.unwrap_for_recipients(first.id, &envelope),
        Err(KeyError::Revoked)
    );

    let password_envelope = manager
        .wrap_with_password(data_key.id, b"backup pass", low_cost())
        .unwrap();
    assert!(manager
        .unwrap_with_password(data_key.id, b"backup pass", &password_envelope)
        .is_ok());
    assert_eq!(
        manager.unwrap_with_password(data_key.id, b"wrong", &password_envelope),
        Err(KeyError::AuthenticationFailed)
    );

    let encoded = password_envelope.encode();
    let reparsed = aegis_keymanager::PasswordEnvelope::decode(&encoded).unwrap();
    assert!(manager
        .unwrap_with_password(data_key.id, b"backup pass", &reparsed)
        .is_ok());
}

#[test]
fn password_backup_roundtrip_and_failure_modes() {
    let mut source = manager_at(100);
    let metadata = source
        .create_aead_key(
            identity(),
            AeadAlgorithm::Aes256Gcm,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let sealed = source
        .encrypt(metadata.id, &context(), b"backup me")
        .unwrap();
    let backup = source
        .backup_password(b"strong passphrase", low_cost())
        .unwrap();

    let mut restored = manager_at(100);
    let restored_keys = restored
        .restore_password(&backup, b"strong passphrase")
        .unwrap();
    assert_eq!(restored_keys.len(), 1);
    assert_eq!(restored_keys[0].id, metadata.id);
    assert_eq!(
        &restored.decrypt(metadata.id, &context(), &sealed).unwrap()[..],
        b"backup me"
    );
    // Restoring an identical record is idempotent; a conflicting record under
    // the same identifier is rejected by the manager.
    assert_eq!(
        restored
            .restore_password(&backup, b"strong passphrase")
            .unwrap()
            .len(),
        1
    );

    assert_eq!(
        restored.restore_password(&backup, b"wrong passphrase"),
        Err(KeyError::AuthenticationFailed)
    );
    let mut damaged = backup.as_bytes().to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let damaged = KeyBackup::from_bytes(damaged).unwrap();
    assert_eq!(
        restored.restore_password(&damaged, b"strong passphrase"),
        Err(KeyError::AuthenticationFailed)
    );
    assert_eq!(
        KeyBackup::from_bytes(backup.as_bytes()[..20].to_vec()),
        Err(KeyError::CorruptBackup)
    );
    let other_mode = aegis_keymanager::KeyBackup::from_bytes(backup.as_bytes().to_vec()).unwrap();
    assert_eq!(other_mode.mode(), aegis_keymanager::BackupMode::Password);
}

#[test]
fn recipient_backup_and_device_sealed_private_import() {
    let mut source = manager_at(100);
    let recipient = source
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let data_key = source
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let sealed = source
        .encrypt(data_key.id, &context(), b"recipient backup")
        .unwrap();
    let public = KeyManager::<InMemoryKeyStore>::recipient_from_export(
        &KeyManager::<InMemoryKeyStore>::decode_public_export(
            &source.export_public(recipient.id).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let backup = source.backup_recipients(&[public]).unwrap();

    let protector = TestProtector;
    let binding = [2; 32];
    let sealed_private = source
        .export_private(recipient.id, &protector, binding)
        .unwrap();
    let mut destination = manager_at(100);
    destination
        .import_private(&sealed_private, &protector, binding)
        .unwrap();
    assert_eq!(
        destination.import_private(&sealed_private, &protector, binding),
        Err(KeyError::AlreadyExists)
    );
    let restored = destination
        .restore_recipients(&backup, recipient.id.as_bytes())
        .unwrap();
    // The recipient key already exists identically and is skipped; the data
    // key is added.
    assert_eq!(restored.len(), 2);
    assert_eq!(
        &destination
            .decrypt(data_key.id, &context(), &sealed)
            .unwrap()[..],
        b"recipient backup"
    );
    assert_eq!(
        destination.restore_recipients(&backup, &[0; 16]),
        Err(KeyError::NotFound)
    );
    let other_binding = source
        .export_private(recipient.id, &protector, [3; 32])
        .unwrap();
    assert_ne!(other_binding, sealed_private);
    assert!(destination
        .import_private(&other_binding, &protector, binding)
        .is_err());
}

#[test]
fn native_protector_fails_closed_without_platform_support() {
    // An unavailable protector must never fall back to plaintext.
    let protector = aegis_keymanager::UnavailableProtector::new("test");
    let context = ProtectionContext {
        purpose: ProtectionPurpose::KeyRecord,
        key_id: KeyId::from_bytes([1; 16]),
        device_binding: [0; 32],
    };
    assert_eq!(
        protector.seal(&context, b"secret"),
        Err(aegis_keymanager::KeyStoreError::PlatformUnavailable)
    );
}

#[cfg(windows)]
#[test]
fn windows_dpapi_seals_and_binds_context() {
    let protector = aegis_keymanager::native_protector().unwrap();
    assert_eq!(protector.name(), "Windows DPAPI (current user)");
    let context = ProtectionContext {
        purpose: ProtectionPurpose::KeyRecord,
        key_id: KeyId::from_bytes([5; 16]),
        device_binding: [1; 32],
    };
    let sealed = protector.seal(&context, b"protected key").unwrap();
    assert_ne!(&sealed[..8], b"protected");
    assert_eq!(
        &protector.unseal(&context, &sealed).unwrap()[..],
        b"protected key"
    );
    let mut other = context;
    other.device_binding = [2; 32];
    assert!(protector.unseal(&other, &sealed).is_err());
    let mut damaged = sealed;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(protector.unseal(&context, &damaged).is_err());
}

#[cfg(windows)]
#[test]
fn sealed_file_store_persists_only_native_protected_records() {
    let directory =
        std::env::temp_dir().join(format!("aegis-keymanager-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut manager = KeyManager::new(
        aegis_keymanager::SealedFileStore::with_native_protector(&directory, [4; 32]).unwrap(),
    );
    let metadata = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let sealed = manager
        .encrypt(metadata.id, &context(), b"on disk")
        .unwrap();
    let raw = std::fs::read(directory.join(format!("{}.rec", metadata.id))).unwrap();
    assert_eq!(&raw[..8], b"AEGSEAL1");
    assert!(!raw.windows(7).any(|window| window == b"on disk"));
    let reloaded = KeyManager::new(
        aegis_keymanager::SealedFileStore::with_native_protector(&directory, [4; 32]).unwrap(),
    );
    assert_eq!(
        &reloaded.decrypt(metadata.id, &context(), &sealed).unwrap()[..],
        b"on disk"
    );
    manager.delete(metadata.id).unwrap();
    assert!(!directory.join(format!("{}.rec", metadata.id)).exists());
    let _ = std::fs::remove_dir_all(&directory);
}
