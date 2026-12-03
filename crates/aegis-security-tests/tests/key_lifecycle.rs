//! Adversarial key-lifecycle, envelope, backup, and recovery tests.
//!
//! These exercise the compiled key manager through its public API. They do not
//! establish that the project-specific hybrid combiner has been reviewed.

mod common;

use aegis_core::FormatVersion;
use aegis_keymanager::{
    DeviceProtector, FixedClock, IdentityId, InMemoryKeyStore, KeyAlgorithm, KeyBackup, KeyError,
    KeyId, KeyManager, KeyStatus, KeyValidity, PasswordEnvelope, PasswordKdfParams,
    ProtectionContext, Timestamp,
};
use aegis_primitives::{
    aead::{AeadAlgorithm, ManagedCiphertext},
    context::{AeadContext, AeadPurpose},
};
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
        b"phase-10 key lifecycle",
    )
    .unwrap()
}

fn low_cost() -> PasswordKdfParams {
    PasswordKdfParams::low_cost()
}

/// Test-only reversible protector. It provides no confidentiality and exists
/// only to exercise the device-protection contract.
struct TestProtector;

impl DeviceProtector for TestProtector {
    fn name(&self) -> &'static str {
        "phase-10 test protector"
    }

    fn seal(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, aegis_keymanager::KeyStoreError> {
        let mut out = Vec::new();
        out.extend_from_slice(b"TESTP10\0");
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
        if sealed.len() < 56
            || &sealed[..8] != b"TESTP10\0"
            || &sealed[8..24] != context.key_id.as_bytes()
            || sealed[24..56] != context.device_binding
        {
            return Err(aegis_keymanager::KeyStoreError::Corrupt);
        }
        Ok(Zeroizing::new(sealed[56..].to_vec()))
    }
}

#[test]
fn rotation_revocation_and_compromise_are_fail_closed() {
    let mut manager = manager_at(100);
    let first = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let sealed: ManagedCiphertext = manager.encrypt(first.id, &context(), b"secret").unwrap();
    assert_eq!(
        &manager.decrypt(first.id, &context(), &sealed).unwrap()[..],
        b"secret"
    );

    let second = manager.rotate(first.id).unwrap();
    assert_eq!(second.version.get(), 2);
    assert_eq!(second.supersedes, Some(first.id));
    assert_eq!(manager.status(first.id).unwrap(), KeyStatus::Rotated);
    assert_eq!(
        manager.encrypt(first.id, &context(), b"no"),
        Err(KeyError::Rotated)
    );

    let revoked = manager.revoke(second.id, false).unwrap();
    assert_eq!(revoked.status, KeyStatus::Revoked);
    assert_eq!(
        manager.encrypt(second.id, &context(), b"no"),
        Err(KeyError::Revoked)
    );
    assert_eq!(manager.revoke(second.id, true), Err(KeyError::Revoked));
    assert_eq!(manager.rotate(second.id), Err(KeyError::Revoked));

    let compromised = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::Aes256Gcm,
            KeyValidity::unlimited(),
        )
        .unwrap();
    assert_eq!(
        manager.revoke(compromised.id, true).unwrap().status,
        KeyStatus::Compromised
    );
    assert_eq!(
        manager.encrypt(compromised.id, &context(), b"no"),
        Err(KeyError::Compromised)
    );
    assert_eq!(manager.rotate(compromised.id), Err(KeyError::Compromised));
}

#[test]
fn expired_and_not_yet_valid_keys_are_rejected() {
    let mut manager = manager_at(100);
    let validity =
        KeyValidity::between(Timestamp::from_secs(200), Timestamp::from_secs(300)).unwrap();
    let future = manager
        .create_aead_key(identity(), AeadAlgorithm::XChaCha20Poly1305, validity)
        .unwrap();
    assert_eq!(
        manager.encrypt(future.id, &context(), b"no"),
        Err(KeyError::NotYetValid)
    );

    let expired_validity =
        KeyValidity::between(Timestamp::from_secs(50), Timestamp::from_secs(90)).unwrap();
    let expired = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            expired_validity,
        )
        .unwrap();
    assert_eq!(manager.status(expired.id).unwrap(), KeyStatus::Expired);
    assert_eq!(
        manager.encrypt(expired.id, &context(), b"no"),
        Err(KeyError::Expired)
    );
    assert!(KeyValidity::between(Timestamp::from_secs(90), Timestamp::from_secs(90)).is_err());
}

#[test]
fn password_envelope_binds_object_identifier_and_rejects_tampering() {
    let object = KeyId::from_bytes([0x21; 16]);
    let data_key = [0x31u8; 32];
    let password = b"envelope password";
    let envelope =
        PasswordEnvelope::wrap_with_params(object, &data_key, password, low_cost()).unwrap();
    assert_eq!(&envelope.unwrap(password).unwrap()[..], &data_key);

    assert!(envelope.unwrap(b"wrong password").is_err());
    let encoded = envelope.encode();
    assert_eq!(PasswordEnvelope::decode(&encoded).unwrap(), envelope);

    let mut wrong_object = encoded.clone();
    wrong_object[9..25].copy_from_slice(&[0x22; 16]);
    let wrong_object = PasswordEnvelope::decode(&wrong_object).unwrap();
    assert!(matches!(
        wrong_object.unwrap(password),
        Err(KeyError::AuthenticationFailed)
    ));

    let mut tampered = encoded.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered = PasswordEnvelope::decode(&tampered).unwrap();
    assert!(matches!(
        tampered.unwrap(password),
        Err(KeyError::AuthenticationFailed)
    ));

    for length in [0, 8, 9, encoded.len() - 1] {
        assert!(PasswordEnvelope::decode(&encoded[..length]).is_err());
    }
}

#[test]
fn password_backup_roundtrips_and_rejects_tampering() {
    let mut manager = manager_at(100);
    let first = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let recipient = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let backup = manager
        .backup_password(b"backup password", low_cost())
        .unwrap();
    let bytes = backup.as_bytes().to_vec();

    let mut restored = manager_at(100);
    let restored_metadata = restored
        .restore_password(&backup, b"backup password")
        .unwrap();
    assert_eq!(restored_metadata.len(), 2);
    assert!(restored
        .list()
        .unwrap()
        .iter()
        .any(|meta| meta.id == first.id));
    assert!(restored
        .list()
        .unwrap()
        .iter()
        .any(|meta| meta.id == recipient.id));
    let sealed = restored
        .encrypt(first.id, &context(), b"after restore")
        .unwrap();
    assert_eq!(
        &restored.decrypt(first.id, &context(), &sealed).unwrap()[..],
        b"after restore"
    );

    assert!(matches!(
        backup.open_password(b"wrong password"),
        Err(KeyError::AuthenticationFailed)
    ));

    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered = KeyBackup::from_bytes(tampered).unwrap();
    assert!(tampered.open_password(b"backup password").is_err());

    assert!(KeyBackup::from_bytes(bytes[..bytes.len() - 1].to_vec()).is_err());
    assert!(KeyBackup::from_bytes(b"not a backup".to_vec()).is_err());
}

#[test]
fn recipient_envelope_roundtrips_and_rejects_wrong_recipient() {
    let mut manager = manager_at(100);
    let data_key = manager
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let recipient = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let exported = manager.export_public(recipient.id).unwrap();
    let export = KeyManager::<InMemoryKeyStore>::decode_public_export(&exported).unwrap();
    let public = KeyManager::<InMemoryKeyStore>::recipient_from_export(&export).unwrap();

    let envelope = manager.wrap_for_recipients(data_key.id, &[public]).unwrap();
    let opened = manager
        .unwrap_for_recipients(recipient.id, &envelope)
        .unwrap();
    assert_eq!(opened.len(), 32);
    let encoded = envelope.encode();
    assert_eq!(
        aegis_keymanager::RecipientEnvelope::decode(&encoded).unwrap(),
        envelope
    );

    let wrong = KeyId::from_bytes([0x77; 16]);
    assert!(matches!(
        manager.unwrap_for_recipients(wrong, &envelope),
        Err(KeyError::NotFound)
    ));

    let mut tampered = encoded;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered = aegis_keymanager::RecipientEnvelope::decode(&tampered).unwrap();
    assert!(manager
        .unwrap_for_recipients(recipient.id, &tampered)
        .is_err());
}

#[test]
fn sealed_private_export_roundtrips_and_rejects_wrong_binding_or_tampering() {
    let mut source = manager_at(100);
    let metadata = source
        .create_aead_key(
            identity(),
            AeadAlgorithm::XChaCha20Poly1305,
            KeyValidity::unlimited(),
        )
        .unwrap();
    let protector = TestProtector;
    let binding = [0xAB; 32];
    let encoded = source
        .export_private(metadata.id, &protector, binding)
        .unwrap();

    let mut destination = manager_at(100);
    let imported = destination
        .import_private(&encoded, &protector, binding)
        .unwrap();
    assert_eq!(imported.id, metadata.id);
    let sealed = destination
        .encrypt(metadata.id, &context(), b"imported key")
        .unwrap();
    assert_eq!(
        &destination
            .decrypt(metadata.id, &context(), &sealed)
            .unwrap()[..],
        b"imported key"
    );

    assert!(destination
        .import_private(&encoded, &protector, [0xCD; 32])
        .is_err());
    let mut tampered = encoded.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(destination
        .import_private(&tampered, &protector, binding)
        .is_err());
    assert!(destination
        .import_private(&encoded[..encoded.len() - 1], &protector, binding)
        .is_err());
}

#[test]
fn public_export_only_contains_public_material_and_is_integrity_checked() {
    let mut manager = manager_at(100);
    let recipient = manager
        .create_recipient_key(identity(), KeyValidity::unlimited())
        .unwrap();
    let encoded = manager.export_public(recipient.id).unwrap();
    let export = KeyManager::<InMemoryKeyStore>::decode_public_export(&encoded).unwrap();
    assert_eq!(export.metadata.algorithm, KeyAlgorithm::RecipientHybrid);
    assert_eq!(export.fingerprint.as_bytes().len(), 32);

    let mut tampered = encoded;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(KeyManager::<InMemoryKeyStore>::decode_public_export(&tampered).is_err());
}
