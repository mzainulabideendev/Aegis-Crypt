//! Encrypted key backups and recovery.
//!
//! A backup encrypts a complete payload (for the key manager, every canonical
//! key record) under a fresh 32-byte data key, then wraps that data key either
//! with a password or for one or more hybrid recipients. The backup identifier
//! is authenticated into both the payload ciphertext and the key-wrap context.
//!
//! # Threat model
//!
//! - An attacker who obtains a backup without the password or a recipient
//!   private key learns only the backup identifier and its approximate size.
//! - A modified, truncated, or reordered backup fails authentication before
//!   any plaintext is returned.
//! - A password backup is only as strong as the password and the Argon2id
//!   parameters. Offline guessing is possible; see `docs/KEY_MANAGEMENT.md`.
//! - A recipient backup does not authenticate the backup author.
//! - Backups do not protect against an attacker who controls the live device
//!   and can read process memory or invoke the platform protector.
//!
//! Recovery never overwrites an existing key identifier. The caller must
//! resolve conflicts explicitly, which prevents a stale backup from silently
//! replacing a rotated or revoked key.

use aegis_core::FormatVersion;
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, NonceState},
    context::{AeadContext, AeadPurpose},
    random::random_array,
};
use zeroize::Zeroizing;

use crate::{
    envelope::{PasswordEnvelope, PasswordKdfParams, RecipientEnvelope, RecipientPublicKey},
    key::KeyId,
    KeyError,
};

const BACKUP_MAGIC: &[u8; 8] = b"AEGBAK1\0";
const BACKUP_VERSION: u8 = 1;
const MAX_BACKUP_LEN: usize = 80 * 1024 * 1024;
const BACKUP_PAYLOAD_METADATA: &[u8] = b"aegis/v1/keymanager/backup-payload";

/// How a backup data key is wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupMode {
    /// Password-derived key wrapping.
    Password,
    /// X25519 + ML-KEM-768 recipient wrapping.
    Recipient,
}

impl BackupMode {
    const fn tag(self) -> u8 {
        match self {
            Self::Password => 1,
            Self::Recipient => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, KeyError> {
        match tag {
            1 => Ok(Self::Password),
            2 => Ok(Self::Recipient),
            _ => Err(KeyError::CorruptBackup),
        }
    }
}

/// An authenticated encrypted backup container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBackup {
    bytes: Vec<u8>,
    mode: BackupMode,
    backup_id: KeyId,
}

impl KeyBackup {
    /// Encrypts `payload` under a fresh data key wrapped with a password.
    pub fn create_password(payload: &[u8], password: &[u8]) -> Result<Self, KeyError> {
        Self::create_password_with_params(payload, password, PasswordKdfParams::default())
    }

    /// Encrypts `payload` using explicit Argon2id parameters.
    pub fn create_password_with_params(
        payload: &[u8],
        password: &[u8],
        params: PasswordKdfParams,
    ) -> Result<Self, KeyError> {
        let (backup_id, data_key, ciphertext) = seal_payload(payload)?;
        let envelope = PasswordEnvelope::wrap_with_params(backup_id, &data_key, password, params)?;
        Ok(Self::assemble(
            BackupMode::Password,
            backup_id,
            envelope.encode(),
            ciphertext,
        ))
    }

    /// Encrypts `payload` under a fresh data key wrapped for every recipient.
    pub fn create_recipient(
        payload: &[u8],
        recipients: &[RecipientPublicKey],
    ) -> Result<Self, KeyError> {
        let (backup_id, data_key, ciphertext) = seal_payload(payload)?;
        let envelope = RecipientEnvelope::wrap(backup_id, &data_key, recipients)?;
        Ok(Self::assemble(
            BackupMode::Recipient,
            backup_id,
            envelope.encode(),
            ciphertext,
        ))
    }

    /// Parses and structurally validates a backup.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, KeyError> {
        if bytes.len() > MAX_BACKUP_LEN {
            return Err(KeyError::ResourceLimit);
        }
        let mut reader = Reader::new(&bytes);
        if reader.take(8)? != BACKUP_MAGIC || reader.u8()? != BACKUP_VERSION {
            return Err(KeyError::CorruptBackup);
        }
        let mode = BackupMode::from_tag(reader.u8()?)?;
        let backup_id = KeyId::from_bytes(reader.array16()?);
        let envelope = reader.length_prefixed(MAX_BACKUP_LEN)?;
        let _ciphertext = reader.length_prefixed(MAX_BACKUP_LEN)?;
        if !reader.is_empty() {
            return Err(KeyError::CorruptBackup);
        }
        match mode {
            BackupMode::Password => {
                let parsed = PasswordEnvelope::decode(envelope)?;
                if parsed.object_id() != backup_id {
                    return Err(KeyError::CorruptBackup);
                }
            }
            BackupMode::Recipient => {
                let parsed = RecipientEnvelope::decode(envelope)?;
                if parsed.object_id() != backup_id {
                    return Err(KeyError::CorruptBackup);
                }
            }
        }
        Ok(Self {
            bytes,
            mode,
            backup_id,
        })
    }

    /// Serialized container bytes. These are ciphertext, not secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Wrapping mode.
    #[must_use]
    pub const fn mode(&self) -> BackupMode {
        self.mode
    }

    /// Unique backup identifier, authenticated into the container.
    #[must_use]
    pub const fn backup_id(&self) -> KeyId {
        self.backup_id
    }

    /// Authenticates the password and decrypts the payload.
    pub fn open_password(&self, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if self.mode != BackupMode::Password {
            return Err(KeyError::RecoveryFailed);
        }
        let envelope_bytes = self.envelope_bytes()?;
        let envelope = PasswordEnvelope::decode(envelope_bytes)?;
        if envelope.object_id() != self.backup_id {
            return Err(KeyError::CorruptBackup);
        }
        let data_key = envelope.unwrap(password)?;
        self.open_with_data_key(&data_key)
    }

    /// Authenticates and decrypts the payload for one recipient.
    pub fn open_recipient(
        &self,
        recipient_id: &[u8; 16],
        mlkem_private: &[u8],
        x25519_private: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if self.mode != BackupMode::Recipient {
            return Err(KeyError::RecoveryFailed);
        }
        let envelope_bytes = self.envelope_bytes()?;
        let envelope = RecipientEnvelope::decode(envelope_bytes)?;
        if envelope.object_id() != self.backup_id {
            return Err(KeyError::CorruptBackup);
        }
        let data_key = envelope.unwrap(recipient_id, mlkem_private, x25519_private)?;
        self.open_with_data_key(&data_key)
    }

    fn open_with_data_key(&self, data_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let ciphertext = self.ciphertext()?;
        let key = AeadKey::restore(
            AeadAlgorithm::XChaCha20Poly1305,
            data_key,
            NonceState::from_counter(0).map_err(|_| KeyError::Internal)?,
        )
        .map_err(|_| KeyError::CryptoFailure)?;
        let context = AeadContext::new(
            FormatVersion::CURRENT,
            AeadPurpose::Data,
            *self.backup_id.as_bytes(),
            BACKUP_PAYLOAD_METADATA,
        )
        .map_err(|_| KeyError::Internal)?;
        if ciphertext.len() < 24 {
            return Err(KeyError::CorruptBackup);
        }
        let ciphertext = aegis_primitives::aead::ManagedCiphertext::from_parts(
            AeadAlgorithm::XChaCha20Poly1305,
            &ciphertext[..24],
            &ciphertext[24..],
        )
        .map_err(|_| KeyError::CorruptBackup)?;
        key.open(&context, &ciphertext)
            .map_err(|_| KeyError::AuthenticationFailed)
    }

    fn assemble(
        mode: BackupMode,
        backup_id: KeyId,
        envelope: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> Self {
        let mut bytes = Vec::with_capacity(8 + 1 + 1 + 16 + 8 + envelope.len() + ciphertext.len());
        bytes.extend_from_slice(BACKUP_MAGIC);
        bytes.push(BACKUP_VERSION);
        bytes.push(mode.tag());
        bytes.extend_from_slice(backup_id.as_bytes());
        write_bytes(&mut bytes, &envelope);
        write_bytes(&mut bytes, &ciphertext);
        Self {
            bytes,
            mode,
            backup_id,
        }
    }

    fn envelope_bytes(&self) -> Result<&[u8], KeyError> {
        let mut reader = Reader::new(&self.bytes);
        reader.take(8 + 1 + 1 + 16)?;
        reader.length_prefixed(MAX_BACKUP_LEN)
    }

    fn ciphertext(&self) -> Result<&[u8], KeyError> {
        let mut reader = Reader::new(&self.bytes);
        reader.take(8 + 1 + 1 + 16)?;
        reader.length_prefixed(MAX_BACKUP_LEN)?;
        reader.length_prefixed(MAX_BACKUP_LEN)
    }
}

type SealedPayload = (KeyId, Zeroizing<Vec<u8>>, Vec<u8>);

fn seal_payload(payload: &[u8]) -> Result<SealedPayload, KeyError> {
    let backup_id = KeyId::from_bytes(random_array().map_err(|_| KeyError::Randomness)?);
    let data_key = Zeroizing::new(
        random_array::<32>()
            .map_err(|_| KeyError::Randomness)?
            .to_vec(),
    );
    let mut key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &data_key[..],
        NonceState::from_counter(0).map_err(|_| KeyError::Internal)?,
    )
    .map_err(|_| KeyError::CryptoFailure)?;
    let context = AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        *backup_id.as_bytes(),
        BACKUP_PAYLOAD_METADATA,
    )
    .map_err(|_| KeyError::Internal)?;
    let sealed = key
        .seal(&context, payload)
        .map_err(|_| KeyError::CryptoFailure)?;
    let mut ciphertext = Vec::with_capacity(sealed.nonce().len() + sealed.ciphertext().len());
    ciphertext.extend_from_slice(sealed.nonce());
    ciphertext.extend_from_slice(sealed.ciphertext());
    Ok((backup_id, data_key, ciphertext))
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

    fn array16(&mut self) -> Result<[u8; 16], KeyError> {
        self.take(16)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)
    }

    fn u32(&mut self) -> Result<u32, KeyError> {
        let bytes = self
            .take(4)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)?;
        Ok(u32::from_be_bytes(bytes))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::PasswordKdfParams;
    use aegis_primitives::kem::{ml_kem_768_generate, x25519_generate};
    use rand_core::OsRng;

    #[test]
    fn password_backup_roundtrip_and_wrong_password() {
        let backup = KeyBackup::create_password_with_params(
            b"key material",
            b"passphrase",
            PasswordKdfParams::low_cost(),
        )
        .unwrap();
        assert_eq!(backup.mode(), BackupMode::Password);
        assert_eq!(
            &backup.open_password(b"passphrase").unwrap()[..],
            b"key material"
        );
        assert_eq!(
            backup.open_password(b"wrong").unwrap_err(),
            KeyError::AuthenticationFailed
        );
        let reparsed = KeyBackup::from_bytes(backup.as_bytes().to_vec()).unwrap();
        assert_eq!(reparsed.backup_id(), backup.backup_id());
        assert_eq!(
            &reparsed.open_password(b"passphrase").unwrap()[..],
            b"key material"
        );
    }

    #[test]
    fn recipient_backup_roundtrip() {
        let mlkem = ml_kem_768_generate(OsRng).unwrap();
        let x25519 = x25519_generate(OsRng);
        let recipient =
            RecipientPublicKey::from_bytes([8; 16], mlkem.public_key(), x25519.public_key())
                .unwrap();
        let backup = KeyBackup::create_recipient(b"backup", &[recipient]).unwrap();
        assert_eq!(backup.mode(), BackupMode::Recipient);
        assert_eq!(
            &backup
                .open_recipient(&[8; 16], mlkem.private_key(), x25519.private_key())
                .unwrap()[..],
            b"backup"
        );
        assert_eq!(
            backup
                .open_recipient(&[9; 16], mlkem.private_key(), x25519.private_key())
                .unwrap_err(),
            KeyError::WrongRecipient
        );
        assert_eq!(
            backup.open_password(b"anything").unwrap_err(),
            KeyError::RecoveryFailed
        );
    }

    #[test]
    fn corrupted_and_truncated_backups_fail_closed() {
        let backup = KeyBackup::create_password_with_params(
            b"payload",
            b"password",
            PasswordKdfParams::low_cost(),
        )
        .unwrap();
        let mut bytes = backup.as_bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let damaged = KeyBackup::from_bytes(bytes).unwrap();
        assert_eq!(
            damaged.open_password(b"password").unwrap_err(),
            KeyError::AuthenticationFailed
        );
        let truncated = &backup.as_bytes()[..20];
        assert_eq!(
            KeyBackup::from_bytes(truncated.to_vec()).unwrap_err(),
            KeyError::CorruptBackup
        );
        let mut trailing = backup.as_bytes().to_vec();
        trailing.push(0);
        assert_eq!(
            KeyBackup::from_bytes(trailing).unwrap_err(),
            KeyError::CorruptBackup
        );
    }
}
