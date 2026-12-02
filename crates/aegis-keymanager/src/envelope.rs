//! Password and multi-recipient key envelopes.
//!
//! An envelope wraps exactly one 32-byte data key. The wrapped key is
//! authenticated together with the envelope identifier and recipient
//! identifier, so an entry cannot be moved between envelopes or recipients.
//!
//! # Password envelopes
//!
//! A 32-byte key-encryption key is derived with Argon2id (RFC 9106) from the
//! password and a random 16-byte salt. The salt and the validated KDF
//! parameters are stored with the envelope so recovery does not depend on
//! build-time defaults. Parameters read from an envelope are bounded before
//! use, which prevents an attacker-supplied envelope from requesting an
//! unbounded amount of memory or CPU.
//!
//! # Recipient envelopes
//!
//! Every recipient entry performs the AegisCrypt v1 X25519 + ML-KEM-768 hybrid
//! encapsulation (see `specifications/KEY_MANAGEMENT.md`). The hybrid shared
//! secret wraps the data key with XChaCha20-Poly1305 under a per-recipient
//! context. The composition is documented but has **not** been independently
//! reviewed; it must not be described as audited.
//!
//! Envelopes provide confidentiality and integrity, not sender authenticity.
//! A recipient learns that whoever created the entry knew their public key; it
//! does not prove the creator's identity.

use aegis_core::FormatVersion;
use aegis_kdf::{Argon2Error, Argon2Hasher};
use aegis_kem::{HybridKem, KemError};
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, NonceState},
    hash::{hash, HashAlgorithm},
    kem::{
        ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PRIVATE_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN,
        X25519_KEY_LEN,
    },
    keywrap::{unwrap_key, wrap_key, KeyWrapContext, WrappedKey},
    random::random_array,
};
use rand_core::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    key::{KeyFingerprint, KeyId, PublicKeyExport},
    KeyError,
};

const PASSWORD_MAGIC: &[u8; 8] = b"AEGPWD1\0";
const RECIPIENT_MAGIC: &[u8; 8] = b"AEGRCP1\0";
const ENVELOPE_VERSION: u8 = 1;
const MAX_ENVELOPE_LEN: usize = 4 * 1024 * 1024;
/// Maximum number of recipients accepted in one envelope.
pub const MAX_RECIPIENTS: usize = 256;
/// Length of the fixed hybrid KEM ciphertext.
pub const HYBRID_KEM_CIPHERTEXT_LEN: usize = ML_KEM_768_CIPHERTEXT_LEN + X25519_KEY_LEN;

const PASSWORD_WRAP_METADATA: &[u8] = b"aegis/v1/keymanager/password-key-wrap";
const RECIPIENT_WRAP_METADATA: &[u8] = b"aegis/v1/keymanager/recipient-key-wrap";
const RECIPIENT_KEM_LABEL: &[u8] = b"aegis/v1/keymanager/recipient-envelope";

/// Validated Argon2id parameters stored with a password envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordKdfParams {
    memory_kib: u32,
    time_cost: u32,
    lanes: u32,
}

impl Default for PasswordKdfParams {
    fn default() -> Self {
        Self {
            memory_kib: aegis_kdf::argon2::ARGON2ID_DEFAULT_MEM_KIB,
            time_cost: aegis_kdf::argon2::ARGON2ID_DEFAULT_TIME,
            lanes: aegis_kdf::argon2::ARGON2ID_DEFAULT_LANES,
        }
    }
}

impl PasswordKdfParams {
    /// Creates a custom profile, rejecting values outside the reviewed bounds.
    pub fn new(memory_kib: u32, time_cost: u32, lanes: u32) -> Result<Self, KeyError> {
        Argon2Hasher::with_params(time_cost, memory_kib, lanes, 32)
            .map_err(|_| KeyError::InvalidParameter)?;
        Ok(Self {
            memory_kib,
            time_cost,
            lanes,
        })
    }

    /// A deliberately cheap profile for tests and constrained devices.
    ///
    /// It stays inside the reviewed Argon2id bounds but provides much less
    /// resistance to offline guessing. Do not use it for real passwords.
    pub fn low_cost() -> Self {
        Self {
            memory_kib: aegis_kdf::argon2::ARGON2ID_MIN_MEM_KIB,
            time_cost: 1,
            lanes: 1,
        }
    }

    /// Memory cost in KiB.
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// Pass count.
    #[must_use]
    pub const fn time_cost(self) -> u32 {
        self.time_cost
    }

    /// Parallelism.
    #[must_use]
    pub const fn lanes(self) -> u32 {
        self.lanes
    }

    fn hasher(self) -> Result<Argon2Hasher, KeyError> {
        Argon2Hasher::with_params(self.time_cost, self.memory_kib, self.lanes, 32)
            .map_err(|_| KeyError::InvalidParameter)
    }
}

/// A 32-byte data key wrapped under an Argon2id-derived key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordEnvelope {
    object_id: KeyId,
    params: PasswordKdfParams,
    salt: [u8; 16],
    wrapped: WrappedKey,
}

impl PasswordEnvelope {
    /// Wraps `data_key` for a password using the default Argon2id profile.
    pub fn wrap(object_id: KeyId, data_key: &[u8], password: &[u8]) -> Result<Self, KeyError> {
        Self::wrap_with_params(object_id, data_key, password, PasswordKdfParams::default())
    }

    /// Wraps `data_key` using explicit, validated Argon2id parameters.
    pub fn wrap_with_params(
        object_id: KeyId,
        data_key: &[u8],
        password: &[u8],
        params: PasswordKdfParams,
    ) -> Result<Self, KeyError> {
        validate_data_key(data_key)?;
        let salt: [u8; 16] = random_array().map_err(|_| KeyError::Randomness)?;
        let mut kek = derive_kek(params, password, &salt)?;
        let mut wrapping_key =
            AeadKey::restore(AeadAlgorithm::XChaCha20Poly1305, &kek[..], zero_state()?)
                .map_err(|_| KeyError::CryptoFailure)?;
        let context = KeyWrapContext::new(
            FormatVersion::CURRENT,
            *object_id.as_bytes(),
            PASSWORD_WRAP_METADATA,
        )
        .map_err(|_| KeyError::Internal)?;
        let wrapped =
            wrap_key(&mut wrapping_key, &context, data_key).map_err(|_| KeyError::CryptoFailure)?;
        kek.zeroize();
        Ok(Self {
            object_id,
            params,
            salt,
            wrapped,
        })
    }

    /// Identifier this envelope is bound to.
    #[must_use]
    pub const fn object_id(&self) -> KeyId {
        self.object_id
    }

    /// KDF parameters recorded in the envelope.
    #[must_use]
    pub const fn params(&self) -> PasswordKdfParams {
        self.params
    }

    /// Authenticates the password and returns the wrapped data key.
    pub fn unwrap(&self, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let mut kek = derive_kek(self.params, password, &self.salt)?;
        let wrapping_key =
            AeadKey::restore(AeadAlgorithm::XChaCha20Poly1305, &kek[..], zero_state()?)
                .map_err(|_| KeyError::CryptoFailure)?;
        let context = KeyWrapContext::new(
            FormatVersion::CURRENT,
            *self.object_id.as_bytes(),
            PASSWORD_WRAP_METADATA,
        )
        .map_err(|_| KeyError::Internal)?;
        let opened = unwrap_key(&wrapping_key, &context, &self.wrapped)
            .map_err(|_| KeyError::AuthenticationFailed)?;
        kek.zeroize();
        Ok(opened)
    }

    /// Canonical encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.wrapped.ciphertext().len());
        out.extend_from_slice(PASSWORD_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(self.object_id.as_bytes());
        out.extend_from_slice(&self.params.memory_kib.to_be_bytes());
        out.extend_from_slice(&self.params.time_cost.to_be_bytes());
        out.extend_from_slice(&self.params.lanes.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.push(aead_tag(self.wrapped.algorithm()));
        write_bytes(&mut out, self.wrapped.nonce());
        write_bytes(&mut out, self.wrapped.ciphertext());
        out
    }

    /// Decodes and structurally validates a canonical envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err(KeyError::ResourceLimit);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != PASSWORD_MAGIC || reader.u8()? != ENVELOPE_VERSION {
            return Err(KeyError::CorruptBackup);
        }
        let object_id = KeyId::from_bytes(reader.array16()?);
        let memory_kib = reader.u32()?;
        let time_cost = reader.u32()?;
        let lanes = reader.u32()?;
        let params = PasswordKdfParams::new(memory_kib, time_cost, lanes)
            .map_err(|_| KeyError::CorruptBackup)?;
        let salt = reader.array16()?;
        let algorithm = aead_from_tag(reader.u8()?).ok_or(KeyError::CorruptBackup)?;
        let nonce = reader.length_prefixed(64)?;
        let ciphertext = reader.length_prefixed(MAX_ENVELOPE_LEN)?;
        if !reader.is_empty() {
            return Err(KeyError::CorruptBackup);
        }
        let wrapped = WrappedKey::from_parts(algorithm, nonce, ciphertext)
            .map_err(|_| KeyError::CorruptBackup)?;
        Ok(Self {
            object_id,
            params,
            salt,
            wrapped,
        })
    }
}

/// Public half of a hybrid recipient key.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientPublicKey {
    /// Stable application-defined recipient identifier.
    pub id: [u8; 16],
    /// ML-KEM-768 public key.
    pub mlkem: [u8; ML_KEM_768_PUBLIC_KEY_LEN],
    /// X25519 public key.
    pub x25519: [u8; X25519_KEY_LEN],
}

impl core::fmt::Debug for RecipientPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecipientPublicKey")
            .field("id", &hex::encode(self.id))
            .field("mlkem_len", &self.mlkem.len())
            .field("x25519", &hex::encode(self.x25519))
            .finish()
    }
}

impl RecipientPublicKey {
    /// Constructs a recipient from exact-length public bytes.
    pub fn from_bytes(id: [u8; 16], mlkem: &[u8], x25519: &[u8]) -> Result<Self, KeyError> {
        let mlkem: [u8; ML_KEM_768_PUBLIC_KEY_LEN] =
            mlkem.try_into().map_err(|_| KeyError::InvalidKeyLength {
                expected: ML_KEM_768_PUBLIC_KEY_LEN,
                actual: mlkem.len(),
            })?;
        let x25519: [u8; X25519_KEY_LEN] =
            x25519.try_into().map_err(|_| KeyError::InvalidKeyLength {
                expected: X25519_KEY_LEN,
                actual: x25519.len(),
            })?;
        Ok(Self { id, mlkem, x25519 })
    }

    /// Validates and converts a public export produced by the key manager.
    pub fn from_export(export: &PublicKeyExport) -> Result<Self, KeyError> {
        if export.metadata.algorithm != crate::key::KeyAlgorithm::RecipientHybrid {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        let expected = crate::key::fingerprint_for(
            crate::key::KeyAlgorithm::RecipientHybrid,
            &export.public_key,
        );
        if !fingerprints_equal(&expected, &export.fingerprint) {
            return Err(KeyError::InvalidKeyMaterial);
        }
        if export.public_key.len() != ML_KEM_768_PUBLIC_KEY_LEN + X25519_KEY_LEN {
            return Err(KeyError::InvalidKeyMaterial);
        }
        let (mlkem, x25519) = export.public_key.split_at(ML_KEM_768_PUBLIC_KEY_LEN);
        Self::from_bytes(*export.metadata.id.as_bytes(), mlkem, x25519)
    }

    /// Canonical recipient fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> KeyFingerprint {
        let mut public = Vec::with_capacity(self.mlkem.len() + self.x25519.len());
        public.extend_from_slice(&self.mlkem);
        public.extend_from_slice(&self.x25519);
        crate::key::fingerprint_for(crate::key::KeyAlgorithm::RecipientHybrid, &public)
    }
}

/// One recipient entry in a multi-recipient envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientEntry {
    /// Recipient identifier.
    pub recipient_id: [u8; 16],
    /// Hybrid KEM ciphertext.
    pub kem_ciphertext: Vec<u8>,
    /// Wrapped data key.
    pub wrapped: WrappedKey,
}

/// A data key wrapped for several hybrid recipients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientEnvelope {
    object_id: KeyId,
    entries: Vec<RecipientEntry>,
}

impl RecipientEnvelope {
    /// Wraps `data_key` for every recipient.
    ///
    /// Duplicate recipient identifiers and an empty recipient list are
    /// rejected. The operation is all-or-nothing.
    pub fn wrap(
        object_id: KeyId,
        data_key: &[u8],
        recipients: &[RecipientPublicKey],
    ) -> Result<Self, KeyError> {
        validate_data_key(data_key)?;
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
            return Err(KeyError::ResourceLimit);
        }
        for (index, recipient) in recipients.iter().enumerate() {
            if recipients[..index]
                .iter()
                .any(|other| other.id == recipient.id)
            {
                return Err(KeyError::DuplicateRecipient);
            }
        }
        let mut entries = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            entries.push(wrap_one(object_id, data_key, recipient)?);
        }
        Ok(Self { object_id, entries })
    }

    /// Identifier this envelope is bound to.
    #[must_use]
    pub const fn object_id(&self) -> KeyId {
        self.object_id
    }

    /// Recipient entries.
    #[must_use]
    pub fn entries(&self) -> &[RecipientEntry] {
        &self.entries
    }

    /// Returns the wrapped data key for one recipient.
    pub fn unwrap(
        &self,
        recipient_id: &[u8; 16],
        mlkem_private: &[u8],
        x25519_private: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.recipient_id == recipient_id)
            .ok_or(KeyError::WrongRecipient)?;
        let mlkem_private: &[u8; ML_KEM_768_PRIVATE_KEY_LEN] =
            mlkem_private
                .try_into()
                .map_err(|_| KeyError::InvalidKeyLength {
                    expected: ML_KEM_768_PRIVATE_KEY_LEN,
                    actual: mlkem_private.len(),
                })?;
        let x25519_private: &[u8; X25519_KEY_LEN] =
            x25519_private
                .try_into()
                .map_err(|_| KeyError::InvalidKeyLength {
                    expected: X25519_KEY_LEN,
                    actual: x25519_private.len(),
                })?;
        let context = kem_context(self.object_id, &entry.recipient_id);
        let shared = HybridKem::decapsulate(
            mlkem_private,
            x25519_private,
            &entry.kem_ciphertext,
            &context,
        )
        .map_err(|_| KeyError::AuthenticationFailed)?;
        let wrapping_key =
            AeadKey::restore(AeadAlgorithm::XChaCha20Poly1305, &shared, zero_state()?)
                .map_err(|_| KeyError::CryptoFailure)?;
        let metadata = recipient_metadata(&entry.recipient_id);
        let wrap_context = KeyWrapContext::new(
            FormatVersion::CURRENT,
            *self.object_id.as_bytes(),
            &metadata,
        )
        .map_err(|_| KeyError::Internal)?;
        unwrap_key(&wrapping_key, &wrap_context, &entry.wrapped)
            .map_err(|_| KeyError::AuthenticationFailed)
    }

    /// Canonical encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(RECIPIENT_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(self.object_id.as_bytes());
        let count = u16::try_from(self.entries.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.recipient_id);
            write_bytes(&mut out, &entry.kem_ciphertext);
            out.push(aead_tag(entry.wrapped.algorithm()));
            write_bytes(&mut out, entry.wrapped.nonce());
            write_bytes(&mut out, entry.wrapped.ciphertext());
        }
        out
    }

    /// Decodes and structurally validates a canonical envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err(KeyError::ResourceLimit);
        }
        let mut reader = Reader::new(bytes);
        if reader.take(8)? != RECIPIENT_MAGIC || reader.u8()? != ENVELOPE_VERSION {
            return Err(KeyError::CorruptBackup);
        }
        let object_id = KeyId::from_bytes(reader.array16()?);
        let count = reader.u16()? as usize;
        if count == 0 || count > MAX_RECIPIENTS {
            return Err(KeyError::CorruptBackup);
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let recipient_id = reader.array16()?;
            if entries
                .iter()
                .any(|entry: &RecipientEntry| entry.recipient_id == recipient_id)
            {
                return Err(KeyError::DuplicateRecipient);
            }
            let kem_ciphertext = reader.length_prefixed(HYBRID_KEM_CIPHERTEXT_LEN)?.to_vec();
            if kem_ciphertext.len() != HYBRID_KEM_CIPHERTEXT_LEN {
                return Err(KeyError::CorruptBackup);
            }
            let algorithm = aead_from_tag(reader.u8()?).ok_or(KeyError::CorruptBackup)?;
            let nonce = reader.length_prefixed(64)?;
            let ciphertext = reader.length_prefixed(MAX_ENVELOPE_LEN)?;
            let wrapped = WrappedKey::from_parts(algorithm, nonce, ciphertext)
                .map_err(|_| KeyError::CorruptBackup)?;
            entries.push(RecipientEntry {
                recipient_id,
                kem_ciphertext,
                wrapped,
            });
        }
        if !reader.is_empty() {
            return Err(KeyError::CorruptBackup);
        }
        Ok(Self { object_id, entries })
    }
}

fn wrap_one(
    object_id: KeyId,
    data_key: &[u8],
    recipient: &RecipientPublicKey,
) -> Result<RecipientEntry, KeyError> {
    let context = kem_context(object_id, &recipient.id);
    let encapsulated = HybridKem::encapsulate(&recipient.mlkem, &recipient.x25519, &context, OsRng)
        .map_err(map_kem_error)?;
    let mut wrapping_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        encapsulated.shared_secret(),
        zero_state()?,
    )
    .map_err(|_| KeyError::CryptoFailure)?;
    let metadata = recipient_metadata(&recipient.id);
    let wrap_context =
        KeyWrapContext::new(FormatVersion::CURRENT, *object_id.as_bytes(), &metadata)
            .map_err(|_| KeyError::Internal)?;
    let wrapped = wrap_key(&mut wrapping_key, &wrap_context, data_key)
        .map_err(|_| KeyError::CryptoFailure)?;
    Ok(RecipientEntry {
        recipient_id: recipient.id,
        kem_ciphertext: encapsulated.ciphertext().to_vec(),
        wrapped,
    })
}

fn derive_kek(
    params: PasswordKdfParams,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    if password.is_empty() {
        return Err(KeyError::InvalidParameter);
    }
    params
        .hasher()?
        .derive(password, salt)
        .map_err(map_argon2_error)
}

fn map_argon2_error(error: Argon2Error) -> KeyError {
    match error {
        Argon2Error::RandomnessFailed => KeyError::Randomness,
        Argon2Error::BackendError => KeyError::CryptoFailure,
        _ => KeyError::InvalidParameter,
    }
}

fn map_kem_error(error: KemError) -> KeyError {
    match error {
        KemError::InvalidKey | KemError::EncapsulationFailed => KeyError::InvalidKeyMaterial,
        KemError::DecapsulationFailed => KeyError::AuthenticationFailed,
        KemError::InvalidContext => KeyError::Internal,
        _ => KeyError::CryptoFailure,
    }
}

fn kem_context(object_id: KeyId, recipient_id: &[u8; 16]) -> Vec<u8> {
    let label_hash = hash(HashAlgorithm::Sha256, RECIPIENT_KEM_LABEL);
    let mut context = Vec::with_capacity(32 + 16 + 16);
    context.extend_from_slice(&label_hash[..32]);
    context.extend_from_slice(object_id.as_bytes());
    context.extend_from_slice(recipient_id);
    context
}

fn recipient_metadata(recipient_id: &[u8; 16]) -> Vec<u8> {
    let mut metadata = Vec::with_capacity(RECIPIENT_WRAP_METADATA.len() + 16);
    metadata.extend_from_slice(RECIPIENT_WRAP_METADATA);
    metadata.extend_from_slice(recipient_id);
    metadata
}

fn validate_data_key(data_key: &[u8]) -> Result<(), KeyError> {
    if data_key.len() != 32 {
        return Err(KeyError::InvalidKeyLength {
            expected: 32,
            actual: data_key.len(),
        });
    }
    Ok(())
}

fn zero_state() -> Result<NonceState, KeyError> {
    NonceState::from_counter(0).map_err(|_| KeyError::Internal)
}

fn fingerprints_equal(left: &KeyFingerprint, right: &KeyFingerprint) -> bool {
    left.as_bytes() == right.as_bytes()
}

fn aead_tag(algorithm: AeadAlgorithm) -> u8 {
    match algorithm {
        AeadAlgorithm::Aes256Gcm => 1,
        AeadAlgorithm::XChaCha20Poly1305 => 2,
        _ => 0,
    }
}

fn aead_from_tag(tag: u8) -> Option<AeadAlgorithm> {
    match tag {
        1 => Some(AeadAlgorithm::Aes256Gcm),
        2 => Some(AeadAlgorithm::XChaCha20Poly1305),
        _ => None,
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

    fn u16(&mut self) -> Result<u16, KeyError> {
        let bytes = self
            .take(2)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, KeyError> {
        let bytes = self
            .take(4)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn array16(&mut self) -> Result<[u8; 16], KeyError> {
        self.take(16)?
            .try_into()
            .map_err(|_| KeyError::CorruptBackup)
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
    use aegis_primitives::kem::{ml_kem_768_generate, x25519_generate};

    fn password_params() -> PasswordKdfParams {
        PasswordKdfParams::low_cost()
    }

    fn recipient(
        id: [u8; 16],
    ) -> (
        RecipientPublicKey,
        [u8; ML_KEM_768_PRIVATE_KEY_LEN],
        [u8; X25519_KEY_LEN],
    ) {
        let mlkem = ml_kem_768_generate(OsRng).unwrap();
        let x25519 = x25519_generate(OsRng);
        (
            RecipientPublicKey::from_bytes(id, mlkem.public_key(), x25519.public_key()).unwrap(),
            *mlkem.private_key(),
            *x25519.private_key(),
        )
    }

    #[test]
    fn password_envelope_roundtrip_and_wrong_password_fails() {
        let id = KeyId::from_bytes([1; 16]);
        let envelope =
            PasswordEnvelope::wrap_with_params(id, &[7; 32], b"correct horse", password_params())
                .unwrap();
        assert_eq!(&envelope.unwrap(b"correct horse").unwrap()[..], &[7; 32]);
        assert_eq!(
            envelope.unwrap(b"wrong horse").unwrap_err(),
            KeyError::AuthenticationFailed
        );
        let encoded = envelope.encode();
        let decoded = PasswordEnvelope::decode(&encoded).unwrap();
        assert_eq!(decoded, envelope);
        assert_eq!(&decoded.unwrap(b"correct horse").unwrap()[..], &[7; 32]);
    }

    #[test]
    fn password_envelope_binds_identifier_and_rejects_corruption() {
        let envelope = PasswordEnvelope::wrap_with_params(
            KeyId::from_bytes([1; 16]),
            &[7; 32],
            b"password",
            password_params(),
        )
        .unwrap();
        let mut encoded = envelope.encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let damaged = PasswordEnvelope::decode(&encoded).unwrap();
        assert_eq!(
            damaged.unwrap(b"password").unwrap_err(),
            KeyError::AuthenticationFailed
        );
        assert_eq!(
            PasswordEnvelope::decode(&encoded[..8]).unwrap_err(),
            KeyError::CorruptBackup
        );
    }

    #[test]
    fn recipient_envelope_fans_out_and_binds_recipient() {
        let id = KeyId::from_bytes([9; 16]);
        let (first, first_mlkem, first_x25519) = recipient([3; 16]);
        let (second, second_mlkem, second_x25519) = recipient([4; 16]);
        let envelope =
            RecipientEnvelope::wrap(id, &[4; 32], &[first.clone(), second.clone()]).unwrap();
        assert_eq!(envelope.entries().len(), 2);
        assert_eq!(
            &envelope
                .unwrap(&first.id, &first_mlkem, &first_x25519)
                .unwrap()[..],
            &[4; 32]
        );
        assert_eq!(
            &envelope
                .unwrap(&second.id, &second_mlkem, &second_x25519)
                .unwrap()[..],
            &[4; 32]
        );
        assert_eq!(
            envelope
                .unwrap(&second.id, &first_mlkem, &first_x25519)
                .unwrap_err(),
            KeyError::AuthenticationFailed
        );
        assert_eq!(
            envelope
                .unwrap(&[0; 16], &first_mlkem, &first_x25519)
                .unwrap_err(),
            KeyError::WrongRecipient
        );
        let decoded = RecipientEnvelope::decode(&envelope.encode()).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn recipient_envelope_rejects_duplicates_and_empty_lists() {
        let (first, _, _) = recipient([3; 16]);
        assert_eq!(
            RecipientEnvelope::wrap(KeyId::from_bytes([1; 16]), &[1; 32], &[]).unwrap_err(),
            KeyError::ResourceLimit
        );
        assert_eq!(
            RecipientEnvelope::wrap(
                KeyId::from_bytes([1; 16]),
                &[1; 32],
                &[first.clone(), first]
            )
            .unwrap_err(),
            KeyError::DuplicateRecipient
        );
    }

    #[test]
    fn recipient_envelope_rejects_corrupt_ciphertext_and_trailing_data() {
        let id = KeyId::from_bytes([2; 16]);
        let (recipient, private, x25519) = recipient([3; 16]);
        let envelope = RecipientEnvelope::wrap(id, &[4; 32], &[recipient]).unwrap();
        let mut encoded = envelope.encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let damaged = RecipientEnvelope::decode(&encoded).unwrap();
        assert_eq!(
            damaged.unwrap(&envelope.entries()[0].recipient_id, &private, &x25519),
            Err(KeyError::AuthenticationFailed)
        );
        encoded.push(0);
        assert_eq!(
            RecipientEnvelope::decode(&encoded).unwrap_err(),
            KeyError::CorruptBackup
        );
    }

    #[test]
    fn decode_rejects_out_of_bounds_kdf_parameters() {
        let envelope = PasswordEnvelope::wrap_with_params(
            KeyId::from_bytes([1; 16]),
            &[1; 32],
            b"password",
            password_params(),
        )
        .unwrap();
        let mut encoded = envelope.encode();
        // memory_kib starts at offset 8 + 1 + 16.
        encoded[25..29].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            PasswordEnvelope::decode(&encoded).unwrap_err(),
            KeyError::CorruptBackup
        );
    }
}
