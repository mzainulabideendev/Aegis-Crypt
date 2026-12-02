//! Secure key, identity, and OS-backed storage lifecycle.
//!
//! `aegis-keymanager` provides:
//!
//! - key generation for 256-bit AEAD keys and X25519 + ML-KEM-768 recipient
//!   key pairs;
//! - stable key identifiers, monotonic versions, validity windows, rotation,
//!   revocation, and compromise marking;
//! - password-based key wrapping with a recorded Argon2id profile;
//! - multi-recipient hybrid envelopes;
//! - public export and device-sealed private export;
//! - encrypted backups and fail-closed recovery;
//! - OS-native at-rest protection: Windows DPAPI, Apple Keychain, Linux/BSD
//!   Secret Service, and an Android Keystore bridge for the embedding app.
//!
//! # Storage rules
//!
//! The crate never writes a plaintext private key to an ordinary database or
//! file and provides **no** plaintext fallback. [`SealedFileStore`] stores only
//! records sealed by a [`platform::DeviceProtector`]. On a target where no
//! native protector exists, opening the store fails closed.
//! [`store::InMemoryKeyStore`] exists only for tests and ephemeral state and is
//! explicitly non-persistent.
//!
//! # Security status
//!
//! The hybrid X25519 + ML-KEM-768 combiner is an AegisCrypt-specific
//! composition. Its specification is in `specifications/KEY_MANAGEMENT.md`, but
//! it has **not** been independently reviewed or audited. Do not describe this
//! crate or the combiner as production-ready or audited.
//!
//! # Seal, not truth
//!
//! A device protector protects confidentiality at rest. It cannot prove that a
//! record is the latest one if an attacker can restore an older file. Stores
//! that need rollback resistance must provide it outside this crate.

#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod backup;
pub mod envelope;
pub mod error;
pub mod key;
pub mod manager;
pub mod platform;
pub mod store;
pub mod time;

mod record;

pub use backup::{BackupMode, KeyBackup};
pub use envelope::{
    PasswordEnvelope, PasswordKdfParams, RecipientEnvelope, RecipientPublicKey,
    HYBRID_KEM_CIPHERTEXT_LEN, MAX_RECIPIENTS,
};
pub use error::{KeyError, KeyStoreError};
pub use key::{
    fingerprint_for, IdentityId, KeyAlgorithm, KeyFingerprint, KeyId, KeyMetadata, KeyRecord,
    KeyStatus, KeyVersion, PublicKeyExport, AEAD_KEY_LEN, RECIPIENT_PRIVATE_KEY_LEN,
    RECIPIENT_PUBLIC_KEY_LEN,
};
pub use manager::KeyManager;
pub use platform::{
    native_protector, platform_description, AndroidKeystoreBridge, AndroidKeystoreProtector,
    DeviceProtector, ProtectionContext, ProtectionError, ProtectionPurpose, UnavailableProtector,
};
pub use store::{InMemoryKeyStore, KeyStore, SealedFileStore, SecureDeletion};
pub use time::{Clock, FixedClock, KeyValidity, SystemClock, Timestamp};
