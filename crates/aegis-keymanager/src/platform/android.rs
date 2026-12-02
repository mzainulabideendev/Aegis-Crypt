//! Android Keystore integration contract.
//!
//! Android Keystore exposes keys through Java/Kotlin APIs and requires the
//! embedding application's `Context`/`JavaVM`. A portable Rust library cannot
//! obtain those safely on its own. The recommended design is:
//!
//! 1. The Android app creates a non-exportable AES-GCM key in Android Keystore
//!    with a stable alias.
//! 2. It supplies an [`AndroidKeystoreBridge`] that performs the JNI calls and
//!    returns only authenticated ciphertext.
//! 3. [`AndroidKeystoreProtector`] binds the key-manager record context into the
//!    bridge call and fails closed when the bridge is unavailable.
//!
//! The core never substitutes a plaintext or software-only store on Android.
//! Deleting a Keystore key is the only reliable way to make wrapped data
//! unrecoverable; Android does not provide a general secure-erase primitive for
//! flash storage.

use zeroize::Zeroizing;

use super::{DeviceProtector, ProtectionContext, ProtectionError};
use crate::KeyStoreError;

/// Host-provided bridge to Android Keystore.
pub trait AndroidKeystoreBridge: Send + Sync {
    /// Encrypts and authenticates plaintext using a non-exportable Keystore key.
    fn seal(
        &self,
        alias: &str,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtectionError>;

    /// Authenticates and decrypts a Keystore ciphertext.
    fn unseal(
        &self,
        alias: &str,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectionError>;

    /// Permanently deletes the Keystore key.
    fn destroy(&self, alias: &str) -> Result<(), ProtectionError>;
}

/// Adapter from an Android Keystore bridge to the portable protector contract.
pub struct AndroidKeystoreProtector<B> {
    alias: String,
    bridge: B,
}

impl<B: AndroidKeystoreBridge> AndroidKeystoreProtector<B> {
    /// Creates a protector for a Keystore key alias.
    pub fn new(alias: impl Into<String>, bridge: B) -> Result<Self, KeyStoreError> {
        let alias = alias.into();
        if alias.is_empty() || alias.len() > 128 {
            return Err(KeyStoreError::BackendFailure);
        }
        Ok(Self { alias, bridge })
    }
}

impl<B: AndroidKeystoreBridge> DeviceProtector for AndroidKeystoreProtector<B> {
    fn name(&self) -> &'static str {
        "Android Keystore"
    }

    fn seal(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        self.bridge
            .seal(&self.alias, context, plaintext)
            .map_err(|error| match error {
                ProtectionError::Unavailable => KeyStoreError::PlatformUnavailable,
                ProtectionError::Failed => KeyStoreError::BackendFailure,
            })
    }

    fn unseal(
        &self,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        self.bridge
            .unseal(&self.alias, context, sealed)
            .map_err(|error| match error {
                ProtectionError::Unavailable => KeyStoreError::PlatformUnavailable,
                ProtectionError::Failed => KeyStoreError::Corrupt,
            })
    }

    fn destroy(&self, _context: &ProtectionContext, _sealed: &[u8]) -> Result<(), KeyStoreError> {
        self.bridge
            .destroy(&self.alias)
            .map_err(|_| KeyStoreError::SecureDeletionFailed)
    }

    fn destroys_provider_copy(&self) -> bool {
        true
    }
}

/// A bridge that always fails closed; useful before host initialization.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableAndroidKeystore;

impl AndroidKeystoreBridge for UnavailableAndroidKeystore {
    fn seal(
        &self,
        _alias: &str,
        _context: &ProtectionContext,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtectionError> {
        Err(ProtectionError::Unavailable)
    }

    fn unseal(
        &self,
        _alias: &str,
        _context: &ProtectionContext,
        _sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectionError> {
        Err(ProtectionError::Unavailable)
    }

    fn destroy(&self, _alias: &str) -> Result<(), ProtectionError> {
        Err(ProtectionError::Unavailable)
    }
}
