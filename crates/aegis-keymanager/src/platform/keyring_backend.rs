//! Apple Keychain and Linux/BSD Secret Service provider.
//!
//! The `keyring` crate maps the binary secret to a native generic-password item
//! on macOS/iOS or a Secret Service item on Linux/BSD. The sealed value written
//! to the key-manager index is only a random handle; private key material lives
//! inside the OS store.
//!
//! Requesting an item from a service that is not running fails closed. The mock
//! keyring backend is never selected: this module is only compiled for targets
//! with a native backend feature enabled.

use aegis_primitives::random::fill_random;
use keyring::Entry;
use zeroize::Zeroizing;

use super::{DeviceProtector, ProtectionContext};
use crate::KeyStoreError;

const KEYRING_PREFIX: &[u8; 8] = b"KEYRNG1\0";
const SERVICE: &str = "com.aegiscrypt.keymanager";

/// Apple Keychain or Linux Secret Service protector.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyringProtector;

impl KeyringProtector {
    /// Creates a protector.
    #[must_use]
    pub const fn new() -> Result<Self, KeyStoreError> {
        Ok(Self)
    }
}

impl DeviceProtector for KeyringProtector {
    fn name(&self) -> &'static str {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            "Apple Keychain"
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        {
            "Secret Service"
        }
    }

    fn seal(
        &self,
        _context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        let mut handle = [0u8; 16];
        fill_random(&mut handle).map_err(|_| KeyStoreError::BackendFailure)?;
        let account = hex::encode(handle);
        let entry = Entry::new(SERVICE, &account).map_err(|_| KeyStoreError::BackendFailure)?;
        entry
            .set_secret(plaintext)
            .map_err(|_| KeyStoreError::BackendFailure)?;
        let mut sealed = Vec::with_capacity(KEYRING_PREFIX.len() + handle.len());
        sealed.extend_from_slice(KEYRING_PREFIX);
        sealed.extend_from_slice(&handle);
        Ok(sealed)
    }

    fn unseal(
        &self,
        _context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        if sealed.len() != KEYRING_PREFIX.len() + 16
            || &sealed[..KEYRING_PREFIX.len()] != KEYRING_PREFIX
        {
            return Err(KeyStoreError::Corrupt);
        }
        let account = hex::encode(&sealed[KEYRING_PREFIX.len()..]);
        let entry = Entry::new(SERVICE, &account).map_err(|_| KeyStoreError::BackendFailure)?;
        let secret = entry.get_secret().map_err(|_| KeyStoreError::Corrupt)?;
        Ok(Zeroizing::new(secret))
    }

    fn destroy(&self, _context: &ProtectionContext, sealed: &[u8]) -> Result<(), KeyStoreError> {
        if sealed.len() != KEYRING_PREFIX.len() + 16
            || &sealed[..KEYRING_PREFIX.len()] != KEYRING_PREFIX
        {
            return Err(KeyStoreError::Corrupt);
        }
        let account = hex::encode(&sealed[KEYRING_PREFIX.len()..]);
        let entry = Entry::new(SERVICE, &account).map_err(|_| KeyStoreError::BackendFailure)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(KeyStoreError::SecureDeletionFailed),
        }
    }

    fn destroys_provider_copy(&self) -> bool {
        true
    }
}
