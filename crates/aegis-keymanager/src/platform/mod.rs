//! Device-specific protection providers for sealed key records.
//!
//! The key manager never writes plaintext private keys to an ordinary database
//! or file. It stores only a [`ProtectionContext`]-bound sealed record produced
//! by one of these providers.
//!
//! | Platform | Provider | At-rest binding |
//! |---|---|---|
//! | Windows | DPAPI (`CryptProtectData`, current user) | Windows user profile and machine |
//! | macOS / iOS | Keychain generic-password item | Keychain access control |
//! | Linux / BSD | Secret Service over D-Bus | Login keyring / Secret Service collection |
//! | Android | Host-provided Keystore bridge | Android Keystore key |
//!
//! Android Keystore is a Java/Kotlin API and requires the embedding app's JNI
//! context. The Rust core therefore exposes [`android::AndroidKeystoreBridge`]
//! rather than silently falling back to a software-only store. An Android host
//! that has not installed a bridge gets [`ProtectionError::PlatformUnavailable`]
//! and must fail closed.
//!
//! Sealing protects confidentiality at rest. It does **not** prevent rollback by
//! an attacker who can restore an older sealed record; stores must use
//! rollback-resistant media or a monotonic counter if that threat applies.

use core::fmt;

use zeroize::Zeroizing;

use crate::{key::KeyId, KeyStoreError};

/// Why a record is being protected. Purposes are domain-separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionPurpose {
    /// A complete key record.
    KeyRecord,
    /// A key backup payload.
    Backup,
    /// A private-key export.
    PrivateKeyExport,
}

impl ProtectionPurpose {
    /// Stable domain-separation string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyRecord => "aegis/v1/protect/key-record",
            Self::Backup => "aegis/v1/protect/backup",
            Self::PrivateKeyExport => "aegis/v1/protect/private-key-export",
        }
    }
}

/// Context bound into every protection operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionContext {
    /// Record/purpose domain.
    pub purpose: ProtectionPurpose,
    /// Stable key identifier.
    pub key_id: KeyId,
    /// Caller-supplied device binding bytes.
    pub device_binding: [u8; 32],
}

/// Narrow, testable platform protection contract.
pub trait DeviceProtector: Send + Sync {
    /// Stable human-readable provider name.
    fn name(&self) -> &'static str;

    /// Seals plaintext under the platform facility.
    fn seal(&self, context: &ProtectionContext, plaintext: &[u8])
        -> Result<Vec<u8>, KeyStoreError>;

    /// Unseals and authenticates a sealed value.
    fn unseal(
        &self,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError>;

    /// Deletes any provider-side item referenced by `sealed`.
    ///
    /// The default is a no-op for providers that keep the whole ciphertext in
    /// the sealed value (DPAPI). Keychain/Secret Service providers override it.
    fn destroy(&self, _context: &ProtectionContext, _sealed: &[u8]) -> Result<(), KeyStoreError> {
        Ok(())
    }

    /// Whether [`DeviceProtector::destroy`] removes provider-side key material.
    fn destroys_provider_copy(&self) -> bool {
        false
    }
}

impl DeviceProtector for Box<dyn DeviceProtector> {
    fn name(&self) -> &'static str {
        self.as_ref().name()
    }

    fn seal(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        self.as_ref().seal(context, plaintext)
    }

    fn unseal(
        &self,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        self.as_ref().unseal(context, sealed)
    }

    fn destroy(&self, context: &ProtectionContext, sealed: &[u8]) -> Result<(), KeyStoreError> {
        self.as_ref().destroy(context, sealed)
    }

    fn destroys_provider_copy(&self) -> bool {
        self.as_ref().destroys_provider_copy()
    }
}

/// Explicit failure used when no native provider exists for the target.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableProtector {
    reason: &'static str,
}

impl UnavailableProtector {
    /// Creates an unavailable provider with a non-secret explanation.
    #[must_use]
    pub const fn new(reason: &'static str) -> Self {
        Self { reason }
    }
}

impl DeviceProtector for UnavailableProtector {
    fn name(&self) -> &'static str {
        self.reason
    }

    fn seal(
        &self,
        _context: &ProtectionContext,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        Err(KeyStoreError::PlatformUnavailable)
    }

    fn unseal(
        &self,
        _context: &ProtectionContext,
        _sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        Err(KeyStoreError::PlatformUnavailable)
    }
}

/// Returns the native protector for this build target, or an explicit error.
///
/// There is deliberately no encrypted-file or plaintext fallback.
pub fn native_protector() -> Result<Box<dyn DeviceProtector>, KeyStoreError> {
    #[cfg(windows)]
    {
        Ok(Box::new(windows::DpapiProtector::new()))
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
    {
        Ok(Box::new(keyring_backend::KeyringProtector::new()?))
    }
    #[cfg(target_os = "android")]
    {
        Err(KeyStoreError::PlatformUnavailable)
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )))]
    {
        Err(KeyStoreError::PlatformUnavailable)
    }
}

/// Human-readable platform summary for diagnostics (contains no secrets).
#[must_use]
pub fn platform_description() -> &'static str {
    #[cfg(windows)]
    {
        "Windows DPAPI (current user)"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS Keychain"
    }
    #[cfg(target_os = "ios")]
    {
        "iOS Keychain"
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
    {
        "Linux/BSD Secret Service via D-Bus"
    }
    #[cfg(target_os = "android")]
    {
        "Android Keystore (host JNI bridge required)"
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "android"
    )))]
    {
        "no supported native protector"
    }
}

/// Non-secret error used by host bridge implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionError {
    /// The host bridge is not installed.
    Unavailable,
    /// The host bridge rejected the operation.
    Failed,
}

impl fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "platform protection unavailable",
            Self::Failed => "platform protection failed",
        })
    }
}

impl std::error::Error for ProtectionError {}

/// Android Keystore bridge contract for the embedding application.
pub mod android;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
mod keyring_backend;
#[cfg(windows)]
pub mod windows;

pub use android::{AndroidKeystoreBridge, AndroidKeystoreProtector};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
pub use keyring_backend::KeyringProtector;
#[cfg(windows)]
pub use windows::DpapiProtector;
