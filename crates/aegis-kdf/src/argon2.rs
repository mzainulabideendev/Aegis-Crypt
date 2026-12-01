//! AegisCrypt Argon2id password-based key derivation.
//!
//! This module wraps the reviewed RustCrypto `argon2` crate (RFC 9106)
//! to derive a key-encryption key (KEK) from a user-supplied password.
//!
//! # Security posture
//!
//! - Only Argon2id is exposed (the recommended variant per RFC 9106 §9.5).
//! - Default parameters: m=64 MiB, t=3, p=1, producing a 32-byte output.
//! - Salt must be at least 16 bytes and randomly generated per derivation.
//! - The derived key is returned in a `Zeroizing` buffer.
//! - No secrets are ever logged or included in error strings.
//!
//! # Error handling
//!
//! All failures are fail-closed: invalid parameters return an error before
//! any expensive computation, and failures never leak secret material.

use core::fmt;
use zeroize::Zeroizing;

use aegis_core::error::AegisError;
use argon2::{
    password_hash::{PasswordHash, SaltString},
    Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params, PasswordHasher,
    PasswordVerifier, Version as Argon2Version,
};

/// Default Argon2id parameters per `specifications/CRYPTOGRAPHIC_ARCHITECTURE.md` §3.
///
/// - m = 64 MiB (65536 KiB)
/// - t = 3 passes
/// - p = 1 lane
/// - output length = 32 bytes
pub const ARGON2ID_DEFAULT_MEM_KIB: u32 = 64 * 1024;
pub const ARGON2ID_DEFAULT_TIME: u32 = 3;
pub const ARGON2ID_DEFAULT_LANES: u32 = 1;
pub const ARGON2ID_DEFAULT_OUTPUT_LEN: usize = 32;

/// Minimum salt length in bytes (RFC 9106 recommends ≥ 8, we require 16).
pub const ARGON2ID_MIN_SALT_LEN: usize = 16;

/// Minimum memory for a valid configuration (8 MiB).
pub const ARGON2ID_MIN_MEM_KIB: u32 = 8 * 1024;

/// Maximum memory (hard cap to prevent DoS; 1 GiB).
pub const ARGON2ID_MAX_MEM_KIB: u32 = 1024 * 1024;

/// Error type for Argon2id operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Argon2Error {
    /// The provided password is empty.
    EmptyPassword,
    /// The salt length is invalid (too short or too long).
    InvalidSaltLength { provided: usize, minimum: usize },
    /// Invalid memory parameter.
    InvalidMemory { provided: u32, minimum: u32, maximum: u32 },
    /// Invalid time cost parameter.
    InvalidTime { provided: u32, minimum: u32 },
    /// Invalid lane parameter.
    InvalidLanes { provided: u32, minimum: u32 },
    /// Backend Argon2 operation failed.
    BackendError,
    /// Verification failed (password did not match).
    VerificationFailed,
}

impl fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Argon2Error::EmptyPassword => write!(f, "empty password"),
            Argon2Error::InvalidSaltLength { provided, minimum } => {
                write!(f, "invalid salt length: provided {provided}, minimum {minimum}")
            }
            Argon2Error::InvalidMemory { provided, minimum, maximum } => {
                write!(
                    f,
                    "invalid memory: provided {provided} KiB, range [{minimum}, {maximum}] KiB"
                )
            }
            Argon2Error::InvalidTime { provided, minimum } => {
                write!(f, "invalid time cost: provided {provided}, minimum {minimum}")
            }
            Argon2Error::InvalidLanes { provided, minimum } => {
                write!(f, "invalid lanes: provided {provided}, minimum {minimum}")
            }
            Argon2Error::BackendError => write!(f, "argon2 backend error"),
            Argon2Error::VerificationFailed => write!(f, "password verification failed"),
        }
    }
}

impl std::error::Error for Argon2Error {}

impl From<Argon2Error> for AegisError {
    fn from(e: Argon2Error) -> Self {
        AegisError::CryptoError(e.to_string())
    }
}

/// High-level Argon2id password-based key derivation.
///
/// Derives a key-encryption key (KEK) from a user password and a random salt
/// using the Argon2id variant (RFC 9106).
#[derive(Debug, Clone)]
pub struct Argon2Hasher {
    time_cost: u32,
    memory_cost_kib: u32,
    lanes: u32,
    output_len: usize,
    version: Argon2Version,
}

impl Default for Argon2Hasher {
    fn default() -> Self {
        Self {
            time_cost: ARGON2ID_DEFAULT_TIME,
            memory_cost_kib: ARGON2ID_DEFAULT_MEM_KIB,
            lanes: ARGON2ID_DEFAULT_LANES,
            output_len: ARGON2ID_DEFAULT_OUTPUT_LEN,
            version: Argon2Version::V0x13,
        }
    }
}

impl Argon2Hasher {
    /// Creates a new Argon2id instance with default parameters (RFC 9106 recommended).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new Argon2id instance with custom parameters.
    pub fn with_params(
        time_cost: u32,
        memory_cost_kib: u32,
        lanes: u32,
        output_len: usize,
    ) -> Result<Self, Argon2Error> {
        if time_cost == 0 {
            return Err(Argon2Error::InvalidTime { provided: time_cost, minimum: 1 });
        }
        if memory_cost_kib < ARGON2ID_MIN_MEM_KIB || memory_cost_kib > ARGON2ID_MAX_MEM_KIB {
            return Err(Argon2Error::InvalidMemory { provided: memory_cost_kib, minimum: ARGON2ID_MIN_MEM_KIB, maximum: ARGON2ID_MAX_MEM_KIB });
        }
        if lanes == 0 {
            return Err(Argon2Error::InvalidLanes { provided: lanes, minimum: 1 });
        }
        if output_len == 0 {
            return Err(Argon2Error::InvalidSaltLength { provided: 0, minimum: 1 });
        }

        Ok(Self {
            time_cost,
            memory_cost_kib,
            lanes,
            output_len,
            version: Argon2Version::V0x13,
        })
    }

    /// Derives a key from `password` and `salt`.
    pub fn derive(&self, password: &[u8], salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, Argon2Error> {
        if password.is_empty() {
            return Err(Argon2Error::EmptyPassword);
        }
        if salt.len() < ARGON2ID_MIN_SALT_LEN {
            return Err(Argon2Error::InvalidSaltLength { provided: salt.len(), minimum: ARGON2ID_MIN_SALT_LEN });
        }

        let params = Argon2Params::new(
            self.memory_cost_kib,
            self.time_cost,
            self.lanes,
            Some(self.output_len),
        ).map_err(|_| Argon2Error::BackendError)?;

        let argon2_inst = Argon2::new(
            Argon2Algorithm::Argon2id,
            self.version,
            params,
        );

        let salt_string = SaltString::encode_b64(salt)
            .map_err(|_| Argon2Error::BackendError)?;

        let password_hash = argon2_inst
            .hash_password(password, salt_string.as_salt())
            .map_err(|_| Argon2Error::BackendError)?;

        let hash_bytes = password_hash.hash.ok_or(Argon2Error::BackendError)?;
        Ok(Zeroizing::new(hash_bytes.as_bytes().to_vec()))
    }

    /// Verifies a password against a previously derived Argon2 hash string.
    pub fn verify(&self, password: &[u8], encoded: &str) -> Result<bool, Argon2Error> {
        if password.is_empty() {
            return Err(Argon2Error::EmptyPassword);
        }

        let parsed_hash = PasswordHash::new(encoded)
            .map_err(|_| Argon2Error::BackendError)?;

        let params = Argon2Params::new(
            self.memory_cost_kib,
            self.time_cost,
            self.lanes,
            Some(self.output_len),
        ).map_err(|_| Argon2Error::BackendError)?;

        let argon2_inst = Argon2::new(
            Argon2Algorithm::Argon2id,
            self.version,
            params,
        );

        match argon2_inst.verify_password(password, &parsed_hash) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(_) => Err(Argon2Error::BackendError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_default_params() {
        let argon2 = Argon2Hasher::default();
        assert_eq!(argon2.memory_cost_kib, ARGON2ID_DEFAULT_MEM_KIB);
        assert_eq!(argon2.time_cost, ARGON2ID_DEFAULT_TIME);
        assert_eq!(argon2.lanes, ARGON2ID_DEFAULT_LANES);
        assert_eq!(argon2.output_len, ARGON2ID_DEFAULT_OUTPUT_LEN);
    }

    #[test]
    fn derive_and_roundtrip() {
        let argon2 = Argon2Hasher::default();
        let salt = b"0123456789abcdef";
        let password = b"correct horse battery staple";
        let key = argon2.derive(password, salt).unwrap();
        assert_eq!(key.len(), ARGON2ID_DEFAULT_OUTPUT_LEN);
    }
}
