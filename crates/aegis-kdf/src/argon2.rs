//! AegisCrypt Argon2id password-based key derivation.
//!
//! This module wraps the reviewed RustCrypto `argon2` crate (RFC 9106)
//! to derive a key-encryption key (KEK) from a user-supplied password.
//!
//! # Security posture
//!
//! - Only Argon2id is exposed (the recommended variant per RFC 9106 §9.5).
//! - Default profile: m=64 MiB, t=3, p=1, producing a 32-byte output.
//! - Salt must be 16-64 bytes and randomly generated per derivation.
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
    password_hash::PasswordHash, Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params,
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
/// Maximum salt length accepted by this profile.
pub const ARGON2ID_MAX_SALT_LEN: usize = 64;

/// Maximum password input size accepted by this profile.
pub const ARGON2ID_MAX_PASSWORD_LEN: usize = 1024 * 1024;

/// Minimum memory for a valid configuration (8 MiB).
pub const ARGON2ID_MIN_MEM_KIB: u32 = 8 * 1024;

/// Maximum memory (hard cap to prevent DoS; 1 GiB).
pub const ARGON2ID_MAX_MEM_KIB: u32 = 1024 * 1024;
/// Maximum accepted Argon2 time cost.
pub const ARGON2ID_MAX_TIME: u32 = 10;
/// Maximum accepted Argon2 parallelism.
pub const ARGON2ID_MAX_LANES: u32 = 16;
/// Minimum output size accepted by the Argon2 implementation.
pub const ARGON2ID_MIN_OUTPUT_LEN: usize = 4;
/// Maximum output size accepted by this profile.
pub const ARGON2ID_MAX_OUTPUT_LEN: usize = 64;

/// Error type for Argon2id operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Argon2Error {
    /// The provided password is empty.
    EmptyPassword,
    /// The salt length is invalid (too short or too long).
    InvalidSaltLength {
        provided: usize,
        minimum: usize,
        maximum: usize,
    },
    /// Invalid derived-key output length.
    InvalidOutputLength {
        provided: usize,
        minimum: usize,
        maximum: usize,
    },
    /// Password input exceeded the resource bound.
    PasswordTooLong { provided: usize, maximum: usize },
    /// Invalid memory parameter.
    InvalidMemory {
        provided: u32,
        minimum: u32,
        maximum: u32,
    },
    /// Invalid time cost parameter.
    InvalidTime {
        provided: u32,
        minimum: u32,
        maximum: u32,
    },
    /// Invalid lane parameter.
    InvalidLanes {
        provided: u32,
        minimum: u32,
        maximum: u32,
    },
    /// Backend Argon2 operation failed.
    BackendError,
    /// Verification failed (password did not match).
    VerificationFailed,
    /// The operating-system random source failed.
    RandomnessFailed,
}

impl fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Argon2Error::EmptyPassword => write!(f, "empty password"),
            Argon2Error::InvalidSaltLength {
                provided,
                minimum,
                maximum,
            } => {
                write!(
                    f,
                    "invalid salt length: provided {provided}, range [{minimum}, {maximum}]"
                )
            }
            Argon2Error::InvalidOutputLength {
                provided,
                minimum,
                maximum,
            } => write!(
                f,
                "invalid output length: provided {provided}, range [{minimum}, {maximum}]"
            ),
            Argon2Error::PasswordTooLong { provided, maximum } => {
                write!(f, "password input too long: {provided}, maximum {maximum}")
            }
            Argon2Error::InvalidMemory {
                provided,
                minimum,
                maximum,
            } => {
                write!(
                    f,
                    "invalid memory: provided {provided} KiB, range [{minimum}, {maximum}] KiB"
                )
            }
            Argon2Error::InvalidTime {
                provided,
                minimum,
                maximum,
            } => {
                write!(
                    f,
                    "invalid time cost: provided {provided}, range [{minimum}, {maximum}]"
                )
            }
            Argon2Error::InvalidLanes {
                provided,
                minimum,
                maximum,
            } => write!(
                f,
                "invalid lanes: provided {provided}, range [{minimum}, {maximum}]"
            ),
            Argon2Error::BackendError => write!(f, "argon2 backend error"),
            Argon2Error::VerificationFailed => write!(f, "password verification failed"),
            Argon2Error::RandomnessFailed => {
                write!(f, "operating-system randomness unavailable")
            }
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
    /// Creates a new Argon2id instance with the AegisCrypt default profile.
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
            return Err(Argon2Error::InvalidTime {
                provided: time_cost,
                minimum: 1,
                maximum: ARGON2ID_MAX_TIME,
            });
        }
        if time_cost > ARGON2ID_MAX_TIME {
            return Err(Argon2Error::InvalidTime {
                provided: time_cost,
                minimum: 1,
                maximum: ARGON2ID_MAX_TIME,
            });
        }
        if !(ARGON2ID_MIN_MEM_KIB..=ARGON2ID_MAX_MEM_KIB).contains(&memory_cost_kib) {
            return Err(Argon2Error::InvalidMemory {
                provided: memory_cost_kib,
                minimum: ARGON2ID_MIN_MEM_KIB,
                maximum: ARGON2ID_MAX_MEM_KIB,
            });
        }
        if lanes == 0 || lanes > ARGON2ID_MAX_LANES {
            return Err(Argon2Error::InvalidLanes {
                provided: lanes,
                minimum: 1,
                maximum: ARGON2ID_MAX_LANES,
            });
        }
        if !(ARGON2ID_MIN_OUTPUT_LEN..=ARGON2ID_MAX_OUTPUT_LEN).contains(&output_len) {
            return Err(Argon2Error::InvalidOutputLength {
                provided: output_len,
                minimum: ARGON2ID_MIN_OUTPUT_LEN,
                maximum: ARGON2ID_MAX_OUTPUT_LEN,
            });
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
        if password.len() > ARGON2ID_MAX_PASSWORD_LEN {
            return Err(Argon2Error::PasswordTooLong {
                provided: password.len(),
                maximum: ARGON2ID_MAX_PASSWORD_LEN,
            });
        }
        if salt.len() < ARGON2ID_MIN_SALT_LEN || salt.len() > ARGON2ID_MAX_SALT_LEN {
            return Err(Argon2Error::InvalidSaltLength {
                provided: salt.len(),
                minimum: ARGON2ID_MIN_SALT_LEN,
                maximum: ARGON2ID_MAX_SALT_LEN,
            });
        }

        let params = Argon2Params::new(
            self.memory_cost_kib,
            self.time_cost,
            self.lanes,
            Some(self.output_len),
        )
        .map_err(|_| Argon2Error::BackendError)?;

        let argon2_inst = Argon2::new(Argon2Algorithm::Argon2id, self.version, params);

        let mut output = Zeroizing::new(vec![0u8; self.output_len]);
        argon2_inst
            .hash_password_into(password, salt, &mut output)
            .map_err(|_| Argon2Error::BackendError)?;
        Ok(output)
    }

    /// Generates a fresh 16-byte salt from the operating-system CSPRNG and
    /// derives a key. The salt must be persisted with the ciphertext.
    pub fn derive_with_random_salt(
        &self,
        password: &[u8],
    ) -> Result<([u8; ARGON2ID_MIN_SALT_LEN], Zeroizing<Vec<u8>>), Argon2Error> {
        let mut salt = [0u8; ARGON2ID_MIN_SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|_| Argon2Error::RandomnessFailed)?;
        let key = self.derive(password, &salt)?;
        Ok((salt, key))
    }

    /// Verifies a password against a previously derived Argon2 hash string.
    pub fn verify(&self, password: &[u8], encoded: &str) -> Result<bool, Argon2Error> {
        if password.is_empty() {
            return Err(Argon2Error::EmptyPassword);
        }
        if password.len() > ARGON2ID_MAX_PASSWORD_LEN || encoded.len() > 512 {
            return Err(Argon2Error::BackendError);
        }

        let parsed_hash = PasswordHash::new(encoded).map_err(|_| Argon2Error::BackendError)?;
        if parsed_hash.algorithm.as_str() != "argon2id"
            || parsed_hash.version != Some(19)
            || parsed_hash.params.get_decimal("m") != Some(self.memory_cost_kib)
            || parsed_hash.params.get_decimal("t") != Some(self.time_cost)
            || parsed_hash.params.get_decimal("p") != Some(self.lanes)
        {
            return Err(Argon2Error::BackendError);
        }

        let params = Argon2Params::new(
            self.memory_cost_kib,
            self.time_cost,
            self.lanes,
            Some(self.output_len),
        )
        .map_err(|_| Argon2Error::BackendError)?;

        let argon2_inst = Argon2::new(Argon2Algorithm::Argon2id, self.version, params);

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

    #[test]
    fn validates_resource_bounds_and_random_salt() {
        assert!(matches!(
            Argon2Hasher::with_params(0, ARGON2ID_MIN_MEM_KIB, 1, 32),
            Err(Argon2Error::InvalidTime { .. })
        ));
        assert!(matches!(
            Argon2Hasher::with_params(ARGON2ID_MAX_TIME + 1, ARGON2ID_MIN_MEM_KIB, 1, 32),
            Err(Argon2Error::InvalidTime { .. })
        ));
        assert!(matches!(
            Argon2Hasher::with_params(1, ARGON2ID_MIN_MEM_KIB, 1, 3),
            Err(Argon2Error::InvalidOutputLength { .. })
        ));
        let low_cost = Argon2Hasher::with_params(1, ARGON2ID_MIN_MEM_KIB, 1, 32).unwrap();
        assert!(matches!(
            low_cost.derive(b"password", &[0; ARGON2ID_MIN_SALT_LEN - 1]),
            Err(Argon2Error::InvalidSaltLength { .. })
        ));
        let (salt, key) = low_cost.derive_with_random_salt(b"password").unwrap();
        assert_eq!(salt.len(), ARGON2ID_MIN_SALT_LEN);
        assert_eq!(key.len(), 32);
    }
}
