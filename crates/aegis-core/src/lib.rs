//! # AegisCrypt core
//!
//! Foundation types shared across the AegisCrypt workspace:
//! - versioned algorithm identifiers and encrypted-format versioning
//! - a typed error hierarchy for cryptographic operations
//! - [`SecretBytes`], a zeroizing buffer for key material and secrets
//! - algorithm metadata and parameter sets
//!
//! # Security posture
//!
//! This crate defines **no cryptographic primitives**. It establishes the
//! contracts that the rest of the workspace must honour. See the AegisCrypt
//! security rules in the project README before adding any primitive here.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]

pub mod error;
pub mod identifiers;
pub mod metadata;
pub mod secret;

pub use error::{AegisError, Result};
pub use identifiers::{AlgorithmId, FormatVersion, MAGIC};
pub use metadata::{AlgorithmInfo, ParameterSet};
pub use secret::{SecretBytes, SecretBytesError};

/// Semantic version of the AegisCrypt platform, independent of any one crate.
pub const AEGISCRYPT_VERSION: &str = env!("CARGO_PKG_VERSION");
