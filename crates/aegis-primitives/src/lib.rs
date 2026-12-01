//! AegisCrypt low-level cryptographic primitive wrappers.
//!
//! This crate does **not** implement cryptography. It wraps reviewed
//! RustCrypto implementations behind small, misuse-resistant interfaces:
//!
//! - [`aead`]: XChaCha20-Poly1305 and AES-256-GCM authenticated encryption.
//! - [`mod@hash`]: SHA-256/512, SHA3-256/512, HMAC, and HKDF.
//!
//! # Security posture
//!
//! - No custom primitive is implemented. See `docs/adr/ADR-0003-reviewed-primitives-only.md`.
//! - All operations are fail-closed: errors never contain secret material and
//!   authentication failures are uniform.
//! - The wrappers do not manage nonces, key lifecycle, or message size limits;
//!   callers must enforce those policies.
//! - This crate is not audited and must not be described as production-ready
//!   until the Phase 9 audit gate is met.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod hash;

pub use aead::{open, seal, AeadAlgorithm};
pub use error::PrimitiveError;
pub use hash::{hash, hkdf, hmac, HashAlgorithm, HkdfAlgorithm};
