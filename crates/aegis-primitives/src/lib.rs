//! AegisCrypt low-level cryptographic primitive wrappers.
//!
//! This crate does **not** implement cryptography. It wraps reviewed
//! RustCrypto implementations behind small, misuse-resistant interfaces:
//!
//! - [`aead`]: XChaCha20-Poly1305 and AES-256-GCM authenticated encryption.
//! - [`mod@hash`]: SHA-256/512, SHA3-256/512, HMAC, and HKDF.
//! - [`context`]: versioned authenticated operation context.
//! - [`keywrap`]: AEAD-based key wrapping.
//! - [`random`]: fallible operating-system randomness.
//! - [`signatures`]: explicit signature-provider interface and allowlist.
//! - [`kem`]: thin ML-KEM-768 and X25519 backend wrappers.
//!
//! # Security posture
//!
//! - No custom primitive is implemented. See `docs/adr/ADR-0003-reviewed-primitives-only.md`.
//! - All operations are fail-closed: errors never contain secret material and
//!   authentication failures are uniform.
//! - [`aead::AeadKey`] owns a monotonic nonce sequence. Its state must be
//!   persisted atomically with the key and must never be rolled back.
//! - This crate is not audited and must not be described as production-ready
//!   until the Phase 9 audit gate is met.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]

pub mod aead;
pub mod context;
pub mod error;
pub mod hash;
pub mod kem;
pub mod keywrap;
pub mod random;
pub mod signatures;

pub use aead::{AeadAlgorithm, AeadKey, AeadProvider, ManagedCiphertext, NonceState};
pub use context::{AeadContext, AeadPurpose, MAX_CONTEXT_METADATA_LEN};
pub use error::PrimitiveError;
pub use hash::{hash, hkdf, hmac, HashAlgorithm, HkdfAlgorithm};
pub use signatures::{SignatureAlgorithm, SignatureError, SignatureKeyPair, SignatureProvider};
