//! AegisCrypt `aegis-keymanager` placeholder crate.
//!
//! No cryptographic code is implemented here yet. This crate reserves the
//! workspace slot and will gain reviewed wrappers in a later phase.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

/// Crate name, useful for diagnostics and workspace smoke tests.
#[must_use]
pub fn name() -> &'static str {
    "aegis-keymanager"
}
