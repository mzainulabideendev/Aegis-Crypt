//! Secure messaging profile over the Noise Protocol Framework.
//!
//! This crate implements an AegisCrypt-specific *application profile* on top of
//! the reviewed Noise `XX` handshake (via the `snow` crate). Noise supplies the
//! authenticated key exchange, transcript hashing, and nonce-based transport
//! encryption; this crate supplies versioned framing, identity pinning, session
//! expiry, per-direction key rotation, and replay/ordering checks.
//!
//! # Status
//!
//! The underlying Noise `XX` pattern and the `snow` provider are established
//! designs. The framing, prologue, metadata authentication, and rotation
//! schedule defined here are AegisCrypt-specific and have **not** been
//! independently reviewed. Do not describe this profile as an audited protocol.
//!
//! # Security properties
//!
//! - Mutual static-key authentication with optional pinned identity.
//! - Forward secrecy for the session through ephemeral X25519 keys.
//! - Replay and reordering rejection: every message carries an authenticated
//!   sequence number that must equal the next expected value.
//! - Interception/downgrade rejection: the wire version and protocol name are
//!   bound into the handshake hash and checked on every frame.
//! - Per-direction explicit key rotation with epoch counters.
//!
//! # Limitations
//!
//! - Identity keys are X25519 only; there is no PQ hybrid handshake in this
//!   profile yet. See `specifications/SECURE_MESSAGING.md`.
//! - Reliable, in-order delivery is assumed. A dropped frame desynchronizes the
//!   Noise nonce and requires a new handshake.
//! - The profile does not hide message timing, sizes, or the fact that two
//!   identities communicate. See the threat model for metadata leakage.
//! - Endpoint compromise defeats all guarantees.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod error;
mod handshake;
mod identity;
mod session;
mod wire;

pub use error::MessageError;
pub use handshake::{Handshake, Role, SessionConfig, SessionLimits, MAX_APPLICATION_PAYLOAD};
pub use identity::{
    Identity, IdentityPublicKey, PeerTrust, PresharedKey, IDENTITY_PUBLIC_KEY_LEN, PROTOCOL_NAME,
    PROTOCOL_NAME_PSK, WIRE_VERSION,
};
pub use session::{ReceivedMessage, Session};
pub use wire::{MessageKind, MAX_METADATA_LEN, MAX_NOISE_MESSAGE};

/// Crate name, useful for diagnostics and workspace smoke tests.
#[must_use]
pub fn name() -> &'static str {
    "aegis-message"
}
