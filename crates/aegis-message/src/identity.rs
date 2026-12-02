//! Protocol constants, identity keys, and trust decisions.
//!
//! Identities are X25519 static keys used by the Noise handshake. A public key
//! is not self-authenticating: callers must pin the expected peer key or accept
//! the explicit [`PeerTrust::Unverified`] trade-off. Fingerprints are an aid to
//! out-of-band comparison, not a certificate.

use core::fmt;

use aegis_primitives::{
    hash::{hash, HashAlgorithm},
    kem::x25519_public_from_private,
};
use zeroize::Zeroizing;

use crate::error::MessageError;

/// Noise protocol name for the required mutual-authentication profile.
pub const PROTOCOL_NAME: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
/// Noise protocol name when a 32-byte pre-shared key is mixed at position 0.
pub const PROTOCOL_NAME_PSK: &str = "Noise_XXpsk0_25519_ChaChaPoly_SHA256";

/// Eight-byte magic for a handshake frame.
pub const HANDSHAKE_MAGIC: [u8; 8] = *b"AEGISH1\0";
/// Eight-byte magic for an encrypted transport frame.
pub const MESSAGE_MAGIC: [u8; 8] = *b"AEGMSG1\0";
/// Eight-byte magic for the authenticated inner message.
pub const INNER_MAGIC: [u8; 8] = *b"AEGIN1\0\0";
/// Wire version for both handshake and transport frames.
pub const WIRE_VERSION: u8 = 1;
/// Domain-separation label for the session prologue.
pub const PROLOGUE_LABEL: &[u8] = b"aegis/v1/message/session";
/// Domain-separation label for session identifiers.
pub const SESSION_ID_LABEL: &[u8] = b"aegis/v1/message/session-id";
/// Domain-separation label for identity fingerprints.
pub const IDENTITY_FINGERPRINT_LABEL: &[u8] = b"aegis/v1/message/identity";

/// Length of an X25519 static public key.
pub const IDENTITY_PUBLIC_KEY_LEN: usize = 32;
/// Largest application context accepted in the handshake prologue.
pub const MAX_CONTEXT_LEN: usize = 1024;

/// Public half of a long-term messaging identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey([u8; IDENTITY_PUBLIC_KEY_LEN]);

impl IdentityPublicKey {
    /// Wraps exact-length public key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTITY_PUBLIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTITY_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// SHA-256 fingerprint over a domain-separated encoding.
    ///
    /// The full 32-byte digest is returned. Fingerprints support manual
    /// comparison and logging of non-secret identifiers.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut input = Vec::with_capacity(IDENTITY_FINGERPRINT_LABEL.len() + self.0.len());
        input.extend_from_slice(IDENTITY_FINGERPRINT_LABEL);
        input.extend_from_slice(&self.0);
        let digest = hash(HashAlgorithm::Sha256, &input);
        let mut output = [0u8; 32];
        output.copy_from_slice(&digest[..32]);
        output
    }

    /// Lowercase hexadecimal fingerprint for display.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        let fingerprint = self.fingerprint();
        let mut output = String::with_capacity(fingerprint.len() * 2);
        for byte in fingerprint {
            output.push_str(&format!("{byte:02x}"));
        }
        output
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityPublicKey({})", self.fingerprint_hex())
    }
}

/// Long-term X25519 identity key pair.
///
/// The private key exists only in this value and is zeroized on drop. Cloning
/// duplicates the secret; prefer moving the identity into one session config.
pub struct Identity {
    private: Zeroizing<Vec<u8>>,
    public: IdentityPublicKey,
}

impl Identity {
    /// Generates a fresh identity with the OS CSPRNG.
    pub fn generate() -> Result<Self, MessageError> {
        let params = PROTOCOL_NAME
            .parse()
            .map_err(|_| MessageError::UnsupportedProtocol)?;
        let keypair = snow::Builder::new(params)
            .generate_keypair()
            .map_err(|_| MessageError::Randomness)?;
        Self::from_parts(&keypair.private, &keypair.public)
    }

    /// Builds an identity from exact key bytes.
    ///
    /// The public key is derived from the supplied private key and compared
    /// with the supplied public key before the identity is accepted.
    pub fn from_parts(private: &[u8], public: &[u8]) -> Result<Self, MessageError> {
        if private.len() != IDENTITY_PUBLIC_KEY_LEN || public.len() != IDENTITY_PUBLIC_KEY_LEN {
            return Err(MessageError::UnsupportedProtocol);
        }
        let private_array: &[u8; IDENTITY_PUBLIC_KEY_LEN] = private
            .try_into()
            .map_err(|_| MessageError::UnsupportedProtocol)?;
        let derived_public = x25519_public_from_private(private_array);
        if !aegis_core::secret::constant_time_eq(&derived_public, public) {
            return Err(MessageError::IdentityMismatch);
        }
        let mut public_bytes = [0u8; IDENTITY_PUBLIC_KEY_LEN];
        public_bytes.copy_from_slice(public);
        Ok(Self {
            private: Zeroizing::new(private.to_vec()),
            public: IdentityPublicKey::from_bytes(public_bytes),
        })
    }

    /// Public identity.
    #[must_use]
    pub const fn public(&self) -> IdentityPublicKey {
        self.public
    }

    pub(crate) fn private_bytes(&self) -> &[u8] {
        &self.private
    }
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Self {
            private: self.private.clone(),
            public: self.public,
        }
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public)
            .field("private", &"<redacted>")
            .finish()
    }
}

/// Optional 32-byte pre-shared key mixed into the handshake.
///
/// The PSK is defense in depth, not a replacement for verifying the peer's
/// static key. It is redacted from `Debug` and zeroized on drop.
#[derive(Clone)]
pub struct PresharedKey(Zeroizing<[u8; 32]>);

impl PresharedKey {
    /// Wraps exact-length PSK bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a random PSK with the OS CSPRNG.
    pub fn generate() -> Result<Self, MessageError> {
        Ok(Self(Zeroizing::new(
            aegis_primitives::random::random_array::<32>()?,
        )))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresharedKey(<redacted>)")
    }
}

/// How the caller wants to treat the peer's static key.
///
/// `Pinned` is authenticated session establishment. `Unverified` performs the
/// Noise handshake but does **not** authenticate the peer; it is suitable only
/// for explicit trust-on-first-use flows that verify the key out of band later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrust {
    /// Require the peer's static key to equal this exact value.
    Pinned(IdentityPublicKey),
    /// Accept any peer key and expose it with `peer_authenticated() == false`.
    Unverified,
}
