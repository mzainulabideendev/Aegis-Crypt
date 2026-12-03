//! Session configuration and the Noise XX handshake state machine.

use aegis_core::secret::constant_time_eq;
use aegis_primitives::hash::{hash, HashAlgorithm};
use snow::HandshakeState;

use crate::{
    error::MessageError,
    identity::{
        Identity, IdentityPublicKey, PeerTrust, PresharedKey, PROLOGUE_LABEL, PROTOCOL_NAME,
        PROTOCOL_NAME_PSK, SESSION_ID_LABEL, WIRE_VERSION,
    },
    session::Session,
    wire::{decode_handshake, encode_handshake, MAX_NOISE_MESSAGE},
};

/// Largest application payload accepted in one message.
pub const MAX_APPLICATION_PAYLOAD: usize = 60 * 1024;

/// Which side of the handshake this endpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Sends the first Noise message.
    Initiator,
    /// Reads the first Noise message and sends the second.
    Responder,
}

/// Operational limits applied to a session.
///
/// Limits are not cryptographic parameters. They bound resource use and force
/// rotation or re-establishment before the Noise nonce budget becomes relevant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// Maximum wall-clock lifetime in seconds.
    pub max_age_secs: u64,
    /// Maximum messages sent in the session.
    pub max_messages: u64,
    /// Rotate the outgoing key after this many sent messages.
    pub rekey_after_messages: u64,
    /// Rotate the outgoing key after this many payload bytes.
    pub rekey_after_bytes: u64,
    /// Maximum application payload bytes per message.
    pub max_message_len: usize,
    /// Optional maximum age of a received message in seconds.
    pub max_message_age_secs: Option<u64>,
    /// Allowed clock skew for message timestamps in seconds.
    pub max_clock_skew_secs: u64,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_age_secs: 3600,
            max_messages: 1_000_000,
            rekey_after_messages: 100_000,
            rekey_after_bytes: 64 * 1024 * 1024,
            max_message_len: MAX_APPLICATION_PAYLOAD,
            max_message_age_secs: None,
            max_clock_skew_secs: 300,
        }
    }
}

impl SessionLimits {
    /// Validates the limit set against the protocol bounds.
    pub fn validate(self) -> Result<Self, MessageError> {
        const MAX_AGE: u64 = 30 * 24 * 3600;
        if self.max_age_secs == 0
            || self.max_age_secs > MAX_AGE
            || self.max_messages == 0
            || self.rekey_after_messages == 0
            || self.rekey_after_messages > self.max_messages
            || self.rekey_after_bytes == 0
            || self.max_message_len == 0
            || self.max_message_len > MAX_APPLICATION_PAYLOAD
            || self.max_clock_skew_secs > 24 * 3600
            || self
                .max_message_age_secs
                .is_some_and(|age| age == 0 || age > MAX_AGE)
        {
            return Err(MessageError::ResourceLimit);
        }
        Ok(self)
    }
}

/// Everything needed to start one side of a session.
///
/// The trust value is required: callers must choose between pinning the peer's
/// static key and an explicitly unauthenticated handshake.
pub struct SessionConfig {
    identity: Identity,
    context: Vec<u8>,
    psk: Option<PresharedKey>,
    trust: PeerTrust,
    limits: SessionLimits,
}

impl SessionConfig {
    /// Creates a configuration with the default session limits.
    #[must_use]
    pub fn new(identity: Identity, trust: PeerTrust) -> Self {
        Self {
            identity,
            context: Vec::new(),
            psk: None,
            trust,
            limits: SessionLimits::default(),
        }
    }

    /// Sets the application context mixed into the handshake prologue.
    ///
    /// Both peers must supply identical bytes. A mismatch makes the handshake
    /// fail; it is never downgraded or ignored.
    pub fn with_context(mut self, context: impl Into<Vec<u8>>) -> Result<Self, MessageError> {
        let context = context.into();
        if context.len() > crate::identity::MAX_CONTEXT_LEN {
            return Err(MessageError::ResourceLimit);
        }
        self.context = context;
        Ok(self)
    }

    /// Mixes a 32-byte pre-shared key into position 0 of the handshake.
    pub fn with_psk(mut self, psk: PresharedKey) -> Self {
        self.psk = Some(psk);
        self
    }

    /// Replaces the operational limits.
    pub fn with_limits(mut self, limits: SessionLimits) -> Result<Self, MessageError> {
        self.limits = limits.validate()?;
        Ok(self)
    }

    /// Public identity used by this side.
    #[must_use]
    pub const fn identity(&self) -> IdentityPublicKey {
        self.identity.public()
    }
}

/// In-progress Noise handshake.
pub struct Handshake {
    state: HandshakeState,
    role: Role,
    local: IdentityPublicKey,
    trust: PeerTrust,
    limits: SessionLimits,
    finished: bool,
}

impl Handshake {
    /// Starts the initiator.
    pub fn start_initiator(config: SessionConfig) -> Result<Self, MessageError> {
        Self::start(config, Role::Initiator)
    }

    /// Starts the responder.
    pub fn start_responder(config: SessionConfig) -> Result<Self, MessageError> {
        Self::start(config, Role::Responder)
    }

    fn start(config: SessionConfig, role: Role) -> Result<Self, MessageError> {
        let SessionConfig {
            identity,
            context,
            psk,
            trust,
            limits,
        } = config;
        let protocol_name = if psk.is_some() {
            PROTOCOL_NAME_PSK
        } else {
            PROTOCOL_NAME
        };
        let params = protocol_name
            .parse()
            .map_err(|_| MessageError::UnsupportedProtocol)?;
        let prologue = encode_prologue(&context)?;
        let mut builder = snow::Builder::new(params)
            .local_private_key(identity.private_bytes())
            .map_err(|_| MessageError::HandshakeFailed)?
            .prologue(&prologue)
            .map_err(|_| MessageError::HandshakeFailed)?;
        if let Some(psk) = &psk {
            builder = builder
                .psk(0, psk.bytes())
                .map_err(|_| MessageError::HandshakeFailed)?;
        }
        let state = match role {
            Role::Initiator => builder.build_initiator(),
            Role::Responder => builder.build_responder(),
        }
        .map_err(|_| MessageError::HandshakeFailed)?;
        Ok(Self {
            state,
            role,
            local: identity.public(),
            trust,
            limits,
            finished: false,
        })
    }

    /// This endpoint's role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// This endpoint's static public key.
    #[must_use]
    pub const fn local_public_key(&self) -> IdentityPublicKey {
        self.local
    }

    /// Peer static key if the pattern has already revealed it.
    #[must_use]
    pub fn remote_public_key(&self) -> Option<IdentityPublicKey> {
        self.state.get_remote_static().and_then(|bytes| {
            <[u8; 32]>::try_from(bytes)
                .ok()
                .map(IdentityPublicKey::from_bytes)
        })
    }

    /// Whether the handshake state machine is complete.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Whether this endpoint should write the next handshake message.
    #[must_use]
    pub fn is_my_turn(&self) -> bool {
        self.state.is_my_turn()
    }

    /// Writes the next handshake message as a bounded frame.
    pub fn write_message(&mut self) -> Result<Vec<u8>, MessageError> {
        if self.finished || !self.state.is_my_turn() {
            return Err(MessageError::InvalidState);
        }
        let mut message = vec![0u8; MAX_NOISE_MESSAGE];
        let written = self
            .state
            .write_message(&[], &mut message)
            .map_err(MessageError::from)?;
        self.finished = self.state.is_handshake_finished();
        encode_handshake(&message[..written])
    }

    /// Reads one peer handshake frame.
    pub fn read_message(&mut self, frame: &[u8]) -> Result<(), MessageError> {
        if self.finished || self.state.is_my_turn() {
            return Err(MessageError::InvalidState);
        }
        let message = decode_handshake(frame)?;
        let mut payload = vec![0u8; MAX_NOISE_MESSAGE];
        let payload_len = self
            .state
            .read_message(message, &mut payload)
            .map_err(MessageError::from)?;
        if payload_len != 0 {
            return Err(MessageError::InvalidFrame);
        }
        self.finished = self.state.is_handshake_finished();
        Ok(())
    }

    /// Completes the handshake, validates trust, and creates a session.
    ///
    /// `now_secs` is the caller's trusted wall-clock time. Session expiry is
    /// computed from it.
    pub fn finish(self, now_secs: u64) -> Result<Session, MessageError> {
        if !self.finished {
            return Err(MessageError::InvalidState);
        }
        let remote_bytes = self
            .state
            .get_remote_static()
            .ok_or(MessageError::AuthenticationFailed)?;
        let remote_array: [u8; 32] = remote_bytes
            .try_into()
            .map_err(|_| MessageError::AuthenticationFailed)?;
        let peer = IdentityPublicKey::from_bytes(remote_array);
        let peer_authenticated = match self.trust {
            PeerTrust::Pinned(expected) => {
                if !constant_time_eq(expected.as_bytes(), peer.as_bytes()) {
                    return Err(MessageError::TrustFailure);
                }
                true
            }
            PeerTrust::Unverified => false,
        };
        let handshake_hash: [u8; 32] = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| MessageError::Internal)?;
        let mut session_input = Vec::with_capacity(SESSION_ID_LABEL.len() + handshake_hash.len());
        session_input.extend_from_slice(SESSION_ID_LABEL);
        session_input.extend_from_slice(&handshake_hash);
        let session_digest = hash(HashAlgorithm::Sha256, &session_input);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&session_digest[..16]);
        let transport = self
            .state
            .into_transport_mode()
            .map_err(|_| MessageError::HandshakeFailed)?;
        let expires_at = now_secs
            .checked_add(self.limits.max_age_secs)
            .ok_or(MessageError::ResourceLimit)?;
        Ok(Session::new(
            transport,
            self.role,
            self.local,
            peer,
            peer_authenticated,
            session_id,
            handshake_hash,
            now_secs,
            expires_at,
            self.limits,
        ))
    }
}

fn encode_prologue(context: &[u8]) -> Result<Vec<u8>, MessageError> {
    let length = u32::try_from(context.len()).map_err(|_| MessageError::ResourceLimit)?;
    let mut prologue = Vec::with_capacity(PROLOGUE_LABEL.len() + 1 + 4 + context.len());
    prologue.extend_from_slice(PROLOGUE_LABEL);
    prologue.push(WIRE_VERSION);
    prologue.extend_from_slice(&length.to_be_bytes());
    prologue.extend_from_slice(context);
    Ok(prologue)
}
