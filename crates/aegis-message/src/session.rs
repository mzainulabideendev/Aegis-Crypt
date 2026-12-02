//! Established secure session: authenticated, ordered, replay-resistant
//! transport messages with expiry and per-direction key rotation.

use core::fmt;

use aegis_primitives::random::random_array;
use snow::TransportState;

use crate::{
    error::MessageError,
    handshake::{Role, SessionLimits, MAX_APPLICATION_PAYLOAD},
    identity::IdentityPublicKey,
    wire::{
        decode_inner, decode_message, encode_inner, encode_message, InnerMessage, MessageKind,
        MAX_METADATA_LEN,
    },
};

/// A received, authenticated application message.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    kind: MessageKind,
    sequence: u64,
    sent_at: u64,
    message_id: [u8; 16],
    metadata: Vec<u8>,
    payload: Vec<u8>,
    epoch: u32,
}

impl ReceivedMessage {
    /// Message kind.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Sender's sequence number for this session.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Sender's claimed wall-clock timestamp in seconds.
    #[must_use]
    pub const fn sent_at(&self) -> u64 {
        self.sent_at
    }

    /// Random message identifier chosen by the sender.
    #[must_use]
    pub const fn message_id(&self) -> &[u8; 16] {
        &self.message_id
    }

    /// Authenticated application metadata.
    #[must_use]
    pub fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    /// Authenticated application payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Receive-direction key epoch.
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Splits into owned metadata and payload.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>) {
        (self.metadata, self.payload)
    }
}

impl fmt::Debug for ReceivedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedMessage")
            .field("kind", &self.kind)
            .field("sequence", &self.sequence)
            .field("sent_at", &self.sent_at)
            .field("message_id", &self.message_id)
            .field("metadata_len", &self.metadata.len())
            .field("payload_len", &self.payload.len())
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Established Noise transport session.
///
/// Messages must be delivered reliably and in order, as over TCP, a QUIC
/// stream, or a similar byte-stream transport. Losing a frame desynchronizes
/// the Noise nonce and requires a new handshake; the protocol does not attempt
/// lossy-media recovery.
pub struct Session {
    transport: TransportState,
    role: Role,
    local: IdentityPublicKey,
    peer: IdentityPublicKey,
    peer_authenticated: bool,
    session_id: [u8; 16],
    handshake_hash: [u8; 32],
    created_at: u64,
    expires_at: u64,
    send_sequence: u64,
    receive_sequence: u64,
    send_count: u64,
    receive_count: u64,
    send_bytes: u64,
    receive_bytes: u64,
    send_since_rekey: u64,
    bytes_since_rekey: u64,
    receive_since_rekey: u64,
    receive_bytes_since_rekey: u64,
    send_epoch: u32,
    receive_epoch: u32,
    limits: SessionLimits,
    closed: bool,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        transport: TransportState,
        role: Role,
        local: IdentityPublicKey,
        peer: IdentityPublicKey,
        peer_authenticated: bool,
        session_id: [u8; 16],
        handshake_hash: [u8; 32],
        created_at: u64,
        expires_at: u64,
        limits: SessionLimits,
    ) -> Self {
        Self {
            transport,
            role,
            local,
            peer,
            peer_authenticated,
            session_id,
            handshake_hash,
            created_at,
            expires_at,
            send_sequence: 0,
            receive_sequence: 0,
            send_count: 0,
            receive_count: 0,
            send_bytes: 0,
            receive_bytes: 0,
            send_since_rekey: 0,
            bytes_since_rekey: 0,
            receive_since_rekey: 0,
            receive_bytes_since_rekey: 0,
            send_epoch: 0,
            receive_epoch: 0,
            limits,
            closed: false,
        }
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

    /// Peer static public key.
    #[must_use]
    pub const fn peer_public_key(&self) -> IdentityPublicKey {
        self.peer
    }

    /// True only when the peer key matched a pinned trust anchor.
    #[must_use]
    pub const fn peer_authenticated(&self) -> bool {
        self.peer_authenticated
    }

    /// Session identifier derived from the handshake transcript.
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 16] {
        &self.session_id
    }

    /// Full channel binding value derived from the handshake transcript.
    ///
    /// Applications can display or compare this value when verifying a session
    /// out of band.
    #[must_use]
    pub const fn channel_binding(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Creation time supplied by the caller.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Expiry time in seconds since the Unix epoch.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Next outbound sequence number.
    #[must_use]
    pub const fn send_sequence(&self) -> u64 {
        self.send_sequence
    }

    /// Next expected inbound sequence number.
    #[must_use]
    pub const fn receive_sequence(&self) -> u64 {
        self.receive_sequence
    }

    /// Current outbound key epoch.
    #[must_use]
    pub const fn send_epoch(&self) -> u32 {
        self.send_epoch
    }

    /// Current inbound key epoch.
    #[must_use]
    pub const fn receive_epoch(&self) -> u32 {
        self.receive_epoch
    }

    /// True once the session was closed locally or by a peer close message.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// True when the session has reached its wall-clock expiry.
    #[must_use]
    pub const fn is_expired(&self, now_secs: u64) -> bool {
        now_secs >= self.expires_at
    }

    /// True when the caller should rotate the outbound key.
    #[must_use]
    pub const fn should_rotate(&self) -> bool {
        self.send_since_rekey >= self.limits.rekey_after_messages
            || self.bytes_since_rekey >= self.limits.rekey_after_bytes
    }

    /// Sends one application message and returns the outer frame bytes.
    ///
    /// The caller must pass the returned bytes to the peer in order. The
    /// metadata is encrypted and authenticated along with the payload.
    pub fn send_data(
        &mut self,
        metadata: &[u8],
        payload: &[u8],
        now_secs: u64,
    ) -> Result<Vec<u8>, MessageError> {
        self.send_inner(MessageKind::Data, metadata, payload, now_secs)
    }

    /// Sends a ping with no application payload.
    pub fn send_ping(&mut self, metadata: &[u8], now_secs: u64) -> Result<Vec<u8>, MessageError> {
        self.send_inner(MessageKind::Ping, metadata, &[], now_secs)
    }

    /// Sends a close control message and marks the session closed.
    pub fn send_close(&mut self, now_secs: u64) -> Result<Vec<u8>, MessageError> {
        let frame = self.send_inner(MessageKind::Close, &[], &[], now_secs)?;
        self.closed = true;
        Ok(frame)
    }

    /// Rotates the outbound key after sending an authenticated control message.
    ///
    /// The peer rotates its matching inbound key when it processes the control
    /// message. Each direction rotates independently; a two-way rotation needs
    /// one call at each endpoint.
    pub fn rotate_send_key(&mut self, now_secs: u64) -> Result<Vec<u8>, MessageError> {
        let next_epoch = self
            .send_epoch
            .checked_add(1)
            .ok_or(MessageError::ResourceLimit)?;
        let frame = self.send_inner(MessageKind::Rekey, &[], &[], now_secs)?;
        self.transport.rekey_outgoing();
        self.send_epoch = next_epoch;
        self.send_since_rekey = 0;
        self.bytes_since_rekey = 0;
        Ok(frame)
    }

    /// Closes the local side without sending a control message.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Decrypts and validates one outbound frame from the peer.
    ///
    /// Authentication failure leaves the receive nonce unchanged and the
    /// session usable. Any authenticated-but-invalid message, including a
    /// sequence error, closes the session because the peers no longer agree on
    /// stream state.
    pub fn receive(
        &mut self,
        frame: &[u8],
        now_secs: u64,
    ) -> Result<ReceivedMessage, MessageError> {
        if self.closed {
            return Err(MessageError::SessionClosed);
        }
        let outer = decode_message(frame)?;
        if outer.session_id != self.session_id {
            return Err(MessageError::WrongSession);
        }
        if now_secs < self.created_at
            || now_secs >= self.expires_at
            || self.receive_count >= self.limits.max_messages
        {
            return Err(MessageError::SessionExpired);
        }
        if outer.ciphertext.len() > MAX_APPLICATION_PAYLOAD + MAX_METADATA_LEN + 128 {
            return Err(MessageError::ResourceLimit);
        }
        let mut plaintext = vec![0u8; outer.ciphertext.len()];
        let written = match self
            .transport
            .read_message(outer.ciphertext, &mut plaintext)
        {
            Ok(written) => written,
            Err(_) => return Err(MessageError::AuthenticationFailed),
        };
        plaintext.truncate(written);
        let inner = match decode_inner(&plaintext, self.limits.max_message_len) {
            Ok(inner) => inner,
            Err(error) => {
                self.closed = true;
                return Err(error);
            }
        };
        self.validate_inner(&inner, now_secs)?;
        if (self.receive_since_rekey >= self.limits.rekey_after_messages
            || self.receive_bytes_since_rekey >= self.limits.rekey_after_bytes)
            && !matches!(inner.kind, MessageKind::Rekey | MessageKind::Close)
        {
            self.closed = true;
            return Err(MessageError::RekeyRequired);
        }
        let next_sequence = self.receive_sequence.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_count = self.receive_count.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_bytes = self
            .receive_bytes
            .checked_add(inner.payload.len() as u64)
            .ok_or_else(|| {
                self.closed = true;
                MessageError::SessionExpired
            })?;
        let next_since_rekey = self.receive_since_rekey.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_bytes_since_rekey = self
            .receive_bytes_since_rekey
            .checked_add(inner.payload.len() as u64)
            .ok_or_else(|| {
                self.closed = true;
                MessageError::SessionExpired
            })?;
        let epoch = if inner.kind == MessageKind::Rekey {
            let next_epoch = self.receive_epoch.checked_add(1).ok_or_else(|| {
                self.closed = true;
                MessageError::SessionExpired
            })?;
            self.transport.rekey_incoming();
            self.receive_epoch = next_epoch;
            self.receive_since_rekey = 0;
            self.receive_bytes_since_rekey = 0;
            self.receive_epoch
        } else {
            self.receive_since_rekey = next_since_rekey;
            self.receive_bytes_since_rekey = next_bytes_since_rekey;
            self.receive_epoch
        };
        self.receive_sequence = next_sequence;
        self.receive_count = next_count;
        self.receive_bytes = next_bytes;
        if inner.kind == MessageKind::Close {
            self.closed = true;
        }
        Ok(ReceivedMessage {
            kind: inner.kind,
            sequence: inner.sequence,
            sent_at: inner.sent_at,
            message_id: inner.message_id,
            metadata: inner.metadata,
            payload: inner.payload,
            epoch,
        })
    }

    fn send_inner(
        &mut self,
        kind: MessageKind,
        metadata: &[u8],
        payload: &[u8],
        now_secs: u64,
    ) -> Result<Vec<u8>, MessageError> {
        if self.closed {
            return Err(MessageError::SessionClosed);
        }
        if now_secs < self.created_at
            || now_secs >= self.expires_at
            || self.send_count >= self.limits.max_messages
        {
            return Err(MessageError::SessionExpired);
        }
        if metadata.len() > MAX_METADATA_LEN || payload.len() > self.limits.max_message_len {
            return Err(MessageError::ResourceLimit);
        }
        if self.should_rotate() && !matches!(kind, MessageKind::Rekey | MessageKind::Close) {
            return Err(MessageError::RekeyRequired);
        }
        if (matches!(kind, MessageKind::Rekey | MessageKind::Close)
            && (!metadata.is_empty() || !payload.is_empty()))
            || (kind == MessageKind::Ping && !payload.is_empty())
        {
            return Err(MessageError::InvalidState);
        }
        let next_sequence = self.send_sequence.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_count = self.send_count.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_bytes = self
            .send_bytes
            .checked_add(payload.len() as u64)
            .ok_or_else(|| {
                self.closed = true;
                MessageError::SessionExpired
            })?;
        let next_since_rekey = self.send_since_rekey.checked_add(1).ok_or_else(|| {
            self.closed = true;
            MessageError::SessionExpired
        })?;
        let next_bytes_since_rekey = self
            .bytes_since_rekey
            .checked_add(payload.len() as u64)
            .ok_or_else(|| {
                self.closed = true;
                MessageError::SessionExpired
            })?;
        let message_id: [u8; 16] = random_array()?;
        let inner = encode_inner(
            kind,
            &self.session_id,
            self.send_sequence,
            now_secs,
            &message_id,
            metadata,
            payload,
        )?;
        let mut ciphertext = vec![0u8; inner.len() + 16];
        let written = match self.transport.write_message(&inner, &mut ciphertext) {
            Ok(written) => written,
            Err(_) => {
                self.closed = true;
                return Err(MessageError::Internal);
            }
        };
        ciphertext.truncate(written);
        let frame = match encode_message(&self.session_id, &ciphertext) {
            Ok(frame) => frame,
            Err(error) => {
                self.closed = true;
                return Err(error);
            }
        };
        self.send_sequence = next_sequence;
        self.send_count = next_count;
        self.send_bytes = next_bytes;
        self.send_since_rekey = next_since_rekey;
        self.bytes_since_rekey = next_bytes_since_rekey;
        Ok(frame)
    }

    fn validate_inner(&mut self, inner: &InnerMessage, now_secs: u64) -> Result<(), MessageError> {
        if inner.session_id != self.session_id {
            self.closed = true;
            return Err(MessageError::InvalidFrame);
        }
        if inner.sequence != self.receive_sequence {
            self.closed = true;
            return Err(MessageError::SequenceMismatch);
        }
        if matches!(inner.kind, MessageKind::Rekey | MessageKind::Close)
            && (!inner.metadata.is_empty() || !inner.payload.is_empty())
            || inner.kind == MessageKind::Ping && !inner.payload.is_empty()
        {
            self.closed = true;
            return Err(MessageError::InvalidFrame);
        }
        let latest = now_secs.saturating_add(self.limits.max_clock_skew_secs);
        if inner.sent_at > latest {
            self.closed = true;
            return Err(MessageError::MessageExpired);
        }
        if let Some(max_age) = self.limits.max_message_age_secs {
            let oldest =
                now_secs.saturating_sub(max_age.saturating_add(self.limits.max_clock_skew_secs));
            if inner.sent_at < oldest {
                self.closed = true;
                return Err(MessageError::MessageExpired);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.role)
            .field("session_id", &self.session_id)
            .field("peer", &self.peer)
            .field("peer_authenticated", &self.peer_authenticated)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("send_sequence", &self.send_sequence)
            .field("receive_sequence", &self.receive_sequence)
            .field("send_epoch", &self.send_epoch)
            .field("receive_epoch", &self.receive_epoch)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}
