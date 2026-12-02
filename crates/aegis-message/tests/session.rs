//! End-to-end tests for the secure messaging profile.
//!
//! These exercise handshake, authentication, replay, ordering, expiry,
//! rotation, downgrade, and truncation behaviour through the public API.

use aegis_message::{
    Handshake, Identity, IdentityPublicKey, MessageError, MessageKind, PeerTrust, Session,
    SessionConfig, SessionLimits, WIRE_VERSION,
};

const NOW: u64 = 1_700_000_000;

fn limited(max_age_secs: u64, rekey_after_messages: u64) -> SessionLimits {
    SessionLimits {
        max_age_secs,
        rekey_after_messages,
        ..SessionLimits::default()
    }
    .validate()
    .unwrap()
}

fn config(identity: &Identity, peer: IdentityPublicKey, limits: SessionLimits) -> SessionConfig {
    SessionConfig::new(identity.clone(), PeerTrust::Pinned(peer))
        .with_limits(limits)
        .unwrap()
}

/// Drives a full XX handshake and returns both established sessions.
fn establish_with_limits(limits: SessionLimits) -> (Session, Session) {
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator =
        Handshake::start_initiator(config(&initiator_id, responder_id.public(), limits)).unwrap();
    let mut responder =
        Handshake::start_responder(config(&responder_id, initiator_id.public(), limits)).unwrap();

    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();

    let initiator = initiator.finish(NOW).unwrap();
    let responder = responder.finish(NOW).unwrap();
    (initiator, responder)
}

fn establish() -> (Session, Session) {
    establish_with_limits(SessionLimits::default())
}

#[test]
fn session_roundtrip_binds_metadata_and_identities() {
    let (mut alice, mut bob) = establish();
    assert!(alice.peer_authenticated());
    assert!(bob.peer_authenticated());
    assert_eq!(alice.session_id(), bob.session_id());
    assert_eq!(alice.channel_binding(), bob.channel_binding());
    assert_eq!(alice.peer_public_key(), bob.local_public_key());
    assert_eq!(bob.peer_public_key(), alice.local_public_key());

    let frame = alice
        .send_data(b"content-type:text/plain", b"hello bob", NOW)
        .unwrap();
    let message = bob.receive(&frame, NOW).unwrap();
    assert_eq!(message.kind(), MessageKind::Data);
    assert_eq!(message.sequence(), 0);
    assert_eq!(message.metadata(), b"content-type:text/plain");
    assert_eq!(message.payload(), b"hello bob");
    assert_eq!(message.epoch(), 0);
    assert_eq!(alice.send_sequence(), 1);
    assert_eq!(bob.receive_sequence(), 1);

    // The reverse direction is independent and starts at sequence zero.
    let frame = bob.send_data(b"", b"hi alice", NOW).unwrap();
    let message = alice.receive(&frame, NOW).unwrap();
    assert_eq!(message.sequence(), 0);
    assert_eq!(message.payload(), b"hi alice");
}

#[test]
fn replayed_frame_is_rejected() {
    let (mut alice, mut bob) = establish();
    let frame = alice.send_data(b"", b"once", NOW).unwrap();
    assert_eq!(bob.receive(&frame, NOW).unwrap().payload(), b"once");
    // Replaying the same ciphertext fails authentication because the transport
    // nonce has advanced; it is never accepted twice.
    assert_eq!(
        bob.receive(&frame, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );
}

#[test]
fn reordering_is_rejected_without_poisoning_the_stream() {
    let (mut alice, mut bob) = establish();
    let first = alice.send_data(b"", b"one", NOW).unwrap();
    let second = alice.send_data(b"", b"two", NOW).unwrap();

    // Delivering the second frame first fails authentication and does not
    // consume the nonce, so the correct frame still succeeds afterwards.
    assert_eq!(
        bob.receive(&second, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );
    assert_eq!(bob.receive(&first, NOW).unwrap().payload(), b"one");
    assert_eq!(bob.receive(&second, NOW).unwrap().payload(), b"two");
}

#[test]
fn tampered_ciphertext_and_truncation_are_rejected() {
    let (mut alice, mut bob) = establish();
    let frame = alice.send_data(b"", b"authentic", NOW).unwrap();

    let mut tampered = frame.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        bob.receive(&tampered, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );

    assert_eq!(
        bob.receive(&frame[..frame.len() - 1], NOW).unwrap_err(),
        MessageError::InvalidFrame
    );

    // The untouched frame still authenticates after the rejected attempts.
    assert_eq!(bob.receive(&frame, NOW).unwrap().payload(), b"authentic");
}

#[test]
fn wrong_pinned_identity_fails_the_handshake() {
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let wrong = IdentityPublicKey::from_bytes([0x42; 32]);
    let mut initiator =
        Handshake::start_initiator(SessionConfig::new(initiator_id, PeerTrust::Pinned(wrong)))
            .unwrap();
    let mut responder =
        Handshake::start_responder(SessionConfig::new(responder_id, PeerTrust::Unverified))
            .unwrap();

    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();

    assert_eq!(
        initiator.finish(NOW).unwrap_err(),
        MessageError::TrustFailure
    );
}

#[test]
fn unverified_peer_is_reported_as_unauthenticated() {
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator =
        Handshake::start_initiator(SessionConfig::new(initiator_id, PeerTrust::Unverified))
            .unwrap();
    let mut responder =
        Handshake::start_responder(SessionConfig::new(responder_id, PeerTrust::Unverified))
            .unwrap();

    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();

    let session = initiator.finish(NOW).unwrap();
    assert!(!session.peer_authenticated());
}

#[test]
fn version_downgrade_is_rejected() {
    let (mut alice, mut bob) = establish();
    let frame = alice.send_data(b"", b"payload", NOW).unwrap();
    let mut downgraded = frame.clone();
    downgraded[8] = WIRE_VERSION + 1;
    assert_eq!(
        bob.receive(&downgraded, NOW).unwrap_err(),
        MessageError::UnsupportedVersion
    );

    // A handshake frame with a future version is rejected before Noise runs.
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator = Handshake::start_initiator(SessionConfig::new(
        initiator_id,
        PeerTrust::Pinned(responder_id.public()),
    ))
    .unwrap();
    let mut responder =
        Handshake::start_responder(SessionConfig::new(responder_id, PeerTrust::Unverified))
            .unwrap();
    let mut msg1 = initiator.write_message().unwrap();
    msg1[8] = WIRE_VERSION + 1;
    assert_eq!(
        responder.read_message(&msg1).unwrap_err(),
        MessageError::UnsupportedVersion
    );
}

#[test]
fn session_expiry_blocks_send_and_receive() {
    let limits = limited(5, 100);
    let (mut alice, mut bob) = establish_with_limits(limits);
    let frame = alice.send_data(b"", b"before", NOW).unwrap();
    assert!(bob.receive(&frame, NOW + 4).is_ok());

    let after = NOW + 5;
    assert_eq!(
        alice.send_data(b"", b"after", after).unwrap_err(),
        MessageError::SessionExpired
    );
    let frame = alice.send_data(b"", b"last", NOW + 4).unwrap();
    assert_eq!(
        bob.receive(&frame, after).unwrap_err(),
        MessageError::SessionExpired
    );
}

#[test]
fn explicit_key_rotation_advances_epochs() {
    let (mut alice, mut bob) = establish();
    let pre = alice.send_data(b"", b"before-rotation", NOW).unwrap();
    assert_eq!(bob.receive(&pre, NOW).unwrap().epoch(), 0);

    let rekey = alice.rotate_send_key(NOW).unwrap();
    assert_eq!(alice.send_epoch(), 1);
    let message = bob.receive(&rekey, NOW).unwrap();
    assert_eq!(message.kind(), MessageKind::Rekey);
    assert_eq!(bob.receive_epoch(), 1);

    let post = alice.send_data(b"", b"after-rotation", NOW).unwrap();
    let message = bob.receive(&post, NOW).unwrap();
    assert_eq!(message.epoch(), 1);
    assert_eq!(message.payload(), b"after-rotation");
}

#[test]
fn close_message_closes_the_peer() {
    let (mut alice, mut bob) = establish();
    let frame = alice.send_close(NOW).unwrap();
    assert!(alice.is_closed());
    let message = bob.receive(&frame, NOW).unwrap();
    assert_eq!(message.kind(), MessageKind::Close);
    assert!(bob.is_closed());
    assert_eq!(
        bob.receive(&frame, NOW).unwrap_err(),
        MessageError::SessionClosed
    );
}

#[test]
fn frames_from_another_session_are_rejected() {
    let (mut alice, _bob) = establish();
    let (mut other, mut carol) = establish();
    let frame = alice.send_data(b"", b"wrong session", NOW).unwrap();
    assert_eq!(
        carol.receive(&frame, NOW).unwrap_err(),
        MessageError::WrongSession
    );
    let frame = other.send_data(b"", b"right session", NOW).unwrap();
    assert!(carol.receive(&frame, NOW).is_ok());
}

#[test]
fn psk_handshake_roundtrip() {
    use aegis_message::PresharedKey;

    let psk = PresharedKey::generate().unwrap();
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator = Handshake::start_initiator(
        SessionConfig::new(
            initiator_id.clone(),
            PeerTrust::Pinned(responder_id.public()),
        )
        .with_psk(psk.clone()),
    )
    .unwrap();
    let mut responder = Handshake::start_responder(
        SessionConfig::new(responder_id, PeerTrust::Pinned(initiator_id.public())).with_psk(psk),
    )
    .unwrap();

    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();

    let mut initiator = initiator.finish(NOW).unwrap();
    let mut responder = responder.finish(NOW).unwrap();
    let frame = initiator.send_data(b"", b"psk ok", NOW).unwrap();
    assert_eq!(responder.receive(&frame, NOW).unwrap().payload(), b"psk ok");
}
