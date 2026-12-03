//! Adversarial tests for the secure-messaging protocol state machine.
//!
//! Covers empty messages, replay, reordering, truncation, downgrade, session
//! identity binding, close semantics, rotation, resource limits, expiry, and
//! malformed-frame robustness through the public API.

mod common;

use aegis_message::{
    Handshake, Identity, MessageError, MessageKind, PeerTrust, SessionConfig, SessionLimits,
    MAX_APPLICATION_PAYLOAD, WIRE_VERSION,
};

use common::{establish_with_limits, NOW};

fn limited(limits: SessionLimits) -> (aegis_message::Session, aegis_message::Session) {
    establish_with_limits(limits.validate().unwrap())
}

#[test]
fn empty_payload_roundtrips_and_size_limits_fail_closed() {
    let (mut alice, mut bob) = common::establish();
    let frame = alice.send_data(b"", b"", NOW).unwrap();
    let message = bob.receive(&frame, NOW).unwrap();
    assert_eq!(message.kind(), MessageKind::Data);
    assert!(message.metadata().is_empty());
    assert!(message.payload().is_empty());
    assert_eq!(message.sequence(), 0);

    let oversized_metadata = vec![0u8; 1025];
    assert_eq!(
        alice.send_data(&oversized_metadata, b"x", NOW),
        Err(MessageError::ResourceLimit)
    );
    let oversized_payload = vec![0u8; MAX_APPLICATION_PAYLOAD + 1];
    assert_eq!(
        alice.send_data(b"", &oversized_payload, NOW),
        Err(MessageError::ResourceLimit)
    );

    // Rejected local sends must not consume a sequence number.
    assert_eq!(alice.send_sequence(), 1);
    let frame = alice.send_data(b"", b"still works", NOW).unwrap();
    assert_eq!(bob.receive(&frame, NOW).unwrap().sequence(), 1);
}

#[test]
fn replay_reordering_truncation_and_downgrade_are_rejected() {
    let (mut alice, mut bob) = common::establish();
    let first = alice.send_data(b"", b"one", NOW).unwrap();
    let second = alice.send_data(b"", b"two", NOW).unwrap();

    // Reordering: the second ciphertext does not authenticate at the expected
    // Noise nonce and leaves the receiver able to process the first frame.
    assert_eq!(
        bob.receive(&second, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );
    assert_eq!(bob.receive(&first, NOW).unwrap().payload(), b"one");
    assert_eq!(bob.receive(&second, NOW).unwrap().payload(), b"two");
    // Exact replay of an already consumed frame fails authentication.
    assert_eq!(
        bob.receive(&second, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );

    let frame = alice.send_data(b"", b"truncate me", NOW).unwrap();
    assert_eq!(
        bob.receive(&frame[..frame.len() - 1], NOW).unwrap_err(),
        MessageError::InvalidFrame
    );
    let mut downgraded = frame.clone();
    downgraded[8] = WIRE_VERSION + 1;
    assert_eq!(
        bob.receive(&downgraded, NOW).unwrap_err(),
        MessageError::UnsupportedVersion
    );
    let mut tampered = frame;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        bob.receive(&tampered, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );
}

#[test]
fn wrong_session_and_close_state_fail_closed() {
    let (mut alice, mut bob) = common::establish();
    let (_other_alice, mut other_bob) = common::establish();
    let frame = alice.send_data(b"", b"for bob only", NOW).unwrap();
    assert_eq!(
        other_bob.receive(&frame, NOW).unwrap_err(),
        MessageError::WrongSession
    );
    assert_eq!(bob.receive(&frame, NOW).unwrap().payload(), b"for bob only");

    let close = alice.send_close(NOW).unwrap();
    assert_eq!(bob.receive(&close, NOW).unwrap().kind(), MessageKind::Close);
    assert!(bob.is_closed());
    assert_eq!(
        bob.receive(&close, NOW).unwrap_err(),
        MessageError::SessionClosed
    );
    assert_eq!(
        bob.send_data(b"", b"after close", NOW).unwrap_err(),
        MessageError::SessionClosed
    );
}

#[test]
fn rotation_advances_epoch_and_invalidates_pre_rotation_frames() {
    let (mut alice, mut bob) = common::establish();
    let before_rekey = alice.send_data(b"", b"before rekey", NOW).unwrap();
    assert_eq!(
        bob.receive(&before_rekey, NOW).unwrap().payload(),
        b"before rekey"
    );

    let rekey = alice.rotate_send_key(NOW).unwrap();
    let control = bob.receive(&rekey, NOW).unwrap();
    assert_eq!(control.kind(), MessageKind::Rekey);
    assert_eq!(control.epoch(), 1);
    assert_eq!(bob.receive_epoch(), 1);

    // Replaying a frame from the retired epoch no longer authenticates.
    assert_eq!(
        bob.receive(&before_rekey, NOW).unwrap_err(),
        MessageError::AuthenticationFailed
    );

    let after = alice.send_data(b"", b"after rekey", NOW).unwrap();
    let message = bob.receive(&after, NOW).unwrap();
    assert_eq!(message.epoch(), 1);
    assert_eq!(message.payload(), b"after rekey");
}

#[test]
fn rekey_threshold_blocks_application_data_until_rotation() {
    let limits = SessionLimits {
        rekey_after_messages: 2,
        ..SessionLimits::default()
    };
    let (mut alice, mut bob) = limited(limits);
    for value in [b"one".as_slice(), b"two".as_slice()] {
        let frame = alice.send_data(b"", value, NOW).unwrap();
        assert_eq!(bob.receive(&frame, NOW).unwrap().payload(), value);
    }
    assert_eq!(
        alice.send_data(b"", b"three", NOW).unwrap_err(),
        MessageError::RekeyRequired
    );

    let rekey = alice.rotate_send_key(NOW).unwrap();
    assert_eq!(bob.receive(&rekey, NOW).unwrap().kind(), MessageKind::Rekey);
    let frame = alice.send_data(b"", b"three", NOW).unwrap();
    assert_eq!(bob.receive(&frame, NOW).unwrap().payload(), b"three");
}

#[test]
fn message_age_skew_and_session_expiry_are_enforced() {
    let limits = SessionLimits {
        max_age_secs: 20,
        max_message_age_secs: Some(5),
        max_clock_skew_secs: 1,
        ..SessionLimits::default()
    };
    let (mut alice, mut bob) = limited(limits);
    let frame = alice.send_data(b"", b"stale", NOW).unwrap();
    assert_eq!(
        bob.receive(&frame, NOW + 10).unwrap_err(),
        MessageError::MessageExpired
    );

    let (mut alice, mut bob) = limited(limits);
    let frame = alice.send_data(b"", b"last valid", NOW + 19).unwrap();
    assert_eq!(
        bob.receive(&frame, NOW + 20).unwrap_err(),
        MessageError::SessionExpired
    );
    assert_eq!(
        alice.send_data(b"", b"too late", NOW + 20).unwrap_err(),
        MessageError::SessionExpired
    );
}

#[test]
fn malformed_frame_corpus_never_panics_and_does_not_poison_valid_frames() {
    let (mut alice, mut bob) = common::establish();
    let frame = alice.send_data(b"", b"survives mutation", NOW).unwrap();

    for length in 0..frame.len() {
        let _ = bob.receive(&frame[..length], NOW);
    }
    for index in 0..frame.len() {
        for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
            if frame[index] == value {
                // Setting a byte to its existing value is not a mutation and
                // would legitimately consume the frame.
                continue;
            }
            let mut candidate = frame.clone();
            candidate[index] = value;
            assert!(
                bob.receive(&candidate, NOW).is_err(),
                "one-byte mutation {index}->{value:#04x} was accepted"
            );
        }
    }

    // Authentication failures and routing errors must not consume the expected
    // transport nonce, so the untouched frame still authenticates.
    let message = bob.receive(&frame, NOW).unwrap();
    assert_eq!(message.payload(), b"survives mutation");
}

#[test]
fn handshake_state_and_version_checks_fail_closed() {
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator = Handshake::start_initiator(SessionConfig::new(
        initiator_id,
        PeerTrust::Pinned(responder_id.public()),
    ))
    .unwrap();
    let mut responder = Handshake::start_responder(SessionConfig::new(
        responder_id,
        PeerTrust::Pinned(initiator.local_public_key()),
    ))
    .unwrap();

    assert_eq!(
        responder.write_message().unwrap_err(),
        MessageError::InvalidState
    );
    let msg1 = initiator.write_message().unwrap();
    assert_eq!(
        initiator.write_message().unwrap_err(),
        MessageError::InvalidState
    );

    let mut downgraded = msg1.clone();
    downgraded[8] = WIRE_VERSION + 1;
    assert_eq!(
        responder.read_message(&downgraded).unwrap_err(),
        MessageError::UnsupportedVersion
    );

    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();
    assert!(initiator.is_finished());
    assert!(responder.is_finished());
}
