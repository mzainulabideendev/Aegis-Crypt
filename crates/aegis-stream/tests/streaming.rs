//! End-to-end tests for authenticated streaming transfers.

use aegis_message::{Handshake, Identity, PeerTrust, Session, SessionConfig, SessionLimits};
use aegis_stream::{
    StreamError, StreamReceiver, StreamSender, DEFAULT_CHUNK_SIZE, MAX_CHUNK_PAYLOAD,
};

const NOW: u64 = 1_700_000_000;

fn establish() -> (Session, Session) {
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let initiator_public = initiator_id.public();
    let responder_public = responder_id.public();
    let mut initiator = Handshake::start_initiator(SessionConfig::new(
        initiator_id,
        PeerTrust::Pinned(responder_public),
    ))
    .unwrap();
    let mut responder = Handshake::start_responder(SessionConfig::new(
        responder_id,
        PeerTrust::Pinned(initiator_public),
    ))
    .unwrap();

    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();

    (
        initiator.finish(NOW).unwrap(),
        responder.finish(NOW).unwrap(),
    )
}

fn deliver(receiver: &mut Session, frame: &[u8]) -> aegis_message::ReceivedMessage {
    receiver.receive(frame, NOW).unwrap()
}

#[test]
fn multi_chunk_transfer_roundtrips_in_order() {
    let (mut alice, mut bob) = establish();
    let payload: Vec<u8> = (0..(DEFAULT_CHUNK_SIZE * 2 + 123))
        .map(|index| (index % 251) as u8)
        .collect();
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();

    let frames = sender
        .send_all(&mut alice, &payload, DEFAULT_CHUNK_SIZE, NOW)
        .unwrap();
    assert_eq!(frames.len(), 3);
    assert!(sender.is_finished());

    let mut received = Vec::new();
    for frame in &frames {
        let message = deliver(&mut bob, frame);
        received.extend_from_slice(&receiver.accept(&message).unwrap());
    }
    assert_eq!(received, payload);
    assert!(receiver.is_complete());
    receiver.verify_complete().unwrap();
    assert_eq!(receiver.total_len(), Some(payload.len() as u64));
}

#[test]
fn empty_transfer_is_a_single_final_chunk() {
    let (mut alice, mut bob) = establish();
    let mut sender = StreamSender::new(Some(0)).unwrap();
    let mut receiver = StreamReceiver::new(*sender.stream_id(), Some(0)).unwrap();

    let frames = sender
        .send_all(&mut alice, &[], DEFAULT_CHUNK_SIZE, NOW)
        .unwrap();
    assert_eq!(frames.len(), 1);
    let message = deliver(&mut bob, &frames[0]);
    assert!(receiver.accept(&message).unwrap().is_empty());
    assert!(receiver.is_complete());
    receiver.verify_complete().unwrap();
}

#[test]
fn duplicate_and_out_of_order_chunks_are_rejected() {
    let (mut alice, mut bob) = establish();
    let payload = vec![7u8; DEFAULT_CHUNK_SIZE + 10];
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();
    let frames = sender
        .send_all(&mut alice, &payload, DEFAULT_CHUNK_SIZE, NOW)
        .unwrap();

    let first = deliver(&mut bob, &frames[0]);
    let second = deliver(&mut bob, &frames[1]);

    // Out-of-order: the second chunk is not the expected next index.
    assert_eq!(
        receiver.accept(&second).unwrap_err(),
        StreamError::UnexpectedChunk
    );
    assert!(receiver.accept(&first).is_ok());
    assert_eq!(
        receiver.accept(&first).unwrap_err(),
        StreamError::UnexpectedChunk
    );
    assert!(receiver.accept(&second).is_ok());
    receiver.verify_complete().unwrap();
}

#[test]
fn truncated_transfer_is_detected() {
    let (mut alice, mut bob) = establish();
    let payload = [3u8; 64];
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();

    let frame = sender
        .send_chunk(&mut alice, &payload[..32], false, NOW)
        .unwrap();
    let message = deliver(&mut bob, &frame);
    assert_eq!(receiver.accept(&message).unwrap().len(), 32);
    assert!(!receiver.is_complete());
    assert_eq!(
        receiver.verify_complete().unwrap_err(),
        StreamError::Truncated
    );
}

#[test]
fn wrong_stream_and_length_mismatch_are_rejected() {
    let (mut alice, mut bob) = establish();
    let payload = b"stream identity matters".to_vec();
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let frame = sender.send_chunk(&mut alice, &payload, true, NOW).unwrap();
    let message = deliver(&mut bob, &frame);

    let mut wrong_stream = StreamReceiver::new([0xAB; 16], None).unwrap();
    assert_eq!(
        wrong_stream.accept(&message).unwrap_err(),
        StreamError::WrongStream
    );

    let mut wrong_length =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64 + 1)).unwrap();
    assert_eq!(
        wrong_length.accept(&message).unwrap_err(),
        StreamError::LengthMismatch
    );

    // A receiver that requires an exact length rejects an unknown-length sender.
    let mut unknown_sender = StreamSender::new(None).unwrap();
    let frame = unknown_sender
        .send_chunk(&mut alice, b"x", false, NOW)
        .unwrap();
    let message = deliver(&mut bob, &frame);
    let mut known = StreamReceiver::new(*unknown_sender.stream_id(), Some(2)).unwrap();
    assert_eq!(
        known.accept(&message).unwrap_err(),
        StreamError::LengthMismatch
    );
}

#[test]
fn sender_rejects_final_chunk_with_wrong_total() {
    let (mut alice, _bob) = establish();
    let mut sender = StreamSender::new(Some(10)).unwrap();
    assert_eq!(
        sender
            .send_chunk(&mut alice, b"short", true, NOW)
            .unwrap_err(),
        StreamError::LengthMismatch
    );
    assert_eq!(
        sender
            .send_chunk(&mut alice, &[0u8; 10], false, NOW)
            .unwrap_err(),
        StreamError::LengthMismatch
    );
}

#[test]
fn interrupted_transfer_resumes_at_the_receiver_position() {
    let (mut alice, mut bob) = establish();
    let payload: Vec<u8> = (0..200u16).map(|value| value as u8).collect();
    let sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();

    let mut received = Vec::new();
    let mut interrupted_sender = sender;
    let stream_id = *interrupted_sender.stream_id();
    for chunk in payload[..100].chunks(40) {
        let frame = interrupted_sender
            .send_chunk(&mut alice, chunk, false, NOW)
            .unwrap();
        let message = deliver(&mut bob, &frame);
        received.extend_from_slice(&receiver.accept(&message).unwrap());
    }
    assert_eq!(received, payload[..100]);
    assert!(!interrupted_sender.is_finished());
    drop(alice);
    drop(bob);

    // Continue over a newly authenticated session; the receiver's progress
    // checkpoint is application state and is not reset with the transport.
    let (mut alice, mut bob) = establish();
    let mut resumed_sender = StreamSender::resume(
        stream_id,
        receiver.next_index(),
        receiver.next_offset(),
        Some(payload.len() as u64),
    )
    .unwrap();
    let frames = resumed_sender
        .send_all(&mut alice, &payload[100..], 40, NOW)
        .unwrap();
    for frame in &frames {
        let message = deliver(&mut bob, frame);
        received.extend_from_slice(&receiver.accept(&message).unwrap());
    }
    assert_eq!(received, payload);
    receiver.verify_complete().unwrap();
}

#[test]
fn live_stream_with_unknown_total_uses_final_flag() {
    let (mut alice, mut bob) = establish();
    let mut sender = StreamSender::new(None).unwrap();
    let mut receiver = StreamReceiver::new(*sender.stream_id(), None).unwrap();

    for (index, chunk) in [b"part-a".as_slice(), b"part-b".as_slice()]
        .into_iter()
        .enumerate()
    {
        let final_chunk = index == 1;
        let frame = sender
            .send_chunk(&mut alice, chunk, final_chunk, NOW)
            .unwrap();
        let message = deliver(&mut bob, &frame);
        assert_eq!(receiver.accept(&message).unwrap(), chunk);
    }
    receiver.verify_complete().unwrap();
    assert_eq!(receiver.total_len(), None);
}

#[test]
fn oversized_chunk_is_rejected_locally() {
    let (mut alice, _bob) = establish();
    let mut sender = StreamSender::new(None).unwrap();
    let oversized = vec![0u8; MAX_CHUNK_PAYLOAD + 1];
    assert_eq!(
        sender
            .send_chunk(&mut alice, &oversized, true, NOW)
            .unwrap_err(),
        StreamError::ResourceLimit
    );
}

#[test]
fn empty_nonfinal_chunks_are_rejected_without_advancing_sender() {
    let (mut alice, _bob) = establish();
    let mut sender = StreamSender::new(Some(10)).unwrap();
    assert_eq!(
        sender.send_chunk(&mut alice, &[], false, NOW).unwrap_err(),
        StreamError::InvalidChunk
    );
    assert_eq!(sender.next_index(), 0);
    assert_eq!(sender.next_offset(), 0);
}

#[test]
fn resume_checkpoints_reject_unrepresentable_lengths_and_offsets() {
    assert!(matches!(
        StreamSender::new(Some(u64::MAX)),
        Err(StreamError::ResourceLimit)
    ));
    assert!(matches!(
        StreamSender::resume([1; 16], 4, 11, Some(10)),
        Err(StreamError::LengthMismatch)
    ));
    assert!(matches!(
        StreamReceiver::resume([1; 16], 4, 11, Some(10)),
        Err(StreamError::LengthMismatch)
    ));
    assert!(matches!(
        StreamReceiver::new([1; 16], Some(u64::MAX)),
        Err(StreamError::ResourceLimit)
    ));
}

#[test]
fn session_expiry_is_surfaced_as_a_messaging_error() {
    let limits = SessionLimits {
        max_age_secs: 5,
        ..SessionLimits::default()
    }
    .validate()
    .unwrap();
    let initiator_id = Identity::generate().unwrap();
    let responder_id = Identity::generate().unwrap();
    let mut initiator = Handshake::start_initiator(
        SessionConfig::new(initiator_id, PeerTrust::Pinned(responder_id.public()))
            .with_limits(limits)
            .unwrap(),
    )
    .unwrap();
    let mut responder = Handshake::start_responder(
        SessionConfig::new(responder_id, PeerTrust::Unverified)
            .with_limits(limits)
            .unwrap(),
    )
    .unwrap();
    let msg1 = initiator.write_message().unwrap();
    responder.read_message(&msg1).unwrap();
    let msg2 = responder.write_message().unwrap();
    initiator.read_message(&msg2).unwrap();
    let msg3 = initiator.write_message().unwrap();
    responder.read_message(&msg3).unwrap();
    let mut initiator = initiator.finish(NOW).unwrap();
    let _responder = responder.finish(NOW).unwrap();

    let mut sender = StreamSender::new(Some(1)).unwrap();
    let result = sender.send_chunk(&mut initiator, b"x", true, NOW + 5);
    assert!(matches!(
        result,
        Err(StreamError::Message(
            aegis_message::MessageError::SessionExpired
        ))
    ));
}
