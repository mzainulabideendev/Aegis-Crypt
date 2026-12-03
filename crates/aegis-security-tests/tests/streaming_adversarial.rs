//! Adversarial tests for ordered, authenticated streaming.
//!
//! Stream chunk headers travel inside an authenticated messaging payload. These
//! tests exercise truncation, duplication, reordering, length binding, final
//! chunk enforcement, and checkpoint resume through the public API.

mod common;

use aegis_message::{ReceivedMessage, Session};
use aegis_stream::{
    StreamError, StreamReceiver, StreamSender, DEFAULT_CHUNK_SIZE, MAX_CHUNK_PAYLOAD,
};

use common::{establish, NOW};

fn deliver(session: &mut Session, frame: &[u8]) -> ReceivedMessage {
    session.receive(frame, NOW).unwrap()
}

#[test]
fn empty_stream_is_exactly_one_final_chunk() {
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
    assert_eq!(
        receiver.accept(&message).unwrap_err(),
        StreamError::AlreadyFinished
    );
}

#[test]
fn truncated_stream_and_missing_final_chunk_are_detected() {
    let (mut alice, mut bob) = establish();
    let payload = vec![0x3Cu8; DEFAULT_CHUNK_SIZE + 17];
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();

    let frame = sender
        .send_chunk(&mut alice, &payload[..100], false, NOW)
        .unwrap();
    let message = deliver(&mut bob, &frame);
    assert_eq!(receiver.accept(&message).unwrap().len(), 100);
    assert!(!receiver.is_complete());
    assert_eq!(
        receiver.verify_complete().unwrap_err(),
        StreamError::Truncated
    );
}

#[test]
fn duplicate_and_out_of_order_chunks_do_not_advance_receiver_state() {
    let (mut alice, mut bob) = establish();
    let payload = vec![0x7Eu8; DEFAULT_CHUNK_SIZE + 10];
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let mut receiver =
        StreamReceiver::new(*sender.stream_id(), Some(payload.len() as u64)).unwrap();
    let frames = sender
        .send_all(&mut alice, &payload, DEFAULT_CHUNK_SIZE, NOW)
        .unwrap();
    assert_eq!(frames.len(), 2);

    let first = deliver(&mut bob, &frames[0]);
    let second = deliver(&mut bob, &frames[1]);

    assert_eq!(
        receiver.accept(&second).unwrap_err(),
        StreamError::UnexpectedChunk
    );
    assert_eq!(receiver.next_index(), 0);
    assert!(receiver.accept(&first).is_ok());
    assert_eq!(
        receiver.accept(&first).unwrap_err(),
        StreamError::UnexpectedChunk
    );
    assert!(receiver.accept(&second).is_ok());
    receiver.verify_complete().unwrap();
}

#[test]
fn stream_identifier_length_and_final_chunk_are_bound() {
    let (mut alice, mut bob) = establish();
    let payload = b"bound stream".to_vec();
    let mut sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let frame = sender.send_chunk(&mut alice, &payload, true, NOW).unwrap();
    let message = deliver(&mut bob, &frame);

    let mut wrong_stream = StreamReceiver::new([0xEE; 16], None).unwrap();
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

    assert_eq!(
        sender
            .send_chunk(&mut alice, b"again", true, NOW)
            .unwrap_err(),
        StreamError::AlreadyFinished
    );
}

#[test]
fn sender_and_receiver_reject_invalid_length_configurations() {
    let (mut alice, mut bob) = establish();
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

    let mut other = StreamSender::new(Some(1)).unwrap();
    let frame = other.send_chunk(&mut alice, b"x", true, NOW).unwrap();
    let message = deliver(&mut bob, &frame);
    let mut wrong = StreamReceiver::new([0; 16], Some(0)).unwrap();
    assert_eq!(
        wrong.accept(&message).unwrap_err(),
        StreamError::WrongStream
    );
}

#[test]
fn resume_checkpoints_are_validated_and_resume_preserves_continuity() {
    assert!(matches!(
        StreamReceiver::resume([0; 16], 0, 11, Some(10)),
        Err(StreamError::LengthMismatch)
    ));
    assert!(matches!(
        StreamReceiver::resume([0; 16], u64::MAX, 0, None),
        Err(StreamError::ResourceLimit)
    ));
    assert!(matches!(
        StreamSender::resume([0; 16], 0, 0, Some(u64::MAX)),
        Err(StreamError::ResourceLimit)
    ));

    let (mut alice, mut bob) = establish();
    let payload: Vec<u8> = (0..200u16).map(|value| value as u8).collect();
    let sender = StreamSender::new(Some(payload.len() as u64)).unwrap();
    let stream_id = *sender.stream_id();
    let mut receiver = StreamReceiver::new(stream_id, Some(payload.len() as u64)).unwrap();

    let mut received = Vec::new();
    let mut interrupted = sender;
    for chunk in payload[..100].chunks(40) {
        let frame = interrupted
            .send_chunk(&mut alice, chunk, false, NOW)
            .unwrap();
        let message = deliver(&mut bob, &frame);
        received.extend_from_slice(&receiver.accept(&message).unwrap());
    }
    assert_eq!(received, payload[..100]);
    assert!(!interrupted.is_finished());
    drop(alice);
    drop(bob);

    let (mut alice, mut bob) = establish();
    let mut resumed = StreamSender::resume(
        stream_id,
        receiver.next_index(),
        receiver.next_offset(),
        Some(payload.len() as u64),
    )
    .unwrap();
    let frames = resumed
        .send_all(&mut alice, &payload[100..], 40, NOW)
        .unwrap();
    for frame in frames {
        let message = deliver(&mut bob, &frame);
        received.extend_from_slice(&receiver.accept(&message).unwrap());
    }
    assert_eq!(received, payload);
    receiver.verify_complete().unwrap();
}

#[test]
fn oversized_and_empty_nonfinal_chunks_are_rejected_locally() {
    let (mut alice, _bob) = establish();
    let mut sender = StreamSender::new(None).unwrap();
    let oversized = vec![0u8; MAX_CHUNK_PAYLOAD + 1];
    assert_eq!(
        sender
            .send_chunk(&mut alice, &oversized, false, NOW)
            .unwrap_err(),
        StreamError::ResourceLimit
    );
    assert_eq!(
        sender.send_chunk(&mut alice, b"", false, NOW).unwrap_err(),
        StreamError::InvalidChunk
    );

    let mut zero_chunk = StreamSender::new(Some(10)).unwrap();
    assert_eq!(
        zero_chunk
            .send_all(&mut alice, b"0123456789", 0, NOW)
            .unwrap_err(),
        StreamError::ResourceLimit
    );
}
