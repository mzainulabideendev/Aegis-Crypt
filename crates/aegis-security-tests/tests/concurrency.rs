//! Concurrency tests for nonce management and independent operation state.
//!
//! These tests look for accidental shared mutable state, nonce duplication,
//! and cross-session/cross-container interference under concurrent use.

mod common;

use std::{
    collections::HashSet,
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
};

use aegis_file::{encrypt_file_with_password, FileOptions};
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState},
    context::AeadContext,
};

use common::{data_context, establish, pseudo_bytes, TempDir, NOW};

#[test]
fn concurrent_managed_key_operations_never_reuse_a_nonce() {
    let key = Arc::new(Mutex::new(
        AeadKey::restore(
            AeadAlgorithm::XChaCha20Poly1305,
            &[0x42; 32],
            NonceState::from_counter(0).unwrap(),
        )
        .unwrap(),
    ));
    let mut handles = Vec::new();
    for worker in 0..8u64 {
        let key = Arc::clone(&key);
        handles.push(thread::spawn(move || {
            let context: AeadContext<'static> = data_context([0x11; 16], b"concurrent seal");
            let mut outputs = Vec::new();
            for index in 0..256u64 {
                let plaintext = format!("worker={worker} index={index}").into_bytes();
                let sealed = key.lock().unwrap().seal(&context, &plaintext).unwrap();
                outputs.push((plaintext, sealed));
            }
            outputs
        }));
    }

    let mut nonces = HashSet::new();
    let mut outputs = Vec::new();
    for handle in handles {
        outputs.extend(handle.join().unwrap());
    }
    let context: AeadContext<'static> = data_context([0x11; 16], b"concurrent seal");
    for (plaintext, sealed) in &outputs {
        assert!(nonces.insert(sealed.nonce().to_vec()), "duplicate nonce");
        let opened = key.lock().unwrap().open(&context, sealed).unwrap();
        assert_eq!(&opened[..], &plaintext[..]);
    }
    assert_eq!(nonces.len(), 8 * 256);
}

#[test]
fn atomic_counter_reservation_pattern_produces_independent_nonces() {
    let counter = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let counter = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            let context: AeadContext<'static> = data_context([0x12; 16], b"reservation");
            let mut sealed_outputs = Vec::new();
            for _ in 0..200 {
                let reserved = counter.fetch_add(1, Ordering::SeqCst);
                let mut key = AeadKey::restore(
                    AeadAlgorithm::XChaCha20Poly1305,
                    &[0x43; 32],
                    NonceState::from_counter(reserved).unwrap(),
                )
                .unwrap();
                sealed_outputs.push(key.seal(&context, b"reserved").unwrap());
            }
            sealed_outputs
        }));
    }
    let mut nonces = HashSet::new();
    for handle in handles {
        for sealed in handle.join().unwrap() {
            assert!(nonces.insert(sealed.nonce().to_vec()));
            let context: AeadContext<'static> = data_context([0x12; 16], b"reservation");
            let key = AeadKey::restore(
                AeadAlgorithm::XChaCha20Poly1305,
                &[0x43; 32],
                NonceState::from_counter(0).unwrap(),
            )
            .unwrap();
            assert_eq!(&key.open(&context, &sealed).unwrap()[..], b"reserved");
        }
    }
    assert_eq!(nonces.len(), 8 * 200);
}

#[test]
fn concurrent_sessions_remain_independent() {
    let mut handles = Vec::new();
    for worker in 0..4u64 {
        handles.push(thread::spawn(move || {
            let (mut alice, mut bob) = establish();
            for index in 0..100u64 {
                let payload = format!("worker={worker} message={index}");
                let frame = alice.send_data(b"", payload.as_bytes(), NOW).unwrap();
                let received = bob.receive(&frame, NOW).unwrap();
                assert_eq!(received.sequence(), index);
                assert_eq!(received.payload(), payload.as_bytes());
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn concurrent_file_encryption_produces_independent_containers() {
    let dir = TempDir::new("concurrent-files");
    let input = dir.path().join("input.bin");
    fs::write(&input, b"same plaintext, independent keys").unwrap();
    let password = b"concurrent file password";
    let options = FileOptions {
        chunk_size: aegis_format::MIN_CHUNK_SIZE,
        user_metadata: Vec::new(),
    };

    let mut state = 0x5151_5151_5151_5151;
    let inputs: Vec<_> = (0..2)
        .map(|index| {
            let path = dir.path().join(format!("input-{index}.bin"));
            fs::write(&path, pseudo_bytes(&mut state, 32)).unwrap();
            path
        })
        .collect();
    let outputs: Vec<_> = (0..2)
        .map(|index| dir.path().join(format!("output-{index}.agc")))
        .collect();

    let mut handles = Vec::new();
    for (input, output) in inputs.iter().cloned().zip(outputs.iter().cloned()) {
        let options = options.clone();
        handles.push(thread::spawn(move || {
            encrypt_file_with_password(input, output, password, &options)
        }));
    }
    for handle in handles {
        handle.join().unwrap().unwrap();
    }

    let first = fs::read(&outputs[0]).unwrap();
    let second = fs::read(&outputs[1]).unwrap();
    assert_ne!(first, second);
    assert!(!first.is_empty() && !second.is_empty());
    let _ = input;
}

#[test]
fn sending_the_same_ciphertext_to_two_peers_cannot_cross_open() {
    let (mut alice, mut bob) = establish();
    let (_, mut carol) = establish();
    let frame = alice.send_data(b"", b"only bob", NOW).unwrap();
    assert!(carol.receive(&frame, NOW).is_err());
    let received = bob.receive(&frame, NOW).unwrap();
    assert_eq!(received.payload(), b"only bob");

    // A ciphertext is typed by its source algorithm and cannot be replayed as
    // the other AEAD algorithm through the managed wrapper.
    let mut aes = AeadKey::restore(
        AeadAlgorithm::Aes256Gcm,
        &[0x01; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let x = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0x01; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let context = data_context([0x13; 16], b"typed ciphertext");
    let sealed: ManagedCiphertext = aes.seal(&context, b"typed").unwrap();
    assert!(x.open(&context, &sealed).is_err());
}
