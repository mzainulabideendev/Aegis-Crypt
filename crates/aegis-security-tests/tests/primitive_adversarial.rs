//! Adversarial tests for the managed AEAD, AAD context, and key wrapping.
//!
//! These tests check rejection behaviour of the compiled wrappers. A uniform
//! authentication error demonstrates fail-closed control flow; it does not by
//! itself prove constant-time execution or cryptographic security.

mod common;

use std::collections::HashSet;

use aegis_core::FormatVersion;
use aegis_primitives::{
    aead::{
        AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState, MAX_AEAD_PLAINTEXT_LEN,
        MAX_MESSAGES_PER_KEY,
    },
    context::{AeadContext, AeadPurpose, MAX_CONTEXT_METADATA_LEN},
    keywrap::{unwrap_key, wrap_key, KeyWrapContext, WrappedKey},
    PrimitiveError,
};

use common::{data_context, pseudo_bytes, splitmix64};

fn algorithms() -> [AeadAlgorithm; 2] {
    [AeadAlgorithm::XChaCha20Poly1305, AeadAlgorithm::Aes256Gcm]
}

#[test]
fn aead_accepts_empty_plaintext_and_returns_empty_after_authentication() {
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x11; 32], NonceState::from_counter(0).unwrap()).unwrap();
        let context = data_context([1; 16], b"empty message");
        let ciphertext = key.seal(&context, b"").unwrap();
        assert_eq!(ciphertext.ciphertext().len(), algorithm.tag_len());
        assert!(key.open(&context, &ciphertext).unwrap().is_empty());
    }
}

#[test]
fn aead_rejects_every_single_bit_ciphertext_change() {
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x22; 32], NonceState::from_counter(0).unwrap()).unwrap();
        let context = data_context([2; 16], b"bit-flip corpus");
        let sealed = key.seal(&context, b"authenticated payload").unwrap();

        for index in 0..sealed.ciphertext().len() {
            let mut damaged = sealed.ciphertext().to_vec();
            damaged[index] ^= 0x01;
            let candidate =
                ManagedCiphertext::from_parts(algorithm, sealed.nonce(), &damaged).unwrap();
            assert_eq!(
                key.open(&context, &candidate),
                Err(PrimitiveError::AuthenticationFailed),
                "ciphertext byte {index} accepted after one-bit change"
            );
        }
    }
}

#[test]
fn aead_rejects_every_single_bit_nonce_change() {
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x33; 32], NonceState::from_counter(0).unwrap()).unwrap();
        let context = data_context([3; 16], b"nonce corpus");
        let sealed = key.seal(&context, b"nonce bound by decryption").unwrap();

        for index in 0..sealed.nonce().len() {
            let mut nonce = sealed.nonce().to_vec();
            nonce[index] ^= 0x80;
            let candidate =
                ManagedCiphertext::from_parts(algorithm, &nonce, sealed.ciphertext()).unwrap();
            assert_eq!(
                key.open(&context, &candidate),
                Err(PrimitiveError::AuthenticationFailed),
                "nonce byte {index} accepted after one-bit change"
            );
        }
    }
}

#[test]
fn aead_rejects_changed_aad_components() {
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x44; 32], NonceState::from_counter(0).unwrap()).unwrap();
        let context = data_context([4; 16], b"original metadata");
        let sealed = key.seal(&context, b"aad-bound").unwrap();

        let wrong_object = data_context([5; 16], b"original metadata");
        assert_eq!(
            key.open(&wrong_object, &sealed),
            Err(PrimitiveError::AuthenticationFailed)
        );

        let wrong_metadata = data_context([4; 16], b"changed metadata");
        assert_eq!(
            key.open(&wrong_metadata, &sealed),
            Err(PrimitiveError::AuthenticationFailed)
        );

        let wrong_purpose = AeadContext::new(
            FormatVersion::CURRENT,
            AeadPurpose::KeyWrap,
            [4; 16],
            b"original metadata",
        )
        .unwrap();
        assert_eq!(
            key.open(&wrong_purpose, &sealed),
            Err(PrimitiveError::AuthenticationFailed)
        );

        // Contexts for a future format version are refused before any AEAD use.
        let future = FormatVersion::try_new(2, 0).unwrap();
        assert!(matches!(
            AeadContext::new(future, AeadPurpose::Data, [4; 16], b""),
            Err(PrimitiveError::InvalidContext)
        ));
    }
}

#[test]
fn aead_rejects_truncated_and_oversized_ciphertext_boundaries() {
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x55; 32], NonceState::from_counter(0).unwrap()).unwrap();
        let context = data_context([6; 16], b"length corpus");
        let sealed = key.seal(&context, b"length").unwrap();

        assert!(ManagedCiphertext::from_parts(algorithm, sealed.nonce(), &[0; 15]).is_err());
        let truncated = &sealed.ciphertext()[..sealed.ciphertext().len() - 1];
        let candidate =
            ManagedCiphertext::from_parts(algorithm, sealed.nonce(), truncated).unwrap();
        assert_eq!(
            key.open(&context, &candidate),
            Err(PrimitiveError::AuthenticationFailed)
        );

        let mut nonce = sealed.nonce().to_vec();
        nonce.push(0);
        assert!(ManagedCiphertext::from_parts(algorithm, &nonce, sealed.ciphertext()).is_err());

        let oversized = vec![0u8; MAX_AEAD_PLAINTEXT_LEN + algorithm.tag_len() + 1];
        assert!(ManagedCiphertext::from_parts(algorithm, sealed.nonce(), &oversized).is_err());
    }
}

#[test]
fn aead_algorithm_mismatch_is_rejected() {
    let mut aes_key = AeadKey::restore(
        AeadAlgorithm::Aes256Gcm,
        &[0x66; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let x_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0x66; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let context = data_context([7; 16], b"algorithm binding");
    let sealed = aes_key.seal(&context, b"aes only").unwrap();
    assert_eq!(
        x_key.open(&context, &sealed),
        Err(PrimitiveError::AlgorithmMismatch)
    );
}

#[test]
fn nonce_sequence_is_monotonic_and_fails_closed_at_the_limit() {
    let state = NonceState::from_counter(MAX_MESSAGES_PER_KEY - 1).unwrap();
    let mut key = AeadKey::restore(AeadAlgorithm::Aes256Gcm, &[0x77; 32], state).unwrap();
    let context = data_context([8; 16], b"nonce limit");

    let last = key.seal(&context, b"last").unwrap();
    assert_eq!(
        last.nonce(),
        &[0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]
    );
    assert_eq!(key.nonce_state().next_counter(), MAX_MESSAGES_PER_KEY);
    assert_eq!(
        key.seal(&context, b"refused"),
        Err(PrimitiveError::NonceExhausted)
    );
    assert!(NonceState::from_counter(MAX_MESSAGES_PER_KEY + 1).is_err());
}

#[test]
fn aead_nonce_collision_does_not_occur_across_many_operations() {
    let mut state = 0xA11C_E5E1_0000_0001;
    let mut key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0x88; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let mut nonces = HashSet::new();
    for _ in 0..4096 {
        let len = splitmix64(&mut state) as usize % 512;
        let plaintext = pseudo_bytes(&mut state, len);
        let context = data_context([9; 16], b"nonce uniqueness");
        let sealed = key.seal(&context, &plaintext).unwrap();
        assert!(nonces.insert(sealed.nonce().to_vec()));
        assert_eq!(&key.open(&context, &sealed).unwrap()[..], &plaintext[..]);
    }
    assert_eq!(nonces.len(), 4096);
}

#[test]
fn aead_property_roundtrip_and_size_invariant() {
    let mut state = 0xC0DE_1234_5678_9ABC;
    for algorithm in algorithms() {
        let mut key =
            AeadKey::restore(algorithm, &[0x99; 32], NonceState::from_counter(0).unwrap()).unwrap();
        for _ in 0..256 {
            let len = splitmix64(&mut state) as usize % 4096;
            let plaintext = pseudo_bytes(&mut state, len);
            let context = data_context([10; 16], b"property");
            let sealed = key.seal(&context, &plaintext).unwrap();
            assert_eq!(
                sealed.ciphertext().len(),
                plaintext.len() + algorithm.tag_len()
            );
            let opened = key.open(&context, &sealed).unwrap();
            assert_eq!(&opened[..], &plaintext[..]);
        }
    }
}

#[test]
fn context_rejects_oversized_metadata() {
    let metadata = vec![0u8; MAX_CONTEXT_METADATA_LEN + 1];
    assert!(matches!(
        AeadContext::new(
            FormatVersion::CURRENT,
            AeadPurpose::Data,
            [0; 16],
            &metadata
        ),
        Err(PrimitiveError::InvalidContext)
    ));
}

#[test]
fn key_wrapping_binds_object_metadata_and_key() {
    let mut wrapping = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0xAA; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let context =
        KeyWrapContext::new(FormatVersion::CURRENT, [0xAB; 16], b"recipient=alice").unwrap();
    let wrapped = wrap_key(&mut wrapping, &context, &[0xCD; 32]).unwrap();
    assert_eq!(
        &unwrap_key(&wrapping, &context, &wrapped).unwrap()[..],
        &[0xCD; 32]
    );

    for wrong in [
        KeyWrapContext::new(FormatVersion::CURRENT, [0xAC; 16], b"recipient=alice").unwrap(),
        KeyWrapContext::new(FormatVersion::CURRENT, [0xAB; 16], b"recipient=bob").unwrap(),
    ] {
        assert_eq!(
            unwrap_key(&wrapping, &wrong, &wrapped),
            Err(PrimitiveError::AuthenticationFailed)
        );
    }

    let mut damaged = wrapped.ciphertext().to_vec();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    let damaged = WrappedKey::from_parts(wrapped.algorithm(), wrapped.nonce(), &damaged).unwrap();
    assert_eq!(
        unwrap_key(&wrapping, &context, &damaged),
        Err(PrimitiveError::AuthenticationFailed)
    );

    let other = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0xBB; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    assert_eq!(
        unwrap_key(&other, &context, &wrapped),
        Err(PrimitiveError::AuthenticationFailed)
    );

    assert!(wrap_key(&mut wrapping, &context, &[0; 31]).is_err());
    assert!(wrap_key(&mut wrapping, &context, &[]).is_err());
    assert!(WrappedKey::from_parts(AeadAlgorithm::XChaCha20Poly1305, &[0; 23], &[0; 48]).is_err());
    assert!(WrappedKey::from_parts(AeadAlgorithm::XChaCha20Poly1305, &[0; 24], &[0; 47]).is_err());
    assert!(WrappedKey::from_parts(AeadAlgorithm::XChaCha20Poly1305, &[0; 24], &[0; 49]).is_err());
}

#[test]
fn repeated_open_attempts_do_not_consume_encryption_nonce_state() {
    let mut key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &[0xEE; 32],
        NonceState::from_counter(0).unwrap(),
    )
    .unwrap();
    let context = data_context([11; 16], b"open is not seal");
    let sealed = key.seal(&context, b"only once").unwrap();
    let before = key.nonce_state();
    for _ in 0..32 {
        assert_eq!(&key.open(&context, &sealed).unwrap()[..], b"only once");
    }
    assert_eq!(key.nonce_state(), before);
    let next = key.seal(&context, b"next").unwrap();
    assert_ne!(next.nonce(), sealed.nonce());
}
