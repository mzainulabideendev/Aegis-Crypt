//! Differential checks against the reviewed RustCrypto backends.
//!
//! The managed wrappers add nonce sequencing and associated-data encoding on top
//! of the backends. These tests reconstruct that encoding independently and
//! compare the complete ciphertext and tag. Agreement is interoperability
//! evidence for these paths, not an audit of the wrapper design.

mod common;

use aead::{Aead, KeyInit, Payload};
use aegis_primitives::aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState};

use common::data_context;

fn expected_aad(
    algorithm: AeadAlgorithm,
    object_id: [u8; 16],
    metadata: &[u8],
    purpose: u8,
) -> Vec<u8> {
    let algorithm_id = match algorithm {
        AeadAlgorithm::Aes256Gcm => b"AES-256-GCM".as_slice(),
        AeadAlgorithm::XChaCha20Poly1305 => b"XCHACHA20-POLY1305".as_slice(),
        _ => unreachable!("the test iterates every algorithm this build exposes"),
    };
    let mut aad = Vec::new();
    aad.extend_from_slice(&[0, 1, 0, 0]);
    aad.push(algorithm_id.len() as u8);
    aad.extend_from_slice(algorithm_id);
    aad.push(purpose);
    aad.extend_from_slice(&object_id);
    aad.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
    aad.extend_from_slice(metadata);
    aad
}

fn counter_nonce(algorithm: AeadAlgorithm, counter: u64) -> Vec<u8> {
    let mut nonce = vec![0u8; algorithm.nonce_len()];
    nonce[algorithm.nonce_len() - 8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

#[test]
fn managed_aead_matches_direct_rustcrypto_backends_byte_for_byte() {
    let key_bytes = [0x5Au8; 32];
    let object_id = [0x91; 16];
    let metadata = b"differential backend comparison";
    let context = data_context(object_id, metadata);
    let nonce_counter = 0x0102_0304u64;

    for algorithm in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::XChaCha20Poly1305] {
        let mut managed = AeadKey::restore(
            algorithm,
            &key_bytes,
            NonceState::from_counter(nonce_counter).unwrap(),
        )
        .unwrap();
        let plaintext = b"the wrapper must not alter backend bytes";
        let sealed = managed.seal(&context, plaintext).unwrap();
        assert_eq!(sealed.nonce(), &counter_nonce(algorithm, nonce_counter)[..]);

        let aad = expected_aad(algorithm, object_id, metadata, 1);
        let expected = match algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key_bytes).unwrap();
                cipher
                    .encrypt(
                        aes_gcm::Nonce::from_slice(&counter_nonce(algorithm, nonce_counter)),
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .unwrap()
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher =
                    chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key_bytes).unwrap();
                cipher
                    .encrypt(
                        chacha20poly1305::XNonce::from_slice(&counter_nonce(
                            algorithm,
                            nonce_counter,
                        )),
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .unwrap()
            }
            _ => unreachable!("the test iterates every algorithm this build exposes"),
        };
        assert_eq!(
            sealed.ciphertext(),
            &expected[..],
            "{algorithm:?} wrapper bytes diverged from the direct backend"
        );

        // Conversely, a ciphertext produced directly by the backend is accepted
        // by the managed wrapper with the same context.
        let direct = ManagedCiphertext::from_parts(
            algorithm,
            &counter_nonce(algorithm, nonce_counter),
            &expected,
        )
        .unwrap();
        assert_eq!(&managed.open(&context, &direct).unwrap()[..], plaintext);
    }
}

#[test]
fn direct_backend_rejects_wrapper_aad_or_nonce_substitution() {
    let key_bytes = [0xA5u8; 32];
    let object_id = [0x92; 16];
    let metadata = b"differential negative";
    let context = data_context(object_id, metadata);

    for algorithm in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::XChaCha20Poly1305] {
        let mut managed =
            AeadKey::restore(algorithm, &key_bytes, NonceState::from_counter(0).unwrap()).unwrap();
        let sealed = managed.seal(&context, b"bound bytes").unwrap();
        let aad = expected_aad(algorithm, object_id, metadata, 1);
        let mut wrong_aad = aad.clone();
        wrong_aad[0] ^= 1;

        let rejected = match algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key_bytes).unwrap();
                cipher.decrypt(
                    aes_gcm::Nonce::from_slice(sealed.nonce()),
                    Payload {
                        msg: sealed.ciphertext(),
                        aad: &wrong_aad,
                    },
                )
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher =
                    chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key_bytes).unwrap();
                cipher.decrypt(
                    chacha20poly1305::XNonce::from_slice(sealed.nonce()),
                    Payload {
                        msg: sealed.ciphertext(),
                        aad: &wrong_aad,
                    },
                )
            }
            _ => unreachable!("the test iterates every algorithm this build exposes"),
        };
        assert!(rejected.is_err(), "{algorithm:?} accepted changed AAD");

        let mut wrong_nonce = sealed.nonce().to_vec();
        wrong_nonce[0] ^= 1;
        let rejected = match algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key_bytes).unwrap();
                cipher.decrypt(
                    aes_gcm::Nonce::from_slice(&wrong_nonce),
                    Payload {
                        msg: sealed.ciphertext(),
                        aad: &aad,
                    },
                )
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher =
                    chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key_bytes).unwrap();
                cipher.decrypt(
                    chacha20poly1305::XNonce::from_slice(&wrong_nonce),
                    Payload {
                        msg: sealed.ciphertext(),
                        aad: &aad,
                    },
                )
            }
            _ => unreachable!("the test iterates every algorithm this build exposes"),
        };
        assert!(rejected.is_err(), "{algorithm:?} accepted changed nonce");
    }
}
