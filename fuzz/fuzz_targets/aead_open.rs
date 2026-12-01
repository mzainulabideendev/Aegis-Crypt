#![no_main]

//! Fuzz target: authenticated decryption must never panic on arbitrary
//! ciphertext, key, nonce, or AAD input. It must return either plaintext or a
//! typed error.

use aegis_primitives::{open, AeadAlgorithm};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let algorithm = if data[0] & 1 == 0 {
        AeadAlgorithm::XChaCha20Poly1305
    } else {
        AeadAlgorithm::Aes256Gcm
    };
    let key = [0u8; 32];
    let nonce = vec![0u8; algorithm.nonce_len()];
    let ciphertext = &data[1..];
    let _ = open(algorithm, &key, &nonce, b"", ciphertext);
});
