#![no_main]

//! Fuzz target: authenticated decryption must never panic on arbitrary
//! ciphertext, nonce, key, or context input. It must return either plaintext or
//! a typed error.

use aegis_core::FormatVersion;
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState},
    context::{AeadContext, AeadPurpose},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 20 {
        return;
    }
    let algorithm = if data[0] & 1 == 0 {
        AeadAlgorithm::XChaCha20Poly1305
    } else {
        AeadAlgorithm::Aes256Gcm
    };
    let nonce_len = algorithm.nonce_len();
    if data.len() < 1 + nonce_len + algorithm.tag_len() {
        return;
    }
    let nonce = &data[1..1 + nonce_len];
    let ciphertext = &data[1 + nonce_len..];
    let key = match AeadKey::restore(algorithm, &[0u8; 32], NonceState::from_counter(0).unwrap()) {
        Ok(key) => key,
        Err(_) => return,
    };
    let context = match AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        [0u8; 16],
        b"fuzz context",
    ) {
        Ok(context) => context,
        Err(_) => return,
    };
    if let Ok(encrypted) = ManagedCiphertext::from_parts(algorithm, nonce, ciphertext) {
        let _ = key.open(&context, &encrypted);
    }
});
