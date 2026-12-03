#![no_main]

//! Fuzz target: key-envelope and backup parsers must be strictly bounded and
//! must never panic or allocate from an untrusted length. Expensive password
//! derivation is intentionally not performed here.

use aegis_keymanager::{KeyBackup, PasswordEnvelope, RecipientEnvelope};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = PasswordEnvelope::decode(data) {
        let _ = envelope.encode();
    }
    if let Ok(envelope) = RecipientEnvelope::decode(data) {
        let _ = envelope.encode();
    }
    if data.len() <= 1024 * 1024 {
        if let Ok(backup) = KeyBackup::from_bytes(data.to_vec()) {
            let _ = backup.as_bytes().len();
        }
    }
});
