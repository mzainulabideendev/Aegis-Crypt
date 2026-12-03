//! Indicative timing assessment for AEAD open success and failure paths.
//!
//! Run explicitly:
//! `cargo test -p aegis-security-tests --test timing_sidechannel -- --ignored --nocapture`
//!
//! This is a coarse black-box measurement, not a formal side-channel analysis.
//! It cannot prove constant-time behaviour across compilers, CPUs, cache states,
//! or hardware-accelerated backends. It only detects gross path-dependent timing
//! differences in the current build/environment.

mod common;

use std::time::{Duration, Instant};

use aegis_primitives::aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState};

use common::data_context;

const BATCHES: usize = 9;
const ITERATIONS: usize = 4096;

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values[values.len() / 2]
}

fn measure(mut operation: impl FnMut()) -> Duration {
    let mut batches = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            operation();
        }
        batches.push(start.elapsed());
    }
    median(batches)
}

fn ratio(left: Duration, right: Duration) -> f64 {
    let left = left.as_nanos().max(1) as f64;
    let right = right.as_nanos().max(1) as f64;
    if left > right {
        left / right
    } else {
        right / left
    }
}

#[test]
#[ignore = "timing assessment is environment dependent; run explicitly"]
fn aead_open_success_and_failure_paths_show_no_gross_timing_difference() {
    let algorithm = AeadAlgorithm::XChaCha20Poly1305;
    let mut key =
        AeadKey::restore(algorithm, &[0x5A; 32], NonceState::from_counter(0).unwrap()).unwrap();
    let context = data_context([0x71; 16], b"timing assessment");
    let plaintext = vec![0x33u8; 256];
    let sealed = key.seal(&context, &plaintext).unwrap();

    let mut corrupted = sealed.ciphertext().to_vec();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    let corrupted = ManagedCiphertext::from_parts(algorithm, sealed.nonce(), &corrupted).unwrap();

    let wrong_context = data_context([0x72; 16], b"timing assessment");

    let success = measure(|| {
        let opened = key.open(&context, &sealed).unwrap();
        std::hint::black_box(opened.len());
    });
    let bad_tag = measure(|| {
        let result = key.open(&context, &corrupted);
        std::hint::black_box(result.is_err());
    });
    let bad_aad = measure(|| {
        let result = key.open(&wrong_context, &sealed);
        std::hint::black_box(result.is_err());
    });

    println!("AEAD open timing (median of {BATCHES} batches x {ITERATIONS}):");
    println!("  success     : {success:?}");
    println!("  bad tag     : {bad_tag:?}");
    println!("  wrong AAD   : {bad_aad:?}");
    println!(
        "  max/min ratio: {:.2}",
        ratio(success, bad_tag)
            .max(ratio(success, bad_aad))
            .max(ratio(bad_tag, bad_aad))
    );

    // Generous bound: this catches gross data-dependent branches, not subtle
    // microarchitectural leakage.
    assert!(
        ratio(success, bad_tag) < 8.0,
        "success/bad-tag timing diverged"
    );
    assert!(
        ratio(success, bad_aad) < 8.0,
        "success/bad-AAD timing diverged"
    );
    assert!(ratio(bad_tag, bad_aad) < 8.0, "failure paths diverged");
}
