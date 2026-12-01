//! Property-style tests for the foundation types.
//!
//! These tests supplement the unit tests in `src/` with deterministic
//! pseudo-random inputs (SplitMix64). They are not a substitute for a full
//! property-testing framework, but they avoid adding a heavy dev-dependency
//! that would raise the MSRV and platform requirements.

use aegis_core::secret::constant_time_eq;
use aegis_core::{AlgorithmId, FormatVersion, SecretBytes};

/// SplitMix64: a small, deterministic PRNG used only for test inputs.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn bytes(state: &mut u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(&splitmix64(state).to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn secret_bytes_slice_and_vec_roundtrip() {
    let mut state = 0xA5A5_1234_5678_9ABC;
    for _ in 0..512 {
        let len = (splitmix64(&mut state) as usize % 4096) + 1;
        let data = bytes(&mut state, len);

        let from_slice = SecretBytes::from_slice(&data).unwrap();
        assert_eq!(from_slice.as_bytes(), &data[..]);
        assert_eq!(from_slice.len(), data.len());
        assert!(!from_slice.is_empty());

        let from_vec = SecretBytes::from_vec(data.clone()).unwrap();
        assert_eq!(from_vec.as_bytes(), &data[..]);
    }
}

#[test]
fn format_version_wire_roundtrip() {
    let mut state = 0xDEAD_BEEF_CAFE_F00D;
    for _ in 0..1024 {
        let major = (splitmix64(&mut state) as u16).max(1);
        let minor = splitmix64(&mut state) as u16;
        let version = FormatVersion::try_new(major, minor).unwrap();
        assert_eq!(version.major(), major);
        assert_eq!(version.minor(), minor);
        assert_eq!(FormatVersion::from_bytes(version.to_bytes()), Some(version));
        assert_eq!(version.to_string(), format!("{major}.{minor}"));
    }
}

#[test]
fn format_version_rejects_reserved_major() {
    let mut state = 0x0123_4567_89AB_CDEF;
    for _ in 0..256 {
        let minor = splitmix64(&mut state) as u16;
        assert!(FormatVersion::try_new(0, minor).is_none());
    }
}

#[test]
fn constant_time_eq_agrees_with_equality() {
    let mut state = 0xFEED_FACE_0000_0001;
    for _ in 0..512 {
        let len_a = splitmix64(&mut state) as usize % 256;
        let len_b = splitmix64(&mut state) as usize % 256;
        let a = bytes(&mut state, len_a);
        let b = bytes(&mut state, len_b);
        assert_eq!(constant_time_eq(&a, &b), a == b);
    }
    // Equal lengths with a single differing byte must compare unequal.
    for _ in 0..128 {
        let len = (splitmix64(&mut state) as usize % 255) + 1;
        let mut a = bytes(&mut state, len);
        let mut b = a.clone();
        let index = splitmix64(&mut state) as usize % len;
        b[index] ^= 1;
        assert!(!constant_time_eq(&a, &b));
        a[index] ^= 1;
        assert!(constant_time_eq(&a, &b));
    }
}

#[test]
fn secret_ct_eq_agrees_with_equality() {
    let mut state = 0x1357_9BDF_2468_ACE0;
    for _ in 0..256 {
        let len_a = (splitmix64(&mut state) as usize % 255) + 1;
        let len_b = (splitmix64(&mut state) as usize % 255) + 1;
        let a = bytes(&mut state, len_a);
        let b = bytes(&mut state, len_b);
        let left = SecretBytes::from_slice(&a).unwrap();
        let right = SecretBytes::from_slice(&b).unwrap();
        assert_eq!(left.ct_eq(&right), a == b);
    }
}

#[test]
fn algorithm_id_string_roundtrip() {
    let ids = [
        AlgorithmId::Aes256Gcm,
        AlgorithmId::XChaCha20Poly1305,
        AlgorithmId::HkdfSha256,
        AlgorithmId::HkdfSha512,
        AlgorithmId::Argon2id,
        AlgorithmId::MlKem768,
        AlgorithmId::X25519MlKem768Hybrid,
        AlgorithmId::MlDsa65,
        AlgorithmId::SlhDsaSha2_128s,
    ];
    for id in ids {
        assert_eq!(AlgorithmId::from_str_ci(id.as_str()), Some(id));
        assert_eq!(
            AlgorithmId::from_str_ci(&id.as_str().to_ascii_lowercase()),
            Some(id)
        );
        assert_eq!(AlgorithmId::from_canonical_str(id.as_str()), Some(id));
    }
}
