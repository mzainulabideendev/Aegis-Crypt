//! Cryptographic interoperability and known-answer tests.
//!
//! These compare compiled wrappers against public standards vectors and frozen
//! project container vectors. Known-answer agreement is interoperability
//! evidence; it is not an audit of the surrounding protocol composition.

mod common;

use std::fs;

use aegis_file::decrypt_file_with_password;
use aegis_primitives::{
    hash::{hash, hkdf, hmac, HashAlgorithm, HkdfAlgorithm},
    kem::{
        ml_kem_768_encapsulate, x25519_shared_secret, ML_KEM_768_PUBLIC_KEY_LEN, X25519_KEY_LEN,
    },
};
use rand_core::{CryptoRng, Error as RngError, RngCore};

use common::TempDir;

fn decode_hex(value: &str) -> Vec<u8> {
    hex::decode(value).expect("valid hexadecimal fixture")
}

struct FixedRng {
    bytes: [u8; 32],
    offset: usize,
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        for byte in output {
            *byte = self.bytes[self.offset % self.bytes.len()];
            self.offset += 1;
        }
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

#[test]
fn sha2_sha3_and_hmac_match_public_vectors() {
    assert_eq!(
        hex::encode(hash(HashAlgorithm::Sha256, b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(hash(HashAlgorithm::Sha3_256, b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        hex::encode(
            hmac(
                HashAlgorithm::Sha256,
                b"Jefe",
                b"what do ya want for nothing?"
            )
            .unwrap()
        ),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn hkdf_matches_rfc_5869_test_case_1() {
    let ikm = vec![0x0b; 22];
    let salt: Vec<u8> = (0x00u8..=0x0c).collect();
    let info: Vec<u8> = (0xf0u8..=0xf9).collect();
    let output = hkdf(HkdfAlgorithm::Sha256, &salt, &ikm, &info, 42).unwrap();
    assert_eq!(
        hex::encode(&output[..]),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865"
    );
}

#[test]
fn x25519_matches_rfc_7748_shared_secret() {
    let private: [u8; X25519_KEY_LEN] =
        decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap();
    let public: [u8; X25519_KEY_LEN] =
        decode_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .try_into()
            .unwrap();
    let shared = x25519_shared_secret(&private, &public).unwrap();
    assert_eq!(
        hex::encode(&shared[..]),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
}

#[test]
fn ml_kem_768_matches_the_nist_acvp_encapsulation_vector() {
    let public_key: &[u8; ML_KEM_768_PUBLIC_KEY_LEN] =
        include_bytes!("../../../tests/vectors/mlkem768-acvp-tc26-ek.bin");
    let randomness = decode_hex("2CE74AD291133518FE60C7DF5D251B9D82ADD48462FF505C6E547E949E6B6BF7");
    let mut rng = FixedRng {
        bytes: randomness.try_into().unwrap(),
        offset: 0,
    };
    let (ciphertext, shared_secret) = ml_kem_768_encapsulate(public_key, &mut rng).unwrap();
    assert_eq!(
        hex::encode(hash(HashAlgorithm::Sha256, &ciphertext)),
        "ac57163b80ead205b8323e1402b8ca66bece40d8df9994b12d43bbb4f6e19bf4"
    );
    assert_eq!(
        hex::encode(&shared_secret[..]),
        "2696d28e9c61c2a01ce9b1608dcb9d292785a0cd58efb7fe13b1de95f0db55b3"
    );
}

#[test]
fn frozen_v1_file_vectors_decrypt_with_the_documented_password() {
    let dir = TempDir::new("file-vectors");
    let password = b"vector password";

    for (name, vector, expected) in [
        (
            "empty",
            include_str!("../../../tests/vectors/aegis-file-v1-password-empty.hex"),
            b"".as_slice(),
        ),
        (
            "one-byte",
            include_str!("../../../tests/vectors/aegis-file-v1-password-one-byte.hex"),
            b"A".as_slice(),
        ),
    ] {
        let container = dir.path().join(format!("{name}.agc"));
        fs::write(&container, decode_hex(vector.trim())).unwrap();
        let output = dir.path().join(format!("{name}.out"));
        decrypt_file_with_password(&container, &output, password).unwrap();
        assert_eq!(fs::read(output).unwrap(), expected);
    }
}
