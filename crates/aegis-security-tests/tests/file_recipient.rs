//! Adversarial tests for the hybrid-recipient container path.
//!
//! A recipient container avoids the deliberately expensive password KDF, so
//! malformed-record variants can be exercised without making the suite slow.
//! The hybrid X25519 + ML-KEM-768 composition is project-specific and has not
//! been independently audited.

mod common;

use std::fs;

use aegis_file::{
    decrypt_file_for_recipient, encrypt_file_for_recipient, FileOptions, RecipientPrivateKey,
    RecipientPublicKey,
};
use aegis_primitives::kem::ml_kem_768_generate;
use rand_core::OsRng;

use common::{segment_file_records, TempDir};

const CHUNK: u32 = aegis_format::MIN_CHUNK_SIZE;

fn options() -> FileOptions {
    FileOptions {
        chunk_size: CHUNK,
        user_metadata: Vec::new(),
    }
}

#[test]
fn recipient_roundtrip_rejects_wrong_identifier_and_wrong_private_key() {
    let dir = TempDir::new("recipient-negative");
    let key = ml_kem_768_generate(OsRng).unwrap();
    let x_key = aegis_primitives::kem::x25519_generate(OsRng);
    let wrong_key = ml_kem_768_generate(OsRng).unwrap();
    let wrong_x_key = aegis_primitives::kem::x25519_generate(OsRng);
    let recipient_id = [0x42; 16];

    let input = dir.path().join("input.bin");
    let plaintext = b"recipient confidential payload".to_vec();
    fs::write(&input, &plaintext).unwrap();
    let container = dir.path().join("input.agc");
    encrypt_file_for_recipient(
        &input,
        &container,
        RecipientPublicKey {
            recipient_id,
            mlkem_public_key: key.public_key(),
            x25519_public_key: x_key.public_key(),
        },
        &options(),
    )
    .unwrap();

    let good = dir.path().join("good.out");
    decrypt_file_for_recipient(
        &container,
        &good,
        RecipientPrivateKey {
            recipient_id,
            mlkem_private_key: key.private_key(),
            x25519_private_key: x_key.private_key(),
        },
    )
    .unwrap();
    assert_eq!(fs::read(good).unwrap(), plaintext);

    let wrong_id_out = dir.path().join("wrong-id.out");
    assert!(decrypt_file_for_recipient(
        &container,
        &wrong_id_out,
        RecipientPrivateKey {
            recipient_id: [0x43; 16],
            mlkem_private_key: key.private_key(),
            x25519_private_key: x_key.private_key(),
        },
    )
    .is_err());
    assert!(!wrong_id_out.exists());

    let wrong_key_out = dir.path().join("wrong-key.out");
    assert!(decrypt_file_for_recipient(
        &container,
        &wrong_key_out,
        RecipientPrivateKey {
            recipient_id,
            mlkem_private_key: wrong_key.private_key(),
            x25519_private_key: wrong_x_key.private_key(),
        },
    )
    .is_err());
    assert!(!wrong_key_out.exists());

    let wrong_mlkem_only = dir.path().join("wrong-mlkem.out");
    assert!(decrypt_file_for_recipient(
        &container,
        &wrong_mlkem_only,
        RecipientPrivateKey {
            recipient_id,
            mlkem_private_key: wrong_key.private_key(),
            x25519_private_key: x_key.private_key(),
        },
    )
    .is_err());
    assert!(!wrong_mlkem_only.exists());
}

#[test]
fn recipient_container_rejects_reordering_duplication_and_truncation() {
    let dir = TempDir::new("recipient-records");
    let key = ml_kem_768_generate(OsRng).unwrap();
    let x_key = aegis_primitives::kem::x25519_generate(OsRng);
    let recipient_id = [0x55; 16];

    let input = dir.path().join("multi.bin");
    let plaintext: Vec<u8> = (0..(CHUNK as usize * 2 + 17))
        .map(|index| (index % 251) as u8)
        .collect();
    fs::write(&input, &plaintext).unwrap();
    let container = dir.path().join("multi.agc");
    encrypt_file_for_recipient(
        &input,
        &container,
        RecipientPublicKey {
            recipient_id,
            mlkem_public_key: key.public_key(),
            x25519_public_key: x_key.public_key(),
        },
        &options(),
    )
    .unwrap();
    let encoded = fs::read(&container).unwrap();
    let (header_len, ranges) = segment_file_records(&encoded);
    assert_eq!(ranges.len(), 4, "expected three chunks and one manifest");

    let pieces: Vec<&[u8]> = ranges
        .iter()
        .map(|&(start, end)| &encoded[start..end])
        .collect();
    let header = &encoded[..header_len];

    let mut reordered = header.to_vec();
    reordered.extend_from_slice(pieces[1]);
    reordered.extend_from_slice(pieces[0]);
    for piece in &pieces[2..] {
        reordered.extend_from_slice(piece);
    }

    let mut duplicated = header.to_vec();
    duplicated.extend_from_slice(pieces[0]);
    duplicated.extend_from_slice(pieces[0]);
    for piece in &pieces[1..] {
        duplicated.extend_from_slice(piece);
    }

    let mut missing_chunk = header.to_vec();
    for (index, piece) in pieces.iter().enumerate() {
        if index != ranges.len() - 2 {
            missing_chunk.extend_from_slice(piece);
        }
    }

    let mut flipped = encoded.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;

    let cases = [
        ("reordered.agc", reordered),
        ("duplicated.agc", duplicated),
        ("missing-chunk.agc", missing_chunk),
        ("flipped.agc", flipped),
        ("truncated.agc", encoded[..encoded.len() - 1].to_vec()),
    ];

    for (name, bytes) in cases {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        let output = dir.path().join(format!("{name}.out"));
        let result = decrypt_file_for_recipient(
            &path,
            &output,
            RecipientPrivateKey {
                recipient_id,
                mlkem_private_key: key.private_key(),
                x25519_private_key: x_key.private_key(),
            },
        );
        assert!(result.is_err(), "{name} was accepted");
        assert!(!output.exists(), "{name} published output");
    }

    let good = dir.path().join("good.out");
    decrypt_file_for_recipient(
        &container,
        &good,
        RecipientPrivateKey {
            recipient_id,
            mlkem_private_key: key.private_key(),
            x25519_private_key: x_key.private_key(),
        },
    )
    .unwrap();
    assert_eq!(fs::read(good).unwrap(), plaintext);
}
