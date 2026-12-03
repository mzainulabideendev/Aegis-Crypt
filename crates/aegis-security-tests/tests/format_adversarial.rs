//! File-format parser hardening tests.
//!
//! The v1 header, record header, and manifest are parsed from untrusted input.
//! These tests assert strict length/canonicality checks and feed a deterministic
//! adversarial corpus to the compiled parsers.

mod common;

use aegis_format::{
    validate_chunk_size, FormatError, Header, Manifest, ProfileFields, RecordHeader,
    MAX_CHUNK_SIZE, MAX_MANIFEST_LEN, MAX_RELATIVE_PATH_LEN, MAX_USER_METADATA_LEN, MIN_CHUNK_SIZE,
    RECORD_CHUNK, RECORD_HEADER_LEN, RECORD_MANIFEST,
};

use common::{pseudo_bytes, splitmix64};

fn valid_password_header() -> Header {
    Header::new(
        MIN_CHUNK_SIZE,
        [0x31; 16],
        ProfileFields::Password {
            salt: [0x41; 16],
            memory_kib: 64 * 1024,
            time_cost: 3,
            lanes: 1,
        },
        [0; 24],
        [0x51; 48],
        [0x61; 32],
    )
    .unwrap()
}

fn valid_manifest() -> Manifest {
    Manifest {
        relative_path: "folder/file.txt".to_owned(),
        permission_bits: 0o640,
        plaintext_len: 1234,
        chunk_count: 2,
        user_metadata: b"application metadata".to_vec(),
    }
}

#[test]
fn header_roundtrips_and_truncation_at_every_boundary_is_rejected() {
    let header = valid_password_header();
    let encoded = header.encode();
    let (parsed, consumed) = Header::parse(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(parsed, header);
    assert_eq!(parsed.encode(), encoded);

    for length in 0..encoded.len() {
        assert!(
            Header::parse(&encoded[..length]).is_err(),
            "accepted a {length}-byte prefix of a {}-byte header",
            encoded.len()
        );
    }

    // Trailing bytes are outside the header's reported consumed length. The
    // container engine must still reject any non-record trailing data.
    let mut with_trailing = encoded.clone();
    with_trailing.push(0);
    let (_, consumed) = Header::parse(&with_trailing).unwrap();
    assert_eq!(consumed, encoded.len());
}

#[test]
fn header_rejects_noncanonical_and_unsupported_fields() {
    let encoded = valid_password_header().encode();
    assert_eq!(encoded.len(), 168);

    let mutations: &[(usize, u8, FormatError)] = &[
        (0, 0, FormatError::InvalidMagic),
        (11, 2, FormatError::UnsupportedVersion),
        (12, 9, FormatError::UnsupportedProfile),
        (13, 2, FormatError::UnsupportedAlgorithm),
        (14, 1, FormatError::ReservedField),
        (15, 1, FormatError::ReservedField),
    ];
    for &(offset, value, expected) in mutations {
        let mut damaged = encoded.clone();
        damaged[offset] = value;
        assert_eq!(
            Header::parse(&damaged),
            Err(expected),
            "offset {offset} mutation was not rejected as expected"
        );
    }

    let mut invalid_chunk = encoded.clone();
    invalid_chunk[16..20].copy_from_slice(&(MIN_CHUNK_SIZE + 1).to_be_bytes());
    assert_eq!(
        Header::parse(&invalid_chunk),
        Err(FormatError::InvalidChunkSize)
    );

    let mut invalid_memory = encoded.clone();
    invalid_memory[52..56].copy_from_slice(&(32 * 1024u32).to_be_bytes());
    assert_eq!(
        Header::parse(&invalid_memory),
        Err(FormatError::UnsupportedParameters)
    );

    let mut invalid_time = encoded.clone();
    invalid_time[56..60].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        Header::parse(&invalid_time),
        Err(FormatError::UnsupportedParameters)
    );

    let mut invalid_lanes = encoded.clone();
    invalid_lanes[60..64].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(
        Header::parse(&invalid_lanes),
        Err(FormatError::UnsupportedParameters)
    );

    let mut nonzero_nonce = encoded;
    nonzero_nonce[64] = 1;
    assert_eq!(
        Header::parse(&nonzero_nonce),
        Err(FormatError::InvalidNonce)
    );
}

#[test]
fn header_constructor_enforces_allowlists() {
    let fields = ProfileFields::Password {
        salt: [0; 16],
        memory_kib: 64 * 1024,
        time_cost: 3,
        lanes: 1,
    };
    let mut chunk = MIN_CHUNK_SIZE;
    while chunk <= MAX_CHUNK_SIZE {
        assert!(validate_chunk_size(chunk).is_ok());
        assert!(Header::new(chunk, [0; 16], fields.clone(), [0; 24], [0; 48], [0; 32]).is_ok());
        chunk = chunk.checked_add(MIN_CHUNK_SIZE).unwrap();
    }
    assert!(validate_chunk_size(0).is_err());
    assert!(validate_chunk_size(MIN_CHUNK_SIZE - 1).is_err());
    assert!(validate_chunk_size(MIN_CHUNK_SIZE + 1).is_err());
    assert!(validate_chunk_size(MAX_CHUNK_SIZE + MIN_CHUNK_SIZE).is_err());

    assert!(Header::new(
        MIN_CHUNK_SIZE,
        [0; 16],
        fields.clone(),
        [1; 24],
        [0; 48],
        [0; 32]
    )
    .is_err());
    assert!(Header::new(
        MIN_CHUNK_SIZE,
        [0; 16],
        ProfileFields::Password {
            salt: [0; 16],
            memory_kib: 1,
            time_cost: 3,
            lanes: 1,
        },
        [0; 24],
        [0; 48],
        [0; 32]
    )
    .is_err());
}

#[test]
fn header_property_roundtrip_for_random_allowed_values() {
    let mut state = 0x1234_5678_9ABC_DEF0;
    let chunk_values = [MIN_CHUNK_SIZE, 128 * 1024, 1024 * 1024, MAX_CHUNK_SIZE];
    for _ in 0..256 {
        let chunk_size = chunk_values[splitmix64(&mut state) as usize % chunk_values.len()];
        let file_id = pseudo_bytes(&mut state, 16).try_into().unwrap();
        let salt = pseudo_bytes(&mut state, 16).try_into().unwrap();
        let wrapped_dek = pseudo_bytes(&mut state, 48).try_into().unwrap();
        let commitment = pseudo_bytes(&mut state, 32).try_into().unwrap();
        let header = Header::new(
            chunk_size,
            file_id,
            ProfileFields::Password {
                salt,
                memory_kib: 64 * 1024,
                time_cost: 3,
                lanes: 1,
            },
            [0; 24],
            wrapped_dek,
            commitment,
        )
        .unwrap();
        let encoded = header.encode();
        let (parsed, consumed) = Header::parse(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(parsed, header);
    }
}

#[test]
fn record_header_is_strict_and_roundtrips() {
    for kind in [RECORD_CHUNK, RECORD_MANIFEST] {
        for &length in &[16u32, 17, 64 * 1024, u32::MAX] {
            let header = RecordHeader {
                kind,
                index: u64::from(length),
                ciphertext_len: length,
            };
            let encoded = header.encode();
            assert_eq!(encoded.len(), RECORD_HEADER_LEN);
            assert_eq!(RecordHeader::parse(encoded).unwrap(), header);
        }
    }

    let mut invalid_type = [0u8; RECORD_HEADER_LEN];
    invalid_type[0] = 0;
    assert_eq!(
        RecordHeader::parse(invalid_type),
        Err(FormatError::InvalidRecordType)
    );
    invalid_type[0] = 3;
    assert_eq!(
        RecordHeader::parse(invalid_type),
        Err(FormatError::InvalidRecordType)
    );

    let mut short = [0u8; RECORD_HEADER_LEN];
    short[0] = RECORD_CHUNK;
    short[9..13].copy_from_slice(&15u32.to_be_bytes());
    assert_eq!(
        RecordHeader::parse(short),
        Err(FormatError::InvalidRecordLength)
    );
}

#[test]
fn manifest_roundtrips_and_rejects_truncation_or_trailing_data() {
    let manifest = valid_manifest();
    let encoded = manifest.encode().unwrap();
    assert_eq!(Manifest::parse(&encoded).unwrap(), manifest);

    for length in 0..encoded.len() {
        assert!(
            Manifest::parse(&encoded[..length]).is_err(),
            "accepted a {length}-byte truncated manifest"
        );
    }

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        Manifest::parse(&trailing),
        Err(FormatError::InvalidManifest)
    );

    let mut too_large = encoded;
    too_large.extend_from_slice(&vec![0u8; MAX_MANIFEST_LEN]);
    assert!(Manifest::parse(&too_large).is_err());
}

#[test]
fn manifest_rejects_invalid_metadata_fields() {
    let encoded = valid_manifest().encode().unwrap();

    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        Manifest::parse(&bad_magic),
        Err(FormatError::InvalidManifest)
    );

    let mut bad_permissions = encoded.clone();
    bad_permissions[20..24].copy_from_slice(&0o777u32.to_be_bytes());
    assert_eq!(
        Manifest::parse(&bad_permissions),
        Err(FormatError::InvalidManifest)
    );

    let mut oversized_path_length = encoded.clone();
    oversized_path_length[24..28]
        .copy_from_slice(&((MAX_RELATIVE_PATH_LEN as u32) + 1).to_be_bytes());
    assert_eq!(
        Manifest::parse(&oversized_path_length),
        Err(FormatError::ManifestTooLarge)
    );

    let mut oversized_metadata_length = encoded.clone();
    oversized_metadata_length[28..32]
        .copy_from_slice(&((MAX_USER_METADATA_LEN as u32) + 1).to_be_bytes());
    assert_eq!(
        Manifest::parse(&oversized_metadata_length),
        Err(FormatError::ManifestTooLarge)
    );

    let mut inconsistent_length = encoded.clone();
    inconsistent_length[24..28].copy_from_slice(&999u32.to_be_bytes());
    assert_eq!(
        Manifest::parse(&inconsistent_length),
        Err(FormatError::InvalidManifest)
    );

    let mut invalid_utf8 = encoded;
    invalid_utf8[32] = 0xFF;
    assert_eq!(
        Manifest::parse(&invalid_utf8),
        Err(FormatError::InvalidManifest)
    );
}

#[test]
fn manifest_encoder_enforces_size_limits() {
    let mut manifest = Manifest {
        relative_path: "a".repeat(MAX_RELATIVE_PATH_LEN + 1),
        permission_bits: 0o600,
        plaintext_len: 0,
        chunk_count: 0,
        user_metadata: Vec::new(),
    };
    assert_eq!(manifest.encode(), Err(FormatError::ManifestTooLarge));

    manifest.relative_path = "ok".to_owned();
    manifest.user_metadata = vec![0u8; MAX_USER_METADATA_LEN + 1];
    assert_eq!(manifest.encode(), Err(FormatError::ManifestTooLarge));

    manifest.user_metadata = vec![0u8; MAX_USER_METADATA_LEN];
    assert!(manifest.encode().is_ok());
}

#[test]
fn manifest_property_roundtrip_for_random_valid_values() {
    let mut state = 0xDEAD_BEEF_1234_5678;
    for _ in 0..256 {
        let depth = 1 + (splitmix64(&mut state) as usize % 4);
        let mut path = String::new();
        for segment in 0..depth {
            if segment > 0 {
                path.push('/');
            }
            path.push_str(&format!("f{segment}"));
        }
        let metadata_len = splitmix64(&mut state) as usize % 256;
        let manifest = Manifest {
            relative_path: path,
            permission_bits: [0, 0o600, 0o644, 0o666][splitmix64(&mut state) as usize % 4],
            plaintext_len: splitmix64(&mut state),
            chunk_count: splitmix64(&mut state),
            user_metadata: pseudo_bytes(&mut state, metadata_len),
        };
        let encoded = manifest.encode().unwrap();
        assert_eq!(Manifest::parse(&encoded).unwrap(), manifest);
    }
}

#[test]
fn deterministic_adversarial_corpus_never_panics_in_any_parser() {
    let mut state = 0x0BAD_F00D_C0FF_EE00;
    for iteration in 0..5000 {
        let length = splitmix64(&mut state) as usize % 300;
        let bytes = pseudo_bytes(&mut state, length);
        let _ = Header::parse(&bytes);
        let _ = Manifest::parse(&bytes);
        if bytes.len() >= RECORD_HEADER_LEN {
            let record: [u8; RECORD_HEADER_LEN] = bytes[..RECORD_HEADER_LEN].try_into().unwrap();
            let _ = RecordHeader::parse(record);
        }
        assert!(iteration < 5000);
    }

    // Every prefix and every single-byte mutation of a valid header.
    let valid = valid_password_header().encode();
    for length in 0..=valid.len() {
        let _ = Header::parse(&valid[..length]);
    }
    for index in 0..valid.len() {
        for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
            let mut candidate = valid.clone();
            candidate[index] = value;
            let _ = Header::parse(&candidate);
        }
    }
}
