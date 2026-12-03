//! Adversarial tests for the password file/folder engine.
//!
//! These exercise the compiled container writer and reader: wrong credentials,
//! corrupted and truncated records, trailing data, cancellation, output
//! publication, and empty inputs. Passing tests are behavioural evidence, not a
//! proof that the format or implementation is cryptographically secure.

mod common;

use std::{fs, path::Path};

use aegis_file::{
    decrypt_file_with_password, decrypt_file_with_password_with_progress,
    decrypt_folder_with_password, encrypt_file_with_password,
    encrypt_file_with_password_with_progress, encrypt_folder_with_password, FileError, FileOptions,
};

use common::TempDir;

const CHUNK: u32 = aegis_format::MIN_CHUNK_SIZE;

fn options() -> FileOptions {
    FileOptions {
        chunk_size: CHUNK,
        user_metadata: b"phase-10 metadata".to_vec(),
    }
}

fn decrypt_result(container: &Path, output: &Path, password: &[u8]) -> Result<(), FileError> {
    decrypt_file_with_password(container, output, password).map(|_| ())
}

#[test]
fn empty_and_one_byte_files_roundtrip_and_fresh_containers_differ() {
    let dir = TempDir::new("file-empty");
    let password = b"correct horse battery staple";

    let empty = dir.path().join("empty.bin");
    fs::write(&empty, b"").unwrap();
    let empty_container = dir.path().join("empty.agc");
    let empty_output = dir.path().join("empty.out");
    encrypt_file_with_password(&empty, &empty_container, password, &options()).unwrap();
    decrypt_result(&empty_container, &empty_output, password).unwrap();
    assert_eq!(fs::read(&empty_output).unwrap(), b"");

    let one = dir.path().join("one.bin");
    fs::write(&one, [0x41]).unwrap();
    let first = dir.path().join("one-a.agc");
    let second = dir.path().join("one-b.agc");
    encrypt_file_with_password(&one, &first, password, &options()).unwrap();
    encrypt_file_with_password(&one, &second, password, &options()).unwrap();

    // Fresh per-container file identifiers, salts, keys, and nonces must not
    // produce identical ciphertext for identical input.
    assert_ne!(fs::read(&first).unwrap(), fs::read(&second).unwrap());

    for (container, output) in [
        (&first, dir.path().join("one-a.out")),
        (&second, dir.path().join("one-b.out")),
    ] {
        decrypt_result(container, &output, password).unwrap();
        assert_eq!(fs::read(output).unwrap(), [0x41]);
    }
}

#[test]
fn wrong_password_corruption_truncation_and_trailing_data_are_rejected() {
    let dir = TempDir::new("file-negative");
    let password = b"file-engine password";
    let input = dir.path().join("input.bin");
    let plaintext = vec![0x5Au8; 300];
    fs::write(&input, &plaintext).unwrap();
    let container = dir.path().join("input.agc");
    encrypt_file_with_password(&input, &container, password, &options()).unwrap();
    let encoded = fs::read(&container).unwrap();

    let wrong = dir.path().join("wrong.out");
    assert!(decrypt_result(&container, &wrong, b"wrong password").is_err());
    assert!(!wrong.exists(), "wrong password published output");

    let mut tampered = encoded.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = dir.path().join("tampered.agc");
    fs::write(&tampered_path, &tampered).unwrap();
    let tampered_out = dir.path().join("tampered.out");
    assert!(decrypt_result(&tampered_path, &tampered_out, password).is_err());
    assert!(
        !tampered_out.exists(),
        "tampered container published output"
    );

    let truncated_path = dir.path().join("truncated.agc");
    fs::write(&truncated_path, &encoded[..encoded.len() - 1]).unwrap();
    let truncated_out = dir.path().join("truncated.out");
    assert!(decrypt_result(&truncated_path, &truncated_out, password).is_err());
    assert!(
        !truncated_out.exists(),
        "truncated container published output"
    );

    let mut trailing = encoded.clone();
    trailing.push(0);
    let trailing_path = dir.path().join("trailing.agc");
    fs::write(&trailing_path, &trailing).unwrap();
    let trailing_out = dir.path().join("trailing.out");
    assert!(decrypt_result(&trailing_path, &trailing_out, password).is_err());
    assert!(!trailing_out.exists(), "trailing data was accepted");

    let mut bad_header = encoded.clone();
    bad_header[0] ^= 0x01;
    let bad_header_path = dir.path().join("bad-header.agc");
    fs::write(&bad_header_path, &bad_header).unwrap();
    let bad_header_out = dir.path().join("bad-header.out");
    assert!(decrypt_result(&bad_header_path, &bad_header_out, password).is_err());
    assert!(!bad_header_out.exists());

    // The untouched container still authenticates after the rejected variants.
    let good_out = dir.path().join("good.out");
    decrypt_result(&container, &good_out, password).unwrap();
    assert_eq!(fs::read(good_out).unwrap(), plaintext);
}

#[test]
fn cancellation_and_existing_output_never_publish_plaintext() {
    let dir = TempDir::new("file-publish");
    let password = b"publication password";
    let input = dir.path().join("input.bin");
    fs::write(&input, b"never publish on cancel").unwrap();

    let cancelled_container = dir.path().join("cancelled.agc");
    let cancelled = encrypt_file_with_password_with_progress(
        &input,
        &cancelled_container,
        password,
        &options(),
        |_| false,
    );
    assert!(matches!(cancelled, Err(FileError::Cancelled)));
    assert!(
        !cancelled_container.exists(),
        "cancelled output was published"
    );

    let container = dir.path().join("input.agc");
    encrypt_file_with_password(&input, &container, password, &options()).unwrap();
    let existing = dir.path().join("existing.out");
    fs::write(&existing, b"do not replace").unwrap();
    let result = decrypt_file_with_password(&container, &existing, password);
    assert!(matches!(result, Err(FileError::OutputExists)));
    assert_eq!(fs::read(&existing).unwrap(), b"do not replace");

    let cancel_decrypt_out = dir.path().join("cancel-decrypt.out");
    let result =
        decrypt_file_with_password_with_progress(&container, &cancel_decrypt_out, password, |_| {
            false
        });
    assert!(matches!(result, Err(FileError::Cancelled)));
    assert!(
        !cancel_decrypt_out.exists(),
        "cancelled decryption published output"
    );
}

#[test]
fn directory_input_and_unsafe_conditions_fail_closed() {
    let dir = TempDir::new("file-types");
    let nested = dir.path().join("nested");
    fs::create_dir(&nested).unwrap();
    let output = dir.path().join("nested.agc");
    let result = encrypt_file_with_password(&nested, &output, b"password", &options());
    assert!(matches!(result, Err(FileError::UnsafePath)));
    assert!(!output.exists());
}

#[test]
fn folder_roundtrip_restores_relative_paths_and_content() {
    let dir = TempDir::new("folder-roundtrip");
    let source = dir.path().join("source");
    let nested = source.join("sub");
    fs::create_dir_all(&nested).unwrap();
    fs::write(source.join("root.txt"), b"root file").unwrap();
    fs::write(nested.join("leaf.txt"), b"leaf file").unwrap();

    let encrypted = dir.path().join("encrypted");
    let restored = dir.path().join("restored");
    let password = b"folder password";
    let report = encrypt_folder_with_password(&source, &encrypted, password, &options()).unwrap();
    assert_eq!(report.files, 2);

    decrypt_folder_with_password(&encrypted, &restored, password).unwrap();
    assert_eq!(fs::read(restored.join("root.txt")).unwrap(), b"root file");
    assert_eq!(
        fs::read(restored.join("sub").join("leaf.txt")).unwrap(),
        b"leaf file"
    );
}
