//! C ABI boundary tests for pointer, length, and status handling.
//!
//! The ABI is the only place where the project trusts raw caller pointers. These
//! tests only pass pointer/length combinations that the implementation rejects
//! before dereferencing, so they do not themselves invoke undefined behaviour.

mod common;

use std::{ffi::CStr, fs};

use aegis_ffi::{
    aegis_decrypt_file_password, aegis_encrypt_file_password, aegis_encrypt_file_recipient,
    aegis_status_name, AegisStatus, AEGIS_API_VERSION,
};
use aegis_file::MAX_PASSWORD_LEN;

use common::TempDir;

fn as_bytes(path: &std::path::Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

#[test]
fn abi_version_and_status_names_are_stable() {
    assert_eq!(aegis_ffi::aegis_api_version(), AEGIS_API_VERSION);
    let expected: &[(i32, &[u8])] = &[
        (0, b"AEGIS_SUCCESS"),
        (1, b"AEGIS_INVALID_ARGUMENT"),
        (2, b"AEGIS_IO_FAILURE"),
        (3, b"AEGIS_OUTPUT_EXISTS"),
        (4, b"AEGIS_AUTHENTICATION_FAILURE"),
        (5, b"AEGIS_RESOURCE_LIMIT"),
        (6, b"AEGIS_UNSUPPORTED_PROFILE"),
        (7, b"AEGIS_CRYPTO_FAILURE"),
        (8, b"AEGIS_PUBLICATION_DURABILITY_FAILURE"),
        (9, b"AEGIS_OPERATION_CANCELLED"),
        (255, b"AEGIS_INTERNAL_FAILURE"),
        (-1, b"AEGIS_INTERNAL_FAILURE"),
    ];
    for &(status, name) in expected {
        let actual = unsafe { CStr::from_ptr(aegis_status_name(status)) };
        assert_eq!(actual.to_bytes(), name);
    }
}

#[test]
fn null_and_zero_length_arguments_are_rejected_without_dereference() {
    let status = unsafe {
        aegis_decrypt_file_password(
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);

    let input = b"input";
    let status = unsafe {
        aegis_encrypt_file_password(
            std::ptr::null(),
            input.len(),
            std::ptr::null(),
            input.len(),
            std::ptr::null(),
            1,
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);

    let status = unsafe {
        aegis_encrypt_file_password(
            input.as_ptr(),
            input.len(),
            input.as_ptr(),
            input.len(),
            input.as_ptr(),
            0,
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);
}

#[test]
fn invalid_utf8_nul_and_oversized_passwords_are_rejected() {
    let dir = TempDir::new("ffi-invalid");
    let input = dir.path().join("input.bin");
    let output = dir.path().join("output.agc");
    fs::write(&input, b"plaintext").unwrap();
    let input_bytes = as_bytes(&input);
    let output_bytes = as_bytes(&output);

    let invalid_utf8 = [0xFFu8, 0xFE];
    let status = unsafe {
        aegis_encrypt_file_password(
            invalid_utf8.as_ptr(),
            invalid_utf8.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            b"password".as_ptr(),
            b"password".len(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);

    let mut with_nul = input_bytes.clone();
    with_nul.push(0);
    let status = unsafe {
        aegis_encrypt_file_password(
            with_nul.as_ptr(),
            with_nul.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            b"password".as_ptr(),
            b"password".len(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);

    let oversized_password = vec![b'x'; MAX_PASSWORD_LEN + 1];
    let status = unsafe {
        aegis_encrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            oversized_password.as_ptr(),
            oversized_password.len(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);
    assert!(!output.exists());
}

#[test]
fn invalid_chunk_size_and_existing_output_return_typed_statuses() {
    let dir = TempDir::new("ffi-status");
    let input = dir.path().join("input.bin");
    let output = dir.path().join("output.agc");
    fs::write(&input, b"plaintext").unwrap();
    let input_bytes = as_bytes(&input);
    let output_bytes = as_bytes(&output);
    let password = b"password";

    let status = unsafe {
        aegis_encrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
            1000,
        )
    };
    assert_eq!(status, AegisStatus::CryptoFailure as i32);
    assert!(!output.exists());

    fs::write(&output, b"existing").unwrap();
    let status = unsafe {
        aegis_encrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::OutputExists as i32);
    assert_eq!(fs::read(&output).unwrap(), b"existing");

    let status = unsafe {
        aegis_decrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
        )
    };
    assert_ne!(status, AegisStatus::Success as i32);
    assert_eq!(fs::read(&output).unwrap(), b"existing");
}

#[test]
fn recipient_abi_rejects_null_fixed_length_key_pointers() {
    let dir = TempDir::new("ffi-recipient");
    let input = dir.path().join("input.bin");
    let output = dir.path().join("output.agc");
    fs::write(&input, b"plaintext").unwrap();
    let input_bytes = as_bytes(&input);
    let output_bytes = as_bytes(&output);

    let status = unsafe {
        aegis_encrypt_file_recipient(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(status, AegisStatus::InvalidArgument as i32);
    assert!(!output.exists());
}
