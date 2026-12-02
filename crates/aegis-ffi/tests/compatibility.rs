use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn unique_path(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "aegis-ffi-{}-{}-{suffix}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    encoded
        .trim()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("fixture is ASCII");
            u8::from_str_radix(pair, 16).expect("fixture contains valid hexadecimal")
        })
        .collect()
}

#[test]
fn c_abi_reads_the_shared_v1_password_vector_and_rejects_tampering() {
    let vector = include_str!("../../../tests/vectors/aegis-file-v1-password-empty.hex");
    let encoded = decode_hex(vector);
    let input = unique_path("input.agc");
    let output = unique_path("output.bin");
    fs::write(&input, &encoded).expect("write vector");
    let input_bytes = input.to_string_lossy().as_bytes().to_vec();
    let output_bytes = output.to_string_lossy().as_bytes().to_vec();
    let password = b"vector password";

    let status = unsafe {
        aegis_ffi::aegis_decrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::Success as i32);
    assert_eq!(fs::read(&output).expect("read authenticated output"), b"");
    fs::remove_file(&output).expect("remove successful output");

    let one_byte = decode_hex(include_str!(
        "../../../tests/vectors/aegis-file-v1-password-one-byte.hex"
    ));
    fs::write(&input, &one_byte).expect("write one-byte vector");
    let status = unsafe {
        aegis_ffi::aegis_decrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::Success as i32);
    assert_eq!(fs::read(&output).expect("read one-byte plaintext"), [0x41]);
    fs::remove_file(&output).expect("remove successful output");

    let mut tampered = encoded;
    fs::write(&input, &tampered).expect("restore empty vector");
    let last = tampered.last_mut().expect("nonempty fixture");
    *last ^= 1;
    fs::write(&input, tampered).expect("write tampered fixture");
    let status = unsafe {
        aegis_ffi::aegis_decrypt_file_password(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::AuthenticationFailure as i32);
    assert!(
        !output.exists(),
        "unauthenticated plaintext must not be published"
    );

    fs::remove_file(input).expect("remove fixture");
}
