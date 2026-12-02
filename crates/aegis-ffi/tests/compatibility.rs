use std::{
    ffi::c_void,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

extern "C" fn cancel_progress(_processed: u64, _total: u64, _context: *mut c_void) -> u8 {
    0
}

extern "C" fn cancel_after_first_folder_file(
    files_completed: u64,
    _files_total: u64,
    _bytes_processed: u64,
    _total_bytes: u64,
    _context: *mut c_void,
) -> u8 {
    u8::from(files_completed < 1)
}

extern "C" fn continue_folder_progress(
    _files_completed: u64,
    _files_total: u64,
    _bytes_processed: u64,
    _total_bytes: u64,
    _context: *mut c_void,
) -> u8 {
    1
}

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

    fs::write(&input, &one_byte).expect("restore one-byte vector");
    let status = unsafe {
        aegis_ffi::aegis_decrypt_file_password_with_progress(
            input_bytes.as_ptr(),
            input_bytes.len(),
            output_bytes.as_ptr(),
            output_bytes.len(),
            password.as_ptr(),
            password.len(),
            Some(cancel_progress),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::OperationCancelled as i32);
    assert!(
        !output.exists(),
        "cancelled operation must not publish plaintext"
    );

    fs::remove_file(input).expect("remove fixture");
}

#[test]
fn c_abi_folder_progress_cancellation_keeps_only_committed_containers() {
    let input = unique_path("source");
    let encrypted = unique_path("encrypted");
    let restored = unique_path("restored");
    fs::create_dir(&input).expect("create source folder");
    fs::write(input.join("a.txt"), b"first").expect("write first file");
    fs::write(input.join("b.txt"), b"second").expect("write second file");
    let input_bytes = input.to_string_lossy().as_bytes().to_vec();
    let encrypted_bytes = encrypted.to_string_lossy().as_bytes().to_vec();
    let restored_bytes = restored.to_string_lossy().as_bytes().to_vec();
    let password = b"folder ABI password";

    let status = unsafe {
        aegis_ffi::aegis_encrypt_folder_password_with_progress(
            input_bytes.as_ptr(),
            input_bytes.len(),
            encrypted_bytes.as_ptr(),
            encrypted_bytes.len(),
            password.as_ptr(),
            password.len(),
            0,
            Some(cancel_after_first_folder_file),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::OperationCancelled as i32);
    let containers = fs::read_dir(&encrypted)
        .expect("partial encrypted folder remains recoverable")
        .map(|entry| entry.expect("read container entry").path())
        .collect::<Vec<_>>();
    assert_eq!(containers.len(), 1);
    assert_eq!(
        containers[0].extension().and_then(|value| value.to_str()),
        Some("agc")
    );

    let status = unsafe {
        aegis_ffi::aegis_decrypt_folder_password_with_progress(
            encrypted_bytes.as_ptr(),
            encrypted_bytes.len(),
            restored_bytes.as_ptr(),
            restored_bytes.len(),
            password.as_ptr(),
            password.len(),
            Some(continue_folder_progress),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(status, aegis_ffi::AegisStatus::Success as i32);
    let restored_files = fs::read_dir(&restored)
        .expect("read authenticated restored folder")
        .map(|entry| entry.expect("read restored entry").path())
        .collect::<Vec<_>>();
    assert_eq!(restored_files.len(), 1);
    assert_eq!(
        fs::read(&restored_files[0]).expect("read restored file"),
        b"first"
    );

    fs::remove_dir_all(input).expect("remove source folder");
    fs::remove_dir_all(encrypted).expect("remove partial encrypted folder");
    fs::remove_dir_all(restored).expect("remove restored folder");
}
