//! Versioned C ABI for the supported high-level file operations.
//!
//! The ABI accepts UTF-8 paths and raw key bytes. Callers must keep every input
//! buffer valid for the duration of a call and must not mutate it concurrently.

#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::{
    ffi::{c_char, c_void},
    panic::AssertUnwindSafe,
    path::PathBuf,
    slice,
};

use aegis_file::{
    decrypt_file_for_recipient, decrypt_file_with_password,
    decrypt_file_with_password_with_progress, decrypt_folder_with_password_with_progress,
    encrypt_file_for_recipient, encrypt_file_with_password,
    encrypt_file_with_password_with_progress, encrypt_folder_with_password_with_progress,
    FileError, FileOptions, FolderProgress, RecipientPrivateKey, RecipientPublicKey,
};
use aegis_primitives::kem::{
    ML_KEM_768_PRIVATE_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN, X25519_KEY_LEN,
};
use zeroize::Zeroizing;

/// C ABI major/minor version (1.1).
pub const AEGIS_API_VERSION: u32 = 0x0001_0001;
const MAX_PATH_LEN: usize = 32 * 1024;
const MAX_PASSWORD_LEN: usize = aegis_file::MAX_PASSWORD_LEN;

/// Stable status codes returned by every fallible ABI function.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AegisStatus {
    Success = 0,
    InvalidArgument = 1,
    IoFailure = 2,
    OutputExists = 3,
    AuthenticationFailure = 4,
    ResourceLimit = 5,
    UnsupportedProfile = 6,
    CryptoFailure = 7,
    PublicationDurabilityFailure = 8,
    OperationCancelled = 9,
    InternalFailure = 255,
}

/// C callback invoked after a complete file chunk has been processed.
///
/// `total_bytes == u64::MAX` means decryption has not yet authenticated the
/// manifest containing the plaintext length. Return nonzero to continue.
pub type AegisProgressCallback =
    extern "C" fn(bytes_processed: u64, total_bytes: u64, context: *mut c_void) -> u8;

/// Folder callback reports committed file count and cumulative plaintext
/// progress. `total_bytes == u64::MAX` means the complete total is not known.
pub type AegisFolderProgressCallback = extern "C" fn(
    files_completed: u64,
    files_total: u64,
    bytes_processed: u64,
    total_bytes: u64,
    context: *mut c_void,
) -> u8;

/// Returns the ABI version as `(major << 16) | minor`.
#[no_mangle]
pub extern "C" fn aegis_api_version() -> u32 {
    AEGIS_API_VERSION
}

/// Returns a static, NUL-terminated status name. The pointer remains valid for
/// the process lifetime and must not be freed.
#[no_mangle]
pub extern "C" fn aegis_status_name(status: i32) -> *const c_char {
    match status {
        0 => b"AEGIS_SUCCESS\0".as_ptr().cast(),
        1 => b"AEGIS_INVALID_ARGUMENT\0".as_ptr().cast(),
        2 => b"AEGIS_IO_FAILURE\0".as_ptr().cast(),
        3 => b"AEGIS_OUTPUT_EXISTS\0".as_ptr().cast(),
        4 => b"AEGIS_AUTHENTICATION_FAILURE\0".as_ptr().cast(),
        5 => b"AEGIS_RESOURCE_LIMIT\0".as_ptr().cast(),
        6 => b"AEGIS_UNSUPPORTED_PROFILE\0".as_ptr().cast(),
        7 => b"AEGIS_CRYPTO_FAILURE\0".as_ptr().cast(),
        8 => b"AEGIS_PUBLICATION_DURABILITY_FAILURE\0".as_ptr().cast(),
        9 => b"AEGIS_OPERATION_CANCELLED\0".as_ptr().cast(),
        _ => b"AEGIS_INTERNAL_FAILURE\0".as_ptr().cast(),
    }
}

/// Encrypts a file with the fixed v1 password-wrapping profile.
///
/// # Safety
/// Each pointer must reference the stated number of readable bytes. Path
/// buffers must be valid UTF-8. Input and output paths must not alias.
#[no_mangle]
pub unsafe extern "C" fn aegis_encrypt_file_password(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
    chunk_size: u32,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        let options = FileOptions {
            chunk_size: if chunk_size == 0 {
                FileOptions::default().chunk_size
            } else {
                chunk_size
            },
            ..FileOptions::default()
        };
        encrypt_file_with_password(input, output, password, &options)
            .map(|_| ())
            .map_err(status_for_file_error)
    })
}

/// Password encryption with chunk-level progress and cancellation.
///
/// # Safety
/// Pointer requirements match `aegis_encrypt_file_password`. The optional
/// callback must remain valid for the duration of this call, must not unwind
/// across the C ABI, and may be called repeatedly from the calling thread.
#[no_mangle]
pub unsafe extern "C" fn aegis_encrypt_file_password_with_progress(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
    chunk_size: u32,
    progress: Option<AegisProgressCallback>,
    context: *mut c_void,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        let options = FileOptions {
            chunk_size: if chunk_size == 0 {
                FileOptions::default().chunk_size
            } else {
                chunk_size
            },
            ..FileOptions::default()
        };
        encrypt_file_with_password_with_progress(input, output, password, &options, |state| {
            progress.map_or(true, |callback| {
                callback(
                    state.bytes_processed,
                    state.total_bytes.unwrap_or(u64::MAX),
                    context,
                ) != 0
            })
        })
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

/// Decrypts a password-wrapped file. Output is published only after full
/// container authentication.
///
/// # Safety
/// Each pointer must reference the stated number of readable bytes. Path
/// buffers must be valid UTF-8. Input and output paths must not alias.
#[no_mangle]
pub unsafe extern "C" fn aegis_decrypt_file_password(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        decrypt_file_with_password(input, output, password)
            .map(|_| ())
            .map_err(status_for_file_error)
    })
}

/// Password decryption with chunk-level progress and cancellation.
///
/// # Safety
/// Pointer and callback requirements match
/// `aegis_encrypt_file_password_with_progress`.
#[no_mangle]
pub unsafe extern "C" fn aegis_decrypt_file_password_with_progress(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
    progress: Option<AegisProgressCallback>,
    context: *mut c_void,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        decrypt_file_with_password_with_progress(input, output, password, |state| {
            progress.map_or(true, |callback| {
                callback(
                    state.bytes_processed,
                    state.total_bytes.unwrap_or(u64::MAX),
                    context,
                ) != 0
            })
        })
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

/// Recursively encrypts regular files into independent authenticated
/// containers. Completed files remain published if cancelled or on failure.
///
/// # Safety
/// Directory pointers must reference valid UTF-8 paths. The callback must
/// remain valid for the duration of this call and must not unwind across the
/// C ABI.
#[no_mangle]
pub unsafe extern "C" fn aegis_encrypt_folder_password_with_progress(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
    chunk_size: u32,
    progress: Option<AegisFolderProgressCallback>,
    context: *mut c_void,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        let options = FileOptions {
            chunk_size: if chunk_size == 0 {
                FileOptions::default().chunk_size
            } else {
                chunk_size
            },
            ..FileOptions::default()
        };
        encrypt_folder_with_password_with_progress(input, output, password, &options, |state| {
            folder_progress(progress, state, context)
        })
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

/// Recursively decrypts authenticated containers into a destination tree.
/// Each published file has passed complete chunk, manifest, and EOF checks;
/// earlier files may remain if a later container fails.
///
/// # Safety
/// Pointer and callback requirements match
/// `aegis_encrypt_folder_password_with_progress`.
#[no_mangle]
pub unsafe extern "C" fn aegis_decrypt_folder_password_with_progress(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    password: *const u8,
    password_len: usize,
    progress: Option<AegisFolderProgressCallback>,
    context: *mut c_void,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let password = unsafe { bytes(password, password_len, MAX_PASSWORD_LEN)? };
        decrypt_folder_with_password_with_progress(input, output, password, |state| {
            folder_progress(progress, state, context)
        })
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

fn folder_progress(
    progress: Option<AegisFolderProgressCallback>,
    state: FolderProgress,
    context: *mut c_void,
) -> bool {
    progress.map_or(true, |callback| {
        callback(
            state.files_completed,
            state.files_total,
            state.bytes_processed,
            state.total_bytes.unwrap_or(u64::MAX),
            context,
        ) != 0
    })
}

/// Encrypts a file for a single X25519 + ML-KEM-768 recipient.
///
/// # Safety
/// Every pointer must reference a readable buffer of the corresponding fixed
/// key length (16, ML-KEM-768 public-key length, and 32 bytes). Path buffers
/// must be valid UTF-8. Input and output paths must not alias.
#[no_mangle]
pub unsafe extern "C" fn aegis_encrypt_file_recipient(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    recipient_id: *const u8,
    mlkem_public_key: *const u8,
    x25519_public_key: *const u8,
    chunk_size: u32,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let recipient_id = unsafe { fixed_bytes::<16>(recipient_id)? };
        let mlkem = unsafe { fixed_bytes::<ML_KEM_768_PUBLIC_KEY_LEN>(mlkem_public_key)? };
        let x25519 = unsafe { fixed_bytes::<X25519_KEY_LEN>(x25519_public_key)? };
        let options = FileOptions {
            chunk_size: if chunk_size == 0 {
                FileOptions::default().chunk_size
            } else {
                chunk_size
            },
            ..FileOptions::default()
        };
        encrypt_file_for_recipient(
            input,
            output,
            RecipientPublicKey {
                recipient_id,
                mlkem_public_key: &mlkem,
                x25519_public_key: &x25519,
            },
            &options,
        )
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

/// Decrypts a single-recipient X25519 + ML-KEM-768 container.
///
/// # Safety
/// Every pointer must reference a readable buffer of the corresponding fixed
/// key length (16, ML-KEM-768 private-key length, and 32 bytes). Path buffers
/// must be valid UTF-8. Input and output paths must not alias.
#[no_mangle]
pub unsafe extern "C" fn aegis_decrypt_file_recipient(
    input: *const u8,
    input_len: usize,
    output: *const u8,
    output_len: usize,
    recipient_id: *const u8,
    mlkem_private_key: *const u8,
    x25519_private_key: *const u8,
) -> i32 {
    guarded(|| {
        let input = unsafe { path_from_bytes(input, input_len)? };
        let output = unsafe { path_from_bytes(output, output_len)? };
        let recipient_id = unsafe { fixed_bytes::<16>(recipient_id)? };
        let mlkem = Zeroizing::new(unsafe {
            fixed_bytes::<ML_KEM_768_PRIVATE_KEY_LEN>(mlkem_private_key)?
        });
        let x25519 = Zeroizing::new(unsafe { fixed_bytes::<X25519_KEY_LEN>(x25519_private_key)? });
        decrypt_file_for_recipient(
            input,
            output,
            RecipientPrivateKey {
                recipient_id,
                mlkem_private_key: &mlkem,
                x25519_private_key: &x25519,
            },
        )
        .map(|_| ())
        .map_err(status_for_file_error)
    })
}

fn guarded(operation: impl FnOnce() -> Result<(), AegisStatus>) -> i32 {
    match std::panic::catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => AegisStatus::Success as i32,
        Ok(Err(status)) => status as i32,
        Err(_) => AegisStatus::InternalFailure as i32,
    }
}

fn status_for_file_error(error: FileError) -> AegisStatus {
    match error {
        FileError::InvalidInput => AegisStatus::InvalidArgument,
        FileError::Io(_) => AegisStatus::IoFailure,
        FileError::PublicationDurability(_) => AegisStatus::PublicationDurabilityFailure,
        FileError::OutputExists => AegisStatus::OutputExists,
        FileError::Cancelled => AegisStatus::OperationCancelled,
        FileError::IntegrityFailure => AegisStatus::AuthenticationFailure,
        FileError::ResourceLimit => AegisStatus::ResourceLimit,
        FileError::UnsafePath => AegisStatus::InvalidArgument,
        FileError::WrongProfile => AegisStatus::UnsupportedProfile,
        FileError::Format(_) | FileError::CryptoFailure => AegisStatus::CryptoFailure,
        _ => AegisStatus::InternalFailure,
    }
}

unsafe fn path_from_bytes(pointer: *const u8, length: usize) -> Result<PathBuf, AegisStatus> {
    let value = unsafe { bytes(pointer, length, MAX_PATH_LEN)? };
    if value.is_empty() || value.contains(&0) {
        return Err(AegisStatus::InvalidArgument);
    }
    let value = std::str::from_utf8(value).map_err(|_| AegisStatus::InvalidArgument)?;
    Ok(PathBuf::from(value))
}

unsafe fn fixed_bytes<const N: usize>(pointer: *const u8) -> Result<[u8; N], AegisStatus> {
    if pointer.is_null() {
        return Err(AegisStatus::InvalidArgument);
    }
    let source = unsafe { slice::from_raw_parts(pointer, N) };
    let mut result = [0u8; N];
    result.copy_from_slice(source);
    Ok(result)
}

unsafe fn bytes<'a>(
    pointer: *const u8,
    length: usize,
    maximum: usize,
) -> Result<&'a [u8], AegisStatus> {
    if pointer.is_null() || length == 0 || length > maximum {
        return Err(AegisStatus::InvalidArgument);
    }
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_and_status_names_are_stable() {
        assert_eq!(aegis_api_version(), 0x0001_0001);
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(aegis_status_name(4)) }.to_bytes(),
            b"AEGIS_AUTHENTICATION_FAILURE"
        );
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(aegis_status_name(-1)) }.to_bytes(),
            b"AEGIS_INTERNAL_FAILURE"
        );
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(aegis_status_name(8)) }.to_bytes(),
            b"AEGIS_PUBLICATION_DURABILITY_FAILURE"
        );
    }

    #[test]
    fn invalid_pointer_and_length_are_rejected_without_panicking() {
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
        let output = b"output";
        let password = b"";
        let status = unsafe {
            aegis_encrypt_file_password(
                input.as_ptr(),
                input.len(),
                output.as_ptr(),
                output.len(),
                password.as_ptr(),
                password.len(),
                0,
            )
        };
        assert_eq!(status, AegisStatus::InvalidArgument as i32);
    }
}
