//! Windows Data Protection API (DPAPI) provider.
//!
//! Records are protected with `CryptProtectData` under the current Windows user
//! (`CRYPTPROTECT_UI_FORBIDDEN`, no machine-wide scope). Another user on the
//! same machine must not be able to unseal a record merely by reading the file.
//!
//! DPAPI derives its protection key from the user's logon credentials and
//! machine context. A record copied to another machine or user profile fails to
//! unseal. DPAPI does **not** prevent an attacker with the same live user token
//! from calling `CryptUnprotectData`; endpoint compromise remains out of scope.
//!
//! This module declares the narrow Crypt32 surface directly so the crate has no
//! import-library build dependency. Every pointer use is contained in a small
//! `unsafe` block with a safety comment.

#![allow(unsafe_code)]

use core::ffi::c_void;
use std::ptr;

use aegis_primitives::hash::{hash, HashAlgorithm};
use zeroize::Zeroizing;

use super::{DeviceProtector, ProtectionContext};
use crate::KeyStoreError;

const DPAPI_PREFIX: &[u8; 8] = b"DPAPI1\0\0";
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

/// Win32 `DATA_BLOB` (`CRYPT_INTEGER_BLOB`).
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        optional_entropy: *const DataBlob,
        reserved: *const c_void,
        prompt: *const c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;

    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *mut u16,
        optional_entropy: *const DataBlob,
        reserved: *const c_void,
        prompt: *const c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

/// Windows user-bound DPAPI protector.
#[derive(Debug, Clone, Copy, Default)]
pub struct DpapiProtector;

impl DpapiProtector {
    /// Creates a current-user DPAPI protector.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl DeviceProtector for DpapiProtector {
    fn name(&self) -> &'static str {
        "Windows DPAPI (current user)"
    }

    fn seal(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        let entropy = entropy_for(context);
        let input = DataBlob {
            cb_data: u32::try_from(plaintext.len()).map_err(|_| KeyStoreError::BackendFailure)?,
            pb_data: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| KeyStoreError::BackendFailure)?,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // SAFETY: input and entropy point to live buffers for the duration of
        // the call; output is initialized and, on success, points to a Crypt32
        // allocation released below with LocalFree.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(KeyStoreError::BackendFailure);
        }
        // SAFETY: on success Crypt32 returns a valid buffer of cb_data bytes.
        let protected = unsafe {
            std::slice::from_raw_parts(output.pb_data.cast_const(), output.cb_data as usize)
        }
        .to_vec();
        // SAFETY: LocalFree accepts the pointer returned by Crypt32.
        unsafe {
            LocalFree(output.pb_data.cast());
        }
        let mut sealed = Vec::with_capacity(DPAPI_PREFIX.len() + protected.len());
        sealed.extend_from_slice(DPAPI_PREFIX);
        sealed.extend_from_slice(&protected);
        Ok(sealed)
    }

    fn unseal(
        &self,
        context: &ProtectionContext,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        if sealed.len() <= DPAPI_PREFIX.len() || &sealed[..DPAPI_PREFIX.len()] != DPAPI_PREFIX {
            return Err(KeyStoreError::Corrupt);
        }
        let protected = &sealed[DPAPI_PREFIX.len()..];
        if protected.is_empty() {
            return Err(KeyStoreError::Corrupt);
        }
        let entropy = entropy_for(context);
        let input = DataBlob {
            cb_data: u32::try_from(protected.len()).map_err(|_| KeyStoreError::Corrupt)?,
            pb_data: protected.as_ptr().cast_mut(),
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| KeyStoreError::BackendFailure)?,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // SAFETY: see seal; all input and output pointers are valid.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err(KeyStoreError::Corrupt);
        }
        if output.pb_data.is_null() {
            return Err(KeyStoreError::Corrupt);
        }
        // SAFETY: on success Crypt32 returns a valid plaintext buffer.
        let plaintext = unsafe {
            std::slice::from_raw_parts(output.pb_data.cast_const(), output.cb_data as usize)
        }
        .to_vec();
        // DPAPI has written into this allocation; best-effort wipe it before
        // returning it to the allocator.
        // SAFETY: the pointer and length are the ones returned above.
        unsafe {
            ptr::write_bytes(output.pb_data, 0, output.cb_data as usize);
            LocalFree(output.pb_data.cast());
        }
        Ok(Zeroizing::new(plaintext))
    }
}

fn entropy_for(context: &ProtectionContext) -> [u8; 32] {
    let mut input = Vec::with_capacity(64 + 16);
    input.extend_from_slice(b"aegis/v1/dpapi/");
    input.extend_from_slice(context.purpose.as_str().as_bytes());
    input.extend_from_slice(context.key_id.as_bytes());
    input.extend_from_slice(&context.device_binding);
    let digest = hash(HashAlgorithm::Sha256, &input);
    let mut entropy = [0u8; 32];
    entropy.copy_from_slice(&digest[..32]);
    entropy
}
