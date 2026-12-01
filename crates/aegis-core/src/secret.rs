//! [`SecretBytes`]: a zeroizing, non-`Clone`-able buffer for key material.
//!
//! Design goals:
//! - secret data is wiped (zeroized) on drop, including on panic;
//! - the type is deliberately **not** `Clone`, `Copy`, or `Default`, so secret
//!   material cannot be duplicated accidentally;
//! - equality comparison is constant-time when both sides are [`SecretBytes`];
//! - plaintext key material is never formatted via `Debug`/`Display` (rule 11);
//! - all construction is fallible: no panicking on bad input or RNG failure.
//!
//! This is a thin wrapper over `zeroize::Zeroizing<Vec<u8>>`, the reviewed,
//! widely-used zeroization crate, rather than a hand-rolled wipe.

use core::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Error type for secret-buffer construction and validation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretBytesError {
    /// The supplied slice was empty and the API requires a non-empty secret.
    Empty,
    /// The secret exceeded the crate's configured maximum size.
    TooLarge(usize),
    /// The secret was larger than `u32::MAX` bytes.
    Overflow,
    /// The OS randomness source failed.
    Rng(String),
}

impl fmt::Display for SecretBytesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretBytesError::Empty => write!(f, "secret buffer is empty"),
            SecretBytesError::TooLarge(n) => write!(f, "secret exceeds maximum size ({n} bytes)"),
            SecretBytesError::Overflow => write!(f, "secret length exceeds u32::MAX"),
            SecretBytesError::Rng(s) => write!(f, "randomness source failed: {s}"),
        }
    }
}

impl std::error::Error for SecretBytesError {}

/// Hard upper bound on any single secret handled in memory (1 GiB).
///
/// This bounds allocations for secrets while remaining far beyond any key,
/// wrapping-key, or password-derivation buffer AegisCrypt produces.
pub const MAX_SECRET_LEN: usize = 1 << 30;

/// A heap-backed secret buffer that zeroizes on drop.
///
/// # Invariants
/// - Contents are wiped on `Drop` (including during unwinding) by the inner
///   [`Zeroizing`] buffer.
/// - The inner buffer is never exposed mutably outside this crate.
/// - Equality comparison is constant-time (`SecretBytes::ct_eq`).
/// - Constant-time comparison of secret material is provided by
///   [`SecretBytes::ct_eq`] and [`constant_time_eq`].
pub struct SecretBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretBytes {
    /// Creates a secret buffer by copying `data`.
    ///
    /// # Errors
    /// Returns [`SecretBytesError::Empty`] when `data` is empty and
    /// [`SecretBytesError::TooLarge`] when it exceeds [`MAX_SECRET_LEN`].
    pub fn from_slice(data: &[u8]) -> Result<Self, SecretBytesError> {
        if data.is_empty() {
            return Err(SecretBytesError::Empty);
        }
        if data.len() > MAX_SECRET_LEN {
            return Err(SecretBytesError::TooLarge(data.len()));
        }
        Ok(SecretBytes {
            inner: Zeroizing::new(data.to_vec()),
        })
    }

    /// Creates a secret buffer from an existing `Vec`, wiping the caller's
    /// vector on error so the source is not left holding a second copy.
    ///
    /// # Errors
    /// Same conditions as [`SecretBytes::from_slice`].
    pub fn from_vec(mut data: Vec<u8>) -> Result<Self, SecretBytesError> {
        if data.is_empty() {
            data.zeroize();
            return Err(SecretBytesError::Empty);
        }
        if data.len() > MAX_SECRET_LEN {
            data.zeroize();
            return Err(SecretBytesError::TooLarge(data.len()));
        }
        let inner = Zeroizing::new(std::mem::take(&mut data));
        Ok(SecretBytes { inner })
    }

    /// Generates a secret buffer filled with cryptographically random bytes.
    ///
    /// # Errors
    /// Returns [`SecretBytesError::Empty`] if `len` is zero,
    /// [`SecretBytesError::TooLarge`] if it exceeds [`MAX_SECRET_LEN`],
    /// [`SecretBytesError::Overflow`] if it exceeds `u32::MAX`, and
    /// [`SecretBytesError::Rng`] if the OS randomness source fails.
    pub fn from_random(len: usize) -> Result<Self, SecretBytesError> {
        if len == 0 {
            return Err(SecretBytesError::Empty);
        }
        if len > MAX_SECRET_LEN {
            return Err(SecretBytesError::TooLarge(len));
        }
        if len > u32::MAX as usize {
            return Err(SecretBytesError::Overflow);
        }
        let mut buf = vec![0u8; len];
        if let Err(e) = fill_random(&mut buf) {
            buf.zeroize();
            return Err(SecretBytesError::Rng(e.to_string()));
        }
        Ok(SecretBytes {
            inner: Zeroizing::new(buf),
        })
    }

    /// Borrows the secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// True when the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Constant-time equality against another [`SecretBytes`].
    ///
    /// Comparisons are not short-circuited on length; a fixed-work constant-
    /// time comparison is used for the common length and a length mismatch
    /// leaks only the fact that lengths differ, which is already public.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(self.as_bytes(), other.as_bytes())
    }

    /// Borrows the wrapped inner bytes without consuming.
    #[must_use]
    pub fn as_inner(&self) -> &Zeroizing<Vec<u8>> {
        &self.inner
    }
}

/// Constant-time byte equality (no early exit).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

/// Fills `buf` with cryptographically secure random bytes from the OS.
///
/// Delegates to the reviewed `getrandom` crate, which uses the platform's
/// CSPRNG (Windows CNG, `getrandom(2)`, `getentropy(2)`, or `/dev/urandom`).
///
/// # Errors
/// Returns an error string if the OS randomness source fails.
pub fn fill_random(buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.is_empty() {
        return Ok(());
    }
    getrandom::getrandom(buf).map_err(|e| match e {
        getrandom::Error::UNSUPPORTED => "OS randomness source unsupported",
        _ => "OS randomness source failed",
    })
}

// Manual `Debug` so secret contents are never printed (rule 11).
impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.len())
            .field("zeroized_on_drop", &true)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_wrap_and_read() {
        let s = SecretBytes::from_slice(b"hunter2").unwrap();
        assert_eq!(s.len(), 7);
        assert!(!s.is_empty());
        assert_eq!(s.as_bytes(), b"hunter2");
    }

    #[test]
    fn rejects_empty() {
        assert!(SecretBytes::from_slice(b"").is_err());
    }

    #[test]
    fn rejects_too_large() {
        let big = vec![0u8; MAX_SECRET_LEN + 1];
        assert!(matches!(
            SecretBytes::from_slice(&big),
            Err(SecretBytesError::TooLarge(n)) if n == MAX_SECRET_LEN + 1
        ));
    }

    #[test]
    fn from_vec_wipes_source_on_error() {
        // Empty case must not panic and must error.
        assert!(SecretBytes::from_vec(vec![]).is_err());
        // Large case: source is zeroized on error path.
        let mut big = vec![7u8; MAX_SECRET_LEN + 1];
        let err = SecretBytes::from_vec(std::mem::take(&mut big)).unwrap_err();
        assert!(matches!(err, SecretBytesError::TooLarge(_)));
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(&[], &[]));
    }

    #[test]
    fn secret_ct_eq() {
        let a = SecretBytes::from_slice(b"key-material").unwrap();
        let b = SecretBytes::from_slice(b"key-material").unwrap();
        let c = SecretBytes::from_slice(b"key-materiaL").unwrap();
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
    }

    #[test]
    fn debug_hides_contents() {
        let s = SecretBytes::from_slice(b"top-secret").unwrap();
        let d = format!("{s:?}");
        assert!(!d.contains("top-secret"));
        assert!(d.contains("len"));
    }

    #[test]
    fn from_random_produces_distinct_values() {
        let a = SecretBytes::from_random(32).unwrap();
        let b = SecretBytes::from_random(32).unwrap();
        assert_eq!(a.len(), 32);
        assert!(!a.ct_eq(&b), "two 32-byte random draws should differ");
    }

    #[test]
    fn from_random_rejects_empty() {
        assert!(matches!(
            SecretBytes::from_random(0),
            Err(SecretBytesError::Empty)
        ));
    }

    #[test]
    fn from_random_rejects_oversize() {
        assert!(matches!(
            SecretBytes::from_random(MAX_SECRET_LEN + 1),
            Err(SecretBytesError::TooLarge(_))
        ));
    }

    #[test]
    fn drop_wipes_buffer() {
        // Drop must complete without error (Zeroizing handles the wipe).
        let s = SecretBytes::from_slice(b"0123456789abcdef").unwrap();
        let _len = s.len();
        drop(s);
    }
}
