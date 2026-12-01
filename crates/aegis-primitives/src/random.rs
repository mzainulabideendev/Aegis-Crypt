//! Fallible access to the operating-system cryptographic random source.

use core::fmt;

/// Randomness-source failure with no platform or secret details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("operating-system randomness unavailable")
    }
}

impl std::error::Error for RandomError {}

/// Fills `output` using the operating-system CSPRNG.
///
/// Empty output is accepted and performs no system call.
pub fn fill_random(output: &mut [u8]) -> Result<(), RandomError> {
    if output.is_empty() {
        return Ok(());
    }
    getrandom::getrandom(output).map_err(|_| RandomError)
}

/// Returns exactly `N` random bytes from the operating-system CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut output = [0u8; N];
    fill_random(&mut output)?;
    Ok(output)
}
