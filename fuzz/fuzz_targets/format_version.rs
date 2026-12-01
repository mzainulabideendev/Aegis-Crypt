#![no_main]

//! Fuzz target: the 4-byte format-version decoder must never panic and must
//! reject the reserved `0.x` series. Any accepted version must round-trip.

use aegis_core::FormatVersion;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut bytes = [0u8; 4];
    let n = data.len().min(4);
    bytes[..n].copy_from_slice(&data[..n]);
    if let Some(version) = FormatVersion::from_bytes(bytes) {
        assert!(version.major() >= 1);
        assert_eq!(FormatVersion::from_bytes(version.to_bytes()), Some(version));
    }
});
