//! Algorithm metadata and parameter sets.
//!
//! This module documents the cryptographic parameters AegisCrypt uses for each
//! production algorithm. It does **not** implement any primitive — primitives
//! live in `aegis-primitives` and are sourced from reviewed libraries.
//!
//! The registry below is intentionally production-only. Experimental
//! constructions belong in `research/` and must not appear here.

use crate::identifiers::AlgorithmId;

/// Descriptor for a production algorithm: its identity and a short note on the
/// security goal / library it will be backed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// The stable algorithm identifier.
    pub id: AlgorithmId,
    /// Whether this algorithm targets post-quantum resistance.
    ///
    /// **Caveat:** being post-quantum does NOT guarantee security (rule 13).
    pub post_quantum: bool,
    /// Human-readable parameter summary (never secret material).
    pub parameters: &'static str,
    /// The reviewed library/crate intended to back this primitive.
    pub backing_library: &'static str,
}

impl AlgorithmInfo {
    /// Look up metadata for a production algorithm identifier.
    #[must_use]
    pub fn get(id: AlgorithmId) -> Option<Self> {
        use AlgorithmId::*;
        let info = match id {
            Aes256Gcm => AlgorithmInfo {
                id,
                post_quantum: false,
                parameters: "256-bit key, 96-bit nonce (random, never reused)",
                backing_library: "aes-gcm (RustCrypto)",
            },
            XChaCha20Poly1305 => AlgorithmInfo {
                id,
                post_quantum: false,
                parameters: "256-bit key, 192-bit nonce (XChaCha20)",
                backing_library: "chacha20poly1305 (RustCrypto)",
            },
            HkdfSha256 => AlgorithmInfo {
                id,
                post_quantum: false,
                parameters: "SHA-256, 32-byte output minimum",
                backing_library: "hkdf (RustCrypto)",
            },
            HkdfSha512 => AlgorithmInfo {
                id,
                post_quantum: false,
                parameters: "SHA-512, 64-byte output minimum",
                backing_library: "hkdf (RustCrypto)",
            },
            Argon2id => AlgorithmInfo {
                id,
                post_quantum: false,
                parameters: "m=64 MiB, t=3, p=1 (RFC 9106 recommended)",
                backing_library: "argon2 (RustCrypto)",
            },
            MlKem768 => AlgorithmInfo {
                id,
                post_quantum: true,
                parameters: "ML-KEM-768 (FIPS 203), KEM only — not bulk encryption",
                backing_library: "ml-kem / pqcrypto (reviewed)",
            },
            MlDsa65 => AlgorithmInfo {
                id,
                post_quantum: true,
                parameters: "ML-DSA-65 (FIPS 204)",
                backing_library: "ml-dsa / pqcrypto (reviewed)",
            },
            SlhDsaSha2_128s => AlgorithmInfo {
                id,
                post_quantum: true,
                parameters: "SLH-DSA-SHA2-128s (FIPS 205), stateless hash-based",
                backing_library: "slh-dsa / pqcrypto (reviewed)",
            },
        };
        Some(info)
    }

    /// Returns true if the algorithm is post-quantum targeted.
    ///
    /// Callers MUST NOT infer security from this alone (rule 13).
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.post_quantum
    }
}

/// A concrete, versioned parameter set for a KEM or signature algorithm.
///
/// Kept as a lightweight struct so future phases (aegis-kem, aegis-keymanager)
/// can pass parameter sets explicitly rather than via global configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterSet {
    /// NIST ML-KEM-768 (FIPS 203).
    MlKem768,
    /// NIST ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// NIST SLH-DSA-SHA2-128s (FIPS 205).
    SlhDsaSha2_128s,
    /// Argon2id with the RFC 9106 recommended parameters.
    Argon2idDefault,
}

impl ParameterSet {
    /// The algorithm identifier this parameter set belongs to.
    #[must_use]
    pub fn algorithm(&self) -> AlgorithmId {
        match self {
            ParameterSet::MlKem768 => AlgorithmId::MlKem768,
            ParameterSet::MlDsa65 => AlgorithmId::MlDsa65,
            ParameterSet::SlhDsaSha2_128s => AlgorithmId::SlhDsaSha2_128s,
            ParameterSet::Argon2idDefault => AlgorithmId::Argon2id,
        }
    }

    /// Human-readable parameter summary.
    #[must_use]
    pub fn summary(&self) -> &'static str {
        match self {
            ParameterSet::MlKem768 => "ML-KEM-768 (FIPS 203)",
            ParameterSet::MlDsa65 => "ML-DSA-65 (FIPS 204)",
            ParameterSet::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s (FIPS 205)",
            ParameterSet::Argon2idDefault => "Argon2id m=64MiB t=3 p=1 (RFC 9106)",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identifiers::AlgorithmId;

    #[test]
    fn all_production_ids_have_metadata() {
        for id in [
            AlgorithmId::Aes256Gcm,
            AlgorithmId::XChaCha20Poly1305,
            AlgorithmId::HkdfSha256,
            AlgorithmId::HkdfSha512,
            AlgorithmId::Argon2id,
            AlgorithmId::MlKem768,
            AlgorithmId::MlDsa65,
            AlgorithmId::SlhDsaSha2_128s,
        ] {
            assert!(AlgorithmInfo::get(id).is_some(), "no metadata for {id}");
        }
    }

    #[test]
    fn post_quantum_flags_are_correct() {
        assert!(
            !AlgorithmInfo::get(AlgorithmId::Aes256Gcm)
                .unwrap()
                .post_quantum
        );
        assert!(
            AlgorithmInfo::get(AlgorithmId::MlKem768)
                .unwrap()
                .post_quantum
        );
        assert!(
            AlgorithmInfo::get(AlgorithmId::MlDsa65)
                .unwrap()
                .post_quantum
        );
    }

    #[test]
    fn parameter_sets_map_to_ids() {
        assert_eq!(ParameterSet::MlKem768.algorithm(), AlgorithmId::MlKem768);
        assert_eq!(
            ParameterSet::Argon2idDefault.algorithm(),
            AlgorithmId::Argon2id
        );
        assert_eq!(
            ParameterSet::SlhDsaSha2_128s.algorithm(),
            AlgorithmId::SlhDsaSha2_128s
        );
    }
}
