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
    /// Implementation state in this workspace.
    pub status: AlgorithmStatus,
    /// Human-readable parameter summary (never secret material).
    pub parameters: &'static str,
    /// The reviewed library/crate intended to back this primitive.
    pub backing_library: &'static str,
}

/// Whether this workspace currently exposes an implementation provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmStatus {
    /// Available in the default build.
    Enabled,
    /// Available only with an explicit compile-time feature.
    Optional,
    /// Deliberately unavailable pending dependency/security review.
    Deferred,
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
                status: AlgorithmStatus::Enabled,
                parameters: "256-bit key, 96-bit counter nonce, max 2^32 invocations",
                backing_library: "aes-gcm (RustCrypto)",
            },
            XChaCha20Poly1305 => AlgorithmInfo {
                id,
                post_quantum: false,
                status: AlgorithmStatus::Enabled,
                parameters: "256-bit key, 192-bit counter nonce, max 2^32 invocations",
                backing_library: "chacha20poly1305 (RustCrypto)",
            },
            HkdfSha256 => AlgorithmInfo {
                id,
                post_quantum: false,
                status: AlgorithmStatus::Enabled,
                parameters: "SHA-256, 32-byte output minimum",
                backing_library: "hkdf (RustCrypto)",
            },
            HkdfSha512 => AlgorithmInfo {
                id,
                post_quantum: false,
                status: AlgorithmStatus::Enabled,
                parameters: "SHA-512, 64-byte output minimum",
                backing_library: "hkdf (RustCrypto)",
            },
            Argon2id => AlgorithmInfo {
                id,
                post_quantum: false,
                status: AlgorithmStatus::Enabled,
                parameters: "Aegis profile m=64 MiB, t=3, p=1; Argon2id v=19 (RFC 9106)",
                backing_library: "argon2 (RustCrypto)",
            },
            MlKem768 => AlgorithmInfo {
                id,
                post_quantum: true,
                status: AlgorithmStatus::Enabled,
                parameters: "ML-KEM-768 (FIPS 203), KEM only — not bulk encryption",
                backing_library: "ml-kem 0.2.3 (RustCrypto)",
            },
            X25519 => AlgorithmInfo {
                id,
                post_quantum: false,
                status: AlgorithmStatus::Enabled,
                parameters: "X25519 (RFC 7748), 32-byte private and public keys",
                backing_library: "x25519-dalek 2.0.1 (RustCrypto)",
            },
            X25519MlKem768Hybrid => AlgorithmInfo {
                id,
                post_quantum: true,
                status: AlgorithmStatus::Enabled,
                parameters: "AegisCrypt v1 combiner: X25519 + ML-KEM-768, HKDF-SHA-256",
                backing_library: "x25519-dalek 2.0.1 + ml-kem 0.2.3 + HKDF-SHA-256",
            },
            MlDsa65 => AlgorithmInfo {
                id,
                post_quantum: true,
                status: AlgorithmStatus::Optional,
                parameters: "ML-DSA-65 (FIPS 204)",
                backing_library: "ml-dsa 0.1.2 (RustCrypto, feature-gated)",
            },
            SlhDsaSha2_128s => AlgorithmInfo {
                id,
                post_quantum: true,
                status: AlgorithmStatus::Deferred,
                parameters: "SLH-DSA-SHA2-128s (FIPS 205), stateless hash-based",
                backing_library: "no provider; deferred pending secret-zeroization and review",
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
    /// X25519 key agreement (RFC 7748).
    X25519,
    /// AegisCrypt v1 X25519 + ML-KEM-768 hybrid composition.
    X25519MlKem768Hybrid,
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
            ParameterSet::X25519 => AlgorithmId::X25519,
            ParameterSet::X25519MlKem768Hybrid => AlgorithmId::X25519MlKem768Hybrid,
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
            ParameterSet::X25519 => "X25519 (RFC 7748)",
            ParameterSet::X25519MlKem768Hybrid => "AegisCrypt v1: X25519 + ML-KEM-768",
            ParameterSet::MlDsa65 => "ML-DSA-65 (FIPS 204)",
            ParameterSet::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s (FIPS 205)",
            ParameterSet::Argon2idDefault => "Argon2id v=19 m=64MiB t=3 p=1 (Aegis profile)",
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
            AlgorithmId::X25519,
            AlgorithmId::X25519MlKem768Hybrid,
            AlgorithmId::MlDsa65,
            AlgorithmId::SlhDsaSha2_128s,
        ] {
            assert!(AlgorithmInfo::get(id).is_some(), "no metadata for {id}");
        }
    }

    #[test]
    fn optional_and_deferred_algorithms_are_not_reported_as_default_enabled() {
        assert_eq!(
            AlgorithmInfo::get(AlgorithmId::MlDsa65).unwrap().status,
            AlgorithmStatus::Optional
        );
        assert_eq!(
            AlgorithmInfo::get(AlgorithmId::SlhDsaSha2_128s)
                .unwrap()
                .status,
            AlgorithmStatus::Deferred
        );
        assert_eq!(
            AlgorithmInfo::get(AlgorithmId::Aes256Gcm).unwrap().status,
            AlgorithmStatus::Enabled
        );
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
        assert_eq!(ParameterSet::X25519.algorithm(), AlgorithmId::X25519);
        assert_eq!(
            ParameterSet::X25519MlKem768Hybrid.algorithm(),
            AlgorithmId::X25519MlKem768Hybrid
        );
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
