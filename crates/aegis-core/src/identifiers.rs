//! Versioned algorithm identifiers and encrypted-format versioning.
//!
//! AegisCrypt keeps every algorithm and container format explicitly versioned
//! so that:
//! - interoperability is never silently broken (security rule 15), and
//! - callers can detect unsupported or downgraded formats before use.
//!
//! The registry in this module is intentionally small and production-only.
//! Experimental constructions MUST NOT appear here; they live under `research/`
//! and are rejected from production formats until independently reviewed.

/// Magic header bytes for every AegisCrypt encrypted container.
pub const MAGIC: [u8; 8] = *b"AEGCRYPT";

/// A major/minor version pair for an encrypted-format revision.
///
/// Construction is fallible: the reserved `0.x` series is rejected. Fields are
/// private so an invalid version cannot be built by struct literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FormatVersion {
    major: u16,
    minor: u16,
}

impl FormatVersion {
    /// The current format revision produced by this build.
    pub const CURRENT: Self = FormatVersion { major: 1, minor: 0 };

    /// Constructs a version, or returns `None` for the reserved `0.x` series.
    ///
    /// Major must be at least 1; any minor value is accepted.
    #[must_use]
    pub const fn try_new(major: u16, minor: u16) -> Option<Self> {
        if major == 0 {
            None
        } else {
            Some(FormatVersion { major, minor })
        }
    }

    /// Major format revision; a change here breaks backward compatibility.
    #[must_use]
    pub const fn major(self) -> u16 {
        self.major
    }

    /// Minor format revision; additive and compatible within the same major.
    #[must_use]
    pub const fn minor(self) -> u16 {
        self.minor
    }

    /// Encodes to the canonical 4-byte wire form (major, minor, both big-endian).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 4] {
        [
            (self.major >> 8) as u8,
            self.major as u8,
            (self.minor >> 8) as u8,
            self.minor as u8,
        ]
    }

    /// Decodes from the canonical 4-byte wire form.
    ///
    /// Returns `None` for the reserved `0.x` series (major == 0).
    #[must_use]
    pub fn from_bytes(b: [u8; 4]) -> Option<Self> {
        let major = u16::from_be_bytes([b[0], b[1]]);
        let minor = u16::from_be_bytes([b[2], b[3]]);
        FormatVersion::try_new(major, minor)
    }
}

impl core::fmt::Display for FormatVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Stable identifier for a cryptographic algorithm or construction.
///
/// The `as_str` value is the canonical identifier used in wire formats and
/// documentation. These are production identifiers only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmId {
    /// AES-256 in GCM authenticated-encryption mode (NIST SP 800-38D).
    Aes256Gcm,
    /// XChaCha20 with Poly1305 (IETF RFC draft-irtf-cfrg-xchacha).
    XChaCha20Poly1305,
    /// HKDF-SHA-256 (RFC 5869).
    HkdfSha256,
    /// HKDF-SHA-512 (RFC 5869).
    HkdfSha512,
    /// Argon2id password KDF (RFC 9106).
    Argon2id,
    /// NIST ML-KEM key-encapsulation mechanism (FIPS 203).
    MlKem768,
    /// X25519 key agreement (RFC 7748).
    X25519,
    /// AegisCrypt v1 hybrid composition of X25519 and ML-KEM-768.
    X25519MlKem768Hybrid,
    /// NIST ML-DSA digital signature (FIPS 204).
    MlDsa65,
    /// NIST SLH-DSA hash-based signature (FIPS 205).
    SlhDsaSha2_128s,
}

impl AlgorithmId {
    /// Canonical string identifier (stable wire form). Never change these.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AlgorithmId::Aes256Gcm => "AES-256-GCM",
            AlgorithmId::XChaCha20Poly1305 => "XCHACHA20-POLY1305",
            AlgorithmId::HkdfSha256 => "HKDF-SHA-256",
            AlgorithmId::HkdfSha512 => "HKDF-SHA-512",
            AlgorithmId::Argon2id => "ARGON2ID",
            AlgorithmId::MlKem768 => "ML-KEM-768",
            AlgorithmId::X25519 => "X25519",
            AlgorithmId::X25519MlKem768Hybrid => "X25519-ML-KEM-768-HYBRID",
            AlgorithmId::MlDsa65 => "ML-DSA-65",
            AlgorithmId::SlhDsaSha2_128s => "SLH-DSA-SHA2-128S",
        }
    }

    /// Resolves a canonical string identifier back to an [`AlgorithmId`].
    #[must_use]
    pub fn from_str_ci(s: &str) -> Option<Self> {
        use AlgorithmId::*;
        match s.to_ascii_uppercase().as_str() {
            "AES-256-GCM" | "AES256GCM" => Some(Aes256Gcm),
            "XCHACHA20-POLY1305" | "XCHACHA20POLY1305" => Some(XChaCha20Poly1305),
            "HKDF-SHA-256" | "HKDFSHA256" => Some(HkdfSha256),
            "HKDF-SHA-512" | "HKDFSHA512" => Some(HkdfSha512),
            "ARGON2ID" => Some(Argon2id),
            "ML-KEM-768" | "MLKEM768" => Some(MlKem768),
            "X25519" => Some(X25519),
            "X25519-ML-KEM-768-HYBRID" | "X25519MLKEM768HYBRID" => Some(X25519MlKem768Hybrid),
            "ML-DSA-65" | "MLDSA65" => Some(MlDsa65),
            "SLH-DSA-SHA2-128S" | "SLHDSASHA2128S" => Some(SlhDsaSha2_128s),
            _ => None,
        }
    }

    /// Resolves only the exact canonical wire identifier.
    ///
    /// Unlike [`AlgorithmId::from_str_ci`], this rejects case variants and
    /// aliases so decoders can enforce a single wire representation.
    #[must_use]
    pub fn from_canonical_str(s: &str) -> Option<Self> {
        use AlgorithmId::*;
        match s {
            "AES-256-GCM" => Some(Aes256Gcm),
            "XCHACHA20-POLY1305" => Some(XChaCha20Poly1305),
            "HKDF-SHA-256" => Some(HkdfSha256),
            "HKDF-SHA-512" => Some(HkdfSha512),
            "ARGON2ID" => Some(Argon2id),
            "ML-KEM-768" => Some(MlKem768),
            "X25519" => Some(X25519),
            "X25519-ML-KEM-768-HYBRID" => Some(X25519MlKem768Hybrid),
            "ML-DSA-65" => Some(MlDsa65),
            "SLH-DSA-SHA2-128S" => Some(SlhDsaSha2_128s),
            _ => None,
        }
    }
}

impl core::fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(major: u16, minor: u16) -> FormatVersion {
        FormatVersion::try_new(major, minor).unwrap()
    }

    #[test]
    fn version_roundtrip_wire() {
        let v = FormatVersion::CURRENT;
        assert_eq!(v, version(1, 0));
        assert_eq!(v.major(), 1);
        assert_eq!(v.minor(), 0);
        assert_eq!(FormatVersion::from_bytes(v.to_bytes()), Some(v));
        // Big-endian: major=1 -> [0, 1], minor=1 -> [0, 1]
        assert_eq!(FormatVersion::from_bytes([0, 1, 0, 1]), Some(version(1, 1)));
        // major=2 -> [0, 2], minor=3 -> [0, 3]
        assert_eq!(FormatVersion::from_bytes([0, 2, 0, 3]), Some(version(2, 3)));
    }

    #[test]
    fn version_reserved_rejected() {
        // Major version 0 is reserved and never valid (big-endian: [0,0] major).
        assert_eq!(FormatVersion::from_bytes([0, 0, 0, 0]), None);
        assert_eq!(FormatVersion::from_bytes([0, 0, 0, 1]), None);
        assert_eq!(FormatVersion::try_new(0, 0), None);
        assert_eq!(FormatVersion::try_new(0, 7), None);
        // Minor of 0 is valid (major=1).
        assert_eq!(FormatVersion::from_bytes([0, 1, 0, 0]), Some(version(1, 0)));
    }

    #[test]
    fn version_display() {
        assert_eq!(version(2, 3).to_string(), "2.3");
        assert_eq!(FormatVersion::CURRENT.to_string(), "1.0");
    }

    #[test]
    fn magic_header() {
        assert_eq!(MAGIC, *b"AEGCRYPT");
        assert_eq!(MAGIC.len(), 8);
    }

    #[test]
    fn algorithm_id_string_roundtrip() {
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
            assert_eq!(AlgorithmId::from_str_ci(id.as_str()), Some(id), "{}", id);
        }
        assert_eq!(
            AlgorithmId::from_str_ci("AES-256-GCM"),
            Some(AlgorithmId::Aes256Gcm)
        );
        assert_eq!(AlgorithmId::from_str_ci("not-an-algorithm"), None);
        assert_eq!(AlgorithmId::from_str_ci(""), None);
        assert_eq!(
            AlgorithmId::from_canonical_str("AES-256-GCM"),
            Some(AlgorithmId::Aes256Gcm)
        );
        assert_eq!(AlgorithmId::from_canonical_str("aes-256-gcm"), None);
        assert_eq!(AlgorithmId::from_canonical_str("AES256GCM"), None);
    }
}
