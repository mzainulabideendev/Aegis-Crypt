/// Static, user-facing facts about this build.
///
/// These values describe the desktop host only. They do not claim that the
/// Rust cryptographic engine is linked, audited, or production-ready.
abstract final class AppInfo {
  static const String name = 'AegisCrypt';
  static const String productName = 'AegisCrypt Desktop';
  static const String version = '1.0.0-rc.1';
  static const String buildNumber = '1';
  static const String tagline =
      'Authenticated, chunked file encryption for the desktop.';

  static const String repositoryUrl =
      'https://github.com/mzainulabideendev/Aegis-Crypt';
  static const String license = 'MIT OR Apache-2.0';

  /// The status of the native engine in this milestone.
  static const String engineStatus = 'Not linked';
  static const String engineMilestone = 'Milestone 2';

  /// Version and ABI exported by the Rust core in this repository.
  static const String coreVersion = '1.0.0-rc.1';
  static const String ffiAbi = 'aegis-ffi C ABI 1.1 (source)';
  static const String fileFormat = 'AEGISCRYPT file format v1';

  static const String releaseStatus =
      'Public pre-release for evaluation. Not independently audited.';
  static const String dataWarning =
      'Do not use this build to protect irreplaceable data.';

  static const List<AlgorithmInfo> algorithms = <AlgorithmInfo>[
    AlgorithmInfo(
      name: 'XChaCha20-Poly1305',
      role: 'File and manifest encryption',
      detail:
          '256-bit authenticated encryption. Every container uses a fresh '
          'random data-encryption key and domain-separated nonces.',
    ),
    AlgorithmInfo(
      name: 'Argon2id',
      role: 'Password key derivation',
      detail:
          'The v1 profile fixes Argon2id v19, 64 MiB, 3 passes, and 1 lane. '
          'Passwords protect a wrapping key, never file data directly.',
    ),
    AlgorithmInfo(
      name: 'HKDF-SHA-256',
      role: 'Purpose-separated key derivation',
      detail:
          'Versioned purposes and authenticated context separate wrapping, '
          'authentication, and key-commitment material.',
    ),
    AlgorithmInfo(
      name: 'ML-KEM-768 + X25519',
      role: 'Recipient key wrapping',
      detail:
          'The v1 recipient profile combines a post-quantum KEM with a '
          'classical key agreement to wrap the per-file data key.',
    ),
    AlgorithmInfo(
      name: 'HMAC-SHA-256',
      role: 'Key commitment',
      detail:
          'A separate derived key commits to the selected data key before '
          'any record is decrypted.',
    ),
  ];
}

/// One row in the cryptographic profile table.
final class AlgorithmInfo {
  const AlgorithmInfo({
    required this.name,
    required this.role,
    required this.detail,
  });

  final String name;
  final String role;
  final String detail;
}
