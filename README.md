# AegisCrypt

**A universal, cross-platform, open-source-first encryption ecosystem**  
for individuals, developers, businesses, and organizations.

---

## Vision

AegisCrypt provides a reliable cryptographic platform for:

- File and folder encryption
- Large-file chunked encryption
- Password-protected encryption
- Public-key / recipient-based encryption
- Secure messaging and data streams
- Database field and record encryption
- Application-data encryption
- Key generation, backup, rotation, and recovery
- Cryptographic algorithm agility
- Developer APIs and SDKs
- CLI automation
- Cross-platform desktop and mobile applications

## Security Posture

AegisCrypt follows **non-negotiable security rules**:

1. **No invented security claims** — we do not describe algorithms as "unbreakable"
2. **Established primitives only** for production — AES-256-GCM, XChaCha20-Poly1305, HKDF, Argon2id, ML-KEM, ML-DSA, SLH-DSA from reviewed libraries
3. **Strict separation** between production code and experimental research
4. **Authenticated encryption** for all confidentiality
5. **Zero logging of secrets** — keys, passwords, plaintext, or cryptographic material
6. **OS-native secure key storage**
7. **Versioned formats** — no silent breaking changes
7. **Independent review required** before any original construction enters production

See [SECURITY.md](SECURITY.md) for the full rule set.

## Repository Structure

```
AegisCrypt/
├── research/           # Original cryptographic research (NOT for production)
│   ├── mathematics/
│   ├── lattice/        # AC-Lattice: lattice-based constructions
│   ├── code_based/     # AC-Code: code-based constructions
│   ├── nonlinear/      # AC-Nonlinear: symmetric nonlinear permutations
│   ├── hash_based/     # AC-Hash: hash-based constructions
│   ├── hybrid/         # AC-Hybrid: careful assumption combinations
│   ├── security_proofs/
│   └── attack_analysis/
├── specifications/     # Formal specs for production formats & protocols
├── crates/             # Rust workspace (production cryptographic core)
│   ├── aegis-core/         # Identifiers, errors, secret handling (THIS PHASE)
│   ├── aegis-primitives/   # Low-level primitives (reviewed libraries)
│   ├── aegis-kdf/          # Key derivation functions
│   ├── aegis-kem/          # Key encapsulation mechanisms
│   ├── aegis-keymanager/   # Key lifecycle & OS secure storage
│   ├── aegis-file/         # File/folder encryption
│   ├── aegis-stream/       # Streaming encryption
│   ├── aegis-message/      # Secure messaging
│   ├── aegis-format/       # Versioned container formats
│   └── aegis-ffi/          # C ABI for cross-language SDKs
├── applications/
│   ├── desktop/        # Flutter/Dart desktop app
│   ├── mobile/         # Flutter/Dart mobile app
│   └── cli/            # Command-line interface
├── sdk/
│   ├── dotnet/         # C# SDK
│   ├── python/         # Python SDK
│   ├── kotlin/         # Kotlin/JVM SDK
│   ├── swift/          # Swift SDK
│   └── cpp/            # C++ SDK
├── tests/
│   ├── vectors/        # Test vectors
│   ├── interoperability/
│   ├── fuzzing/
│   ├── differential/
│   └── adversarial/
├── benchmarks/
├── audits/
├── docs/
├── examples/
└── .github/
```

## Current Status: Phase 1 Complete

**Phase 1 — Foundation & Workspace Scaffolding** ✅

- Rust toolchain installed (1.100.1)
- Full repository directory tree created
- Git repository initialized
- Cargo workspace with all 10 crates
- `aegis-core` implemented with real (non-placeholder) code:
  - Versioned `AlgorithmId` and `FormatVersion` (no downgrades, no silent breaks)
  - Typed error hierarchy `AegisError` / `Result<T>`
  - `SecretBytes` — zeroizing, non-`Clone` secret buffer (via `zeroize` + `getrandom`)
  - Constant-time equality for secrets
  - Algorithm metadata & parameter-set registry
- Unit tests written and passing
- CI workflow configured

**Next phases (pending approval):**
- Phase 2: `aegis-primitives` — wire in reviewed libraries (aes-gcm, chacha20poly1305, hkdf, argon2, pqcrypto-* )
- Phase 3: `aegis-kdf` / `aegis-kem` — key derivation & encapsulation
- Phase 4: `aegis-format` / `aegis-file` — versioned containers & file encryption
- Phase 5: `aegis-stream` / `aegis-message` — streaming & messaging
- Phase 6: `aegis-keymanager` / `aegis-ffi` — OS key storage & C ABI
- Phase 7+: Applications, SDKs, documentation, audits

## Building

```bash
# Requires Rust 1.75+
cargo build --workspace
cargo test --workspace
```

## License

Dual-licensed under **MIT OR Apache-2.0** at your option.

See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

---

*AegisCrypt — universal cryptography, built on solid foundations.*