# Dependency Inventory

- **Status:** generated inventory; not an advisory scan and not an audit.
- **Generator:** `scripts/audit/generate_sbom.py`.
- **Source:** `cargo metadata --locked --all-features` plus `Cargo.lock`
  checksums.
- **Related:** [`SBOM.md`](SBOM.md),
  [`../../docs/DEPENDENCY_POLICY.md`](../../docs/DEPENDENCY_POLICY.md),
  [`../../deny.toml`](../../deny.toml).

> An entry in this inventory means the package is resolved for the
> workspace. It does **not** mean the package is reviewed, maintained,
> license-compatible in every jurisdiction, or free of known advisories.
> Advisory and license status must come from `cargo-audit` and
> `cargo-deny`; those results are not fabricated here.

- Resolved packages: **241**
- Workspace packages: **13**
- Registry packages: **228**

## Packages

| Package | Version | License | Source | SHA-256 (lockfile) |
|---|---|---|---|---|
| `aead` | `0.5.2` | MIT OR Apache-2.0 | crates.io | `d122413f284cf2d6…` |
| `aead` | `0.6.1` | MIT OR Apache-2.0 | crates.io | `1973cfbc1a2daf9c…` |
| `aegis-cli` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-core` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-ffi` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-file` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-format` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-kdf` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-kem` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-keymanager` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-message` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-primitives` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-sdk` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-security-tests` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aegis-stream` | `1.0.0-rc.1` | MIT OR Apache-2.0 | workspace | — |
| `aes` | `0.8.4` | MIT OR Apache-2.0 | crates.io | `b169f7a6d4742236…` |
| `aes` | `0.9.2` | MIT OR Apache-2.0 | crates.io | `f8eb277bec05f56a…` |
| `aes-gcm` | `0.10.3` | Apache-2.0 OR MIT | crates.io | `831010a0f742e120…` |
| `aes-gcm` | `0.11.1` | Apache-2.0 OR MIT | crates.io | `7f2b8006a0c83f52…` |
| `argon2` | `0.5.0` | MIT OR Apache-2.0 | crates.io | `95c2fcf79ad1932a…` |
| `arrayvec` | `0.7.9` | MIT OR Apache-2.0 | crates.io | `47a64a0fd06e123e…` |
| `async-broadcast` | `0.7.2` | MIT OR Apache-2.0 | crates.io | `435a87a52755b8f2…` |
| `async-channel` | `2.5.0` | Apache-2.0 OR MIT | crates.io | `924ed96dd52d1b75…` |
| `async-io` | `2.6.0` | Apache-2.0 OR MIT | crates.io | `456b8a8feb6f42d2…` |
| `async-lock` | `3.5.0` | Apache-2.0 OR MIT | crates.io | `0876700b0d007ad2…` |
| `async-process` | `2.5.0` | Apache-2.0 OR MIT | crates.io | `fc50921ec0055cdd…` |
| `async-recursion` | `1.2.0` | MIT OR Apache-2.0 | crates.io | `4f8abc12baad266b…` |
| `async-signal` | `0.2.14` | Apache-2.0 OR MIT | crates.io | `52b5aaafa020cf50…` |
| `async-task` | `4.7.1` | Apache-2.0 OR MIT | crates.io | `8b75356056920673…` |
| `async-trait` | `0.1.92` | MIT OR Apache-2.0 | crates.io | `82f6aeea286b8eb4…` |
| `atomic-waker` | `1.1.2` | Apache-2.0 OR MIT | crates.io | `1505bd5d3d116872…` |
| `autocfg` | `1.5.1` | Apache-2.0 OR MIT | crates.io | `f2032f911046de80…` |
| `base16ct` | `1.0.0` | Apache-2.0 OR MIT | crates.io | `fd307490d624467a…` |
| `base64ct` | `1.8.3` | Apache-2.0 OR MIT | crates.io | `2af50177e190e07a…` |
| `bitflags` | `2.13.2` | MIT OR Apache-2.0 | crates.io | `3ded4057c258ba19…` |
| `blake2` | `0.10.6` | MIT OR Apache-2.0 | crates.io | `46502ad458c9a52b…` |
| `blake2` | `0.11.0` | MIT OR Apache-2.0 | crates.io | `5b5d4d889834ee8e…` |
| `blake3` | `1.8.9` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | crates.io | `68fe79e887dd9b3d…` |
| `block-buffer` | `0.10.4` | MIT OR Apache-2.0 | crates.io | `3078c7629b62d3f0…` |
| `block-buffer` | `0.12.1` | MIT OR Apache-2.0 | crates.io | `d2f6c7dbe95a6ed6…` |
| `block-padding` | `0.3.3` | MIT OR Apache-2.0 | crates.io | `a8894febbff9f758…` |
| `blocking` | `1.7.0` | Apache-2.0 OR MIT | crates.io | `a70e4329df6cb943…` |
| `cbc` | `0.1.2` | MIT OR Apache-2.0 | crates.io | `26b52a9543ae338f…` |
| `cc` | `1.12.0` | MIT OR Apache-2.0 | crates.io | `95e45cf2980b2d46…` |
| `cfg-if` | `1.0.5` | MIT OR Apache-2.0 | crates.io | `4e7648175b45a9a4…` |
| `cfg_aliases` | `0.2.2` | MIT | crates.io | `f079e83a288787bc…` |
| `chacha20` | `0.10.2` | MIT OR Apache-2.0 | crates.io | `65c35e4b699c7e15…` |
| `chacha20` | `0.9.1` | Apache-2.0 OR MIT | crates.io | `c3613f74bd2eac03…` |
| `chacha20poly1305` | `0.10.1` | Apache-2.0 OR MIT | crates.io | `10cd79432192d1c0…` |
| `chacha20poly1305` | `0.11.0` | Apache-2.0 OR MIT | crates.io | `9b89e1c441e926b9…` |
| `cipher` | `0.4.4` | MIT OR Apache-2.0 | crates.io | `773f3b9af64447d2…` |
| `cipher` | `0.5.2` | MIT OR Apache-2.0 | crates.io | `e8cf2a2c93cd7048…` |
| `cmov` | `0.5.4` | Apache-2.0 OR MIT | crates.io | `0c9ea0ac24bc397a…` |
| `concurrent-queue` | `2.5.0` | Apache-2.0 OR MIT | crates.io | `4ca0197aee26d1ae…` |
| `const-oid` | `0.10.3` | Apache-2.0 OR MIT | crates.io | `be95d4a884358a21…` |
| `constant_time_eq` | `0.6.2` | CC0-1.0 OR MIT-0 OR Apache-2.0 | crates.io | `144e7f1de0879842…` |
| `core-foundation` | `0.10.1` | MIT OR Apache-2.0 | crates.io | `b2a6cd9ae233e7f6…` |
| `core-foundation` | `0.9.4` | MIT OR Apache-2.0 | crates.io | `91e195e091a93c46…` |
| `core-foundation-sys` | `0.8.7` | MIT OR Apache-2.0 | crates.io | `773648b94d0e5d62…` |
| `cpubits` | `0.1.1` | MIT OR Apache-2.0 | crates.io | `15b85f9c39137c3a…` |
| `cpufeatures` | `0.2.17` | MIT OR Apache-2.0 | crates.io | `59ed5838eebb26a2…` |
| `cpufeatures` | `0.3.1` | MIT OR Apache-2.0 | crates.io | `5ca28b0ae3115b88…` |
| `crossbeam-utils` | `0.8.23` | MIT OR Apache-2.0 | crates.io | `a31eee39dddec833…` |
| `crypto-bigint` | `0.7.11` | Apache-2.0 OR MIT | crates.io | `914c195c4d7fbc5e…` |
| `crypto-common` | `0.1.7` | MIT OR Apache-2.0 | crates.io | `78c8292055d1c1df…` |
| `crypto-common` | `0.2.2` | MIT OR Apache-2.0 | crates.io | `ce6e4c961d6cd6c9…` |
| `ctr` | `0.10.1` | MIT OR Apache-2.0 | crates.io | `baaca1c4b2370925…` |
| `ctr` | `0.9.2` | MIT OR Apache-2.0 | crates.io | `0369ee1ad6718345…` |
| `ctutils` | `0.4.8` | Apache-2.0 OR MIT | crates.io | `261af4dc7a06ea8a…` |
| `curve25519-dalek` | `5.1.0` | BSD-3-Clause | crates.io | `94c1aa5a9b7626ed…` |
| `curve25519-dalek-derive` | `0.1.1` | MIT/Apache-2.0 | crates.io | `f46882e17999c6cc…` |
| `dbus` | `0.9.12` | Apache-2.0/MIT | crates.io | `3ab69f03cc8c4340…` |
| `dbus-secret-service` | `4.1.0` | MIT OR Apache-2.0 | crates.io | `708b509edf7889e5…` |
| `der` | `0.8.3` | Apache-2.0 OR MIT | crates.io | `6a996a108feb8b42…` |
| `digest` | `0.10.7` | MIT OR Apache-2.0 | crates.io | `9ed9a281f7bc9b75…` |
| `digest` | `0.11.3` | MIT OR Apache-2.0 | crates.io | `f1dd6dbb58419379…` |
| `ecdsa` | `0.17.0` | Apache-2.0 OR MIT | crates.io | `c0681a4fc24c7670…` |
| `elliptic-curve` | `0.14.3` | Apache-2.0 OR MIT | crates.io | `900f37e7e18d74a2…` |
| `endi` | `1.1.1` | MIT | crates.io | `66b7e2430c6dff6a…` |
| `enumflags2` | `0.7.12` | MIT OR Apache-2.0 | crates.io | `1027f7680c853e05…` |
| `enumflags2_derive` | `0.7.12` | MIT OR Apache-2.0 | crates.io | `67c78a4d8fdf9953…` |
| `equivalent` | `1.0.3` | Apache-2.0 OR MIT | crates.io | `00d174d5400e5e8f…` |
| `errno` | `0.3.15` | MIT OR Apache-2.0 | crates.io | `e35d6e78f4cebb90…` |
| `event-listener` | `5.4.2` | Apache-2.0 OR MIT | crates.io | `5a23add41df15621…` |
| `event-listener-strategy` | `0.5.4` | Apache-2.0 OR MIT | crates.io | `8be9f3dfaaffdae2…` |
| `fastrand` | `2.5.0` | Apache-2.0 OR MIT | crates.io | `da7c62ceae207dd3…` |
| `ff` | `0.14.0` | MIT/Apache-2.0 | crates.io | `a1f686ab92a9fb0e…` |
| `fiat-crypto` | `0.3.0` | MIT OR Apache-2.0 OR BSD-1-Clause | crates.io | `64cd1e32ddd35006…` |
| `find-msvc-tools` | `0.1.16` | MIT OR Apache-2.0 | crates.io | `3e44f110d1777dc6…` |
| `foreign-types` | `0.3.2` | MIT/Apache-2.0 | crates.io | `f6f339eb8adc052c…` |
| `foreign-types-shared` | `0.1.1` | MIT/Apache-2.0 | crates.io | `00b0228411908ca8…` |
| `futures-core` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `92d699e522242e69…` |
| `futures-io` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `53c0fa8157de1303…` |
| `futures-lite` | `2.7.0` | Apache-2.0 OR MIT | crates.io | `28aadd44bf60a243…` |
| `futures-macro` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `9fb9654ba8355388…` |
| `futures-sink` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `1944426bf7d03f1d…` |
| `futures-task` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `cd417de3d1d015fc…` |
| `futures-util` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `0d50a92467f8ba5d…` |
| `generic-array` | `0.14.7` | MIT | crates.io | `85649ca51fd72272…` |
| `getrandom` | `0.2.12` | MIT OR Apache-2.0 | crates.io | `190092ea65766703…` |
| `getrandom` | `0.4.3` | MIT OR Apache-2.0 | crates.io | `300e883d756b2e4e…` |
| `ghash` | `0.5.1` | Apache-2.0 OR MIT | crates.io | `f0d8a4362ccb29cb…` |
| `ghash` | `0.6.0` | Apache-2.0 OR MIT | crates.io | `2eecf2d5dc9b66b7…` |
| `group` | `0.14.0` | MIT/Apache-2.0 | crates.io | `7fd1a1c7a5206c5b…` |
| `hashbrown` | `0.17.2` | MIT OR Apache-2.0 | crates.io | `735eaa21a6a5ffb2…` |
| `hermit-abi` | `0.5.3` | MIT OR Apache-2.0 | crates.io | `e17592d60ebacc7d…` |
| `hex` | `0.4.3` | MIT OR Apache-2.0 | crates.io | `7f24254aa9a54b5c…` |
| `hkdf` | `0.12.4` | MIT OR Apache-2.0 | crates.io | `7b5f8eb2ad728638…` |
| `hkdf` | `0.13.0` | MIT OR Apache-2.0 | crates.io | `4aaa26c720c68b86…` |
| `hmac` | `0.12.1` | MIT OR Apache-2.0 | crates.io | `6c49c37c09c17a53…` |
| `hmac` | `0.13.0` | MIT OR Apache-2.0 | crates.io | `6303bc9732ae41b0…` |
| `hybrid-array` | `0.2.3` | MIT OR Apache-2.0 | crates.io | `f2d35805454dc9f8…` |
| `hybrid-array` | `0.4.15` | MIT OR Apache-2.0 | crates.io | `27f864f10dfb5672…` |
| `indexmap` | `2.14.2` | Apache-2.0 OR MIT | crates.io | `cc4e190f5d26ca70…` |
| `inout` | `0.1.4` | MIT OR Apache-2.0 | crates.io | `879f10e63c20629e…` |
| `inout` | `0.2.6` | MIT OR Apache-2.0 | crates.io | `3a580c13f0ffc335…` |
| `keccak` | `0.1.6` | Apache-2.0 OR MIT | crates.io | `cb26cec98cce3a3d…` |
| `keccak` | `0.2.2` | Apache-2.0 OR MIT | crates.io | `d8f198d1db720e49…` |
| `kem` | `0.3.0-pre.0` | Apache-2.0 OR MIT | crates.io | `2b8645470337db67…` |
| `keyring` | `3.6.3` | MIT OR Apache-2.0 | crates.io | `eebcc3aff044e594…` |
| `libc` | `0.2.191` | MIT OR Apache-2.0 | crates.io | `65cd87c9a6d60536…` |
| `libdbus-sys` | `0.2.7` | Apache-2.0/MIT | crates.io | `328c4789d42200f1…` |
| `linux-raw-sys` | `0.12.1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | crates.io | `32a66949e030da00…` |
| `log` | `0.4.35` | MIT OR Apache-2.0 | crates.io | `5d15f86d12da44cd…` |
| `memchr` | `2.8.3` | Unlicense OR MIT | crates.io | `cf8baf1c55e62ffc…` |
| `memoffset` | `0.9.1` | MIT | crates.io | `488016bfae457b03…` |
| `ml-dsa` | `0.1.2` | Apache-2.0 OR MIT | crates.io | `6f6d49c3f3f0e10e…` |
| `ml-kem` | `0.2.3` | Apache-2.0 OR MIT | crates.io | `8de49b3df74c3549…` |
| `module-lattice` | `0.2.4` | Apache-2.0 OR MIT | crates.io | `c4a1e412c8ee83a1…` |
| `nix` | `0.29.0` | MIT | crates.io | `71e2746dc3a24dd7…` |
| `num` | `0.4.3` | MIT OR Apache-2.0 | crates.io | `35bd024e8b2ff755…` |
| `num-bigint` | `0.4.8` | MIT OR Apache-2.0 | crates.io | `c89e69e7e0f03bea…` |
| `num-complex` | `0.4.6` | MIT OR Apache-2.0 | crates.io | `73f88a1307638156…` |
| `num-integer` | `0.1.47` | MIT OR Apache-2.0 | crates.io | `7ce2d95d4b3734dc…` |
| `num-iter` | `0.1.46` | MIT OR Apache-2.0 | crates.io | `c92800bd69a1eac9…` |
| `num-rational` | `0.4.2` | MIT OR Apache-2.0 | crates.io | `f83d14da390562dc…` |
| `num-traits` | `0.2.19` | MIT OR Apache-2.0 | crates.io | `071dfc062690e90b…` |
| `once_cell` | `1.21.4` | MIT OR Apache-2.0 | crates.io | `9f7c3e4beb33f85d…` |
| `opaque-debug` | `0.3.1` | MIT OR Apache-2.0 | crates.io | `c08d65885ee38876…` |
| `openssl` | `0.10.82` | Apache-2.0 | crates.io | `4de8111e94a56adc…` |
| `openssl-macros` | `0.1.1` | MIT/Apache-2.0 | crates.io | `a948666b637a0f46…` |
| `openssl-src` | `300.6.1+3.6.3` | MIT/Apache-2.0 | crates.io | `46eb8fb9fb3b61ce…` |
| `openssl-sys` | `0.9.118` | MIT | crates.io | `19c413d6ec9ebaf5…` |
| `ordered-stream` | `0.2.0` | MIT OR Apache-2.0 | crates.io | `9aa2b01e1d916879…` |
| `p256` | `0.14.0` | Apache-2.0 OR MIT | crates.io | `d2c9239b2dbc807a…` |
| `parking` | `2.2.1` | Apache-2.0 OR MIT | crates.io | `f38d5652c16fde51…` |
| `password-hash` | `0.5.0` | MIT OR Apache-2.0 | crates.io | `346f04948ba92c43…` |
| `pin-project-lite` | `0.2.19` | Apache-2.0 OR MIT | crates.io | `f120c8d5021b34ab…` |
| `piper` | `0.2.5` | MIT OR Apache-2.0 | crates.io | `c835479a4443ded3…` |
| `pkcs8` | `0.11.0` | Apache-2.0 OR MIT | crates.io | `451913da69c775a5…` |
| `pkg-config` | `0.3.34` | MIT OR Apache-2.0 | crates.io | `f6b464fbc74e149a…` |
| `polling` | `3.11.0` | Apache-2.0 OR MIT | crates.io | `5d0e4f59085d47d8…` |
| `poly1305` | `0.8.0` | Apache-2.0 OR MIT | crates.io | `8159bd90725d2df4…` |
| `poly1305` | `0.9.1` | Apache-2.0 OR MIT | crates.io | `6e2d0073b2970414…` |
| `polyval` | `0.6.2` | Apache-2.0 OR MIT | crates.io | `9d1fe60d06143b24…` |
| `polyval` | `0.7.3` | Apache-2.0 OR MIT | crates.io | `f0fa31d631f2b2cb…` |
| `ppv-lite86` | `0.2.21` | MIT OR Apache-2.0 | crates.io | `85eae3c4ed2f50dc…` |
| `primefield` | `0.14.0` | Apache-2.0 OR MIT | crates.io | `c555a6e4eb7d4e15…` |
| `primeorder` | `0.14.0` | Apache-2.0 OR MIT | crates.io | `5c9f42978c78a00e…` |
| `proc-macro-crate` | `3.5.0` | MIT OR Apache-2.0 | crates.io | `e67ba7e9b2b56446…` |
| `proc-macro2` | `1.0.107` | MIT OR Apache-2.0 | crates.io | `985e7ec9bb745e6c…` |
| `quote` | `1.0.47` | MIT OR Apache-2.0 | crates.io | `1fbf4db142a473a8…` |
| `r-efi` | `6.0.0` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | crates.io | `f8dcc9c7d52a8116…` |
| `rand` | `0.8.8` | MIT OR Apache-2.0 | crates.io | `e058c7de0b26af77…` |
| `rand_chacha` | `0.3.1` | MIT OR Apache-2.0 | crates.io | `e6c10a63a0fa3225…` |
| `rand_core` | `0.10.1` | MIT OR Apache-2.0 | crates.io | `63b8176103e19a26…` |
| `rand_core` | `0.6.4` | MIT OR Apache-2.0 | crates.io | `ec0be4795e2f6a28…` |
| `ring` | `0.17.14` | Apache-2.0 AND ISC | crates.io | `a4689e6c2294d81e…` |
| `rustc_version` | `0.4.1` | MIT OR Apache-2.0 | crates.io | `cfcb3a22ef46e85b…` |
| `rustix` | `1.1.6` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | crates.io | `e5e76742e5294153…` |
| `rustversion` | `1.0.23` | MIT OR Apache-2.0 | crates.io | `cf54715a573b99ac…` |
| `sec1` | `0.8.1` | Apache-2.0 OR MIT | crates.io | `d56d437c2f19203c…` |
| `secret-service` | `4.0.0` | MIT OR Apache-2.0 | crates.io | `e4d35ad99a181be0…` |
| `security-framework` | `2.11.1` | MIT OR Apache-2.0 | crates.io | `897b2245f0b511c8…` |
| `security-framework` | `3.7.0` | MIT OR Apache-2.0 | crates.io | `b7f4bc775c73d9a0…` |
| `security-framework-sys` | `2.17.0` | MIT OR Apache-2.0 | crates.io | `6ce2691df843ecc5…` |
| `semver` | `1.0.28` | MIT OR Apache-2.0 | crates.io | `8a7852d02fc84898…` |
| `serde` | `1.0.229` | MIT OR Apache-2.0 | crates.io | `4148590afebada38…` |
| `serde_core` | `1.0.229` | MIT OR Apache-2.0 | crates.io | `67dca2c9c51e58a4…` |
| `serde_derive` | `1.0.229` | MIT OR Apache-2.0 | crates.io | `e7a5d71263a5a7d4…` |
| `serde_repr` | `0.1.21` | MIT OR Apache-2.0 | crates.io | `8d3b1629de253c70…` |
| `serdect` | `0.4.3` | Apache-2.0 OR MIT | crates.io | `66cf8fedced2fcf1…` |
| `sha1` | `0.10.7` | MIT OR Apache-2.0 | crates.io | `a978451301f4db1d…` |
| `sha2` | `0.10.8` | MIT OR Apache-2.0 | crates.io | `793db75ad2bcafc3…` |
| `sha2` | `0.11.0` | MIT OR Apache-2.0 | crates.io | `446ba717509524cb…` |
| `sha3` | `0.10.8` | MIT OR Apache-2.0 | crates.io | `75872d278a8f37ef…` |
| `shake` | `0.1.0` | MIT OR Apache-2.0 | crates.io | `09057cb2149ad4cb…` |
| `shlex` | `2.0.1` | MIT OR Apache-2.0 | crates.io | `f8fadd59c855ef20…` |
| `signal-hook-registry` | `1.4.8` | MIT OR Apache-2.0 | crates.io | `c4db69cba1110aff…` |
| `signature` | `3.0.0` | Apache-2.0 OR MIT | crates.io | `28d567dcbaf0049c…` |
| `slab` | `0.4.12` | MIT | crates.io | `0c790de23124f9ab…` |
| `snow` | `0.10.2` | Apache-2.0 OR MIT | crates.io | `dd7f01aca7063954…` |
| `spki` | `0.8.1` | Apache-2.0 OR MIT | crates.io | `7ef958a98b9d5da2…` |
| `sponge-cursor` | `0.1.0` | MIT OR Apache-2.0 | crates.io | `3a0219bd7d979d58…` |
| `static_assertions` | `1.1.0` | MIT OR Apache-2.0 | crates.io | `a2eb9349b6444b32…` |
| `subtle` | `2.6.1` | BSD-3-Clause | crates.io | `13c2bddecc57b384…` |
| `syn` | `2.0.119` | MIT OR Apache-2.0 | crates.io | `872831b642d1a079…` |
| `syn` | `3.0.10` | MIT OR Apache-2.0 | crates.io | `4ae9ccbea3a7b0b0…` |
| `tempfile` | `3.27.0` | MIT OR Apache-2.0 | crates.io | `32497e9a4c7b3853…` |
| `toml_datetime` | `1.1.3+spec-1.1.0` | MIT OR Apache-2.0 | crates.io | `173f25c883cd2176…` |
| `toml_edit` | `0.25.21+spec-1.1.0` | MIT OR Apache-2.0 | crates.io | `88497dab46de5bf3…` |
| `toml_parser` | `1.1.7+spec-1.1.0` | MIT OR Apache-2.0 | crates.io | `0bb28d6e049a9766…` |
| `tracing` | `0.1.44` | MIT | crates.io | `63e71662fa4b2a2c…` |
| `tracing-attributes` | `0.1.31` | MIT | crates.io | `7490cfa5ec963746…` |
| `tracing-core` | `0.1.36` | MIT | crates.io | `db97caf9d906fbde…` |
| `typenum` | `1.20.1` | MIT OR Apache-2.0 | crates.io | `b6f5e870be6c3b37…` |
| `uds_windows` | `1.2.1` | MIT | crates.io | `f2f6fb2847f6742c…` |
| `unicode-ident` | `1.0.27` | (MIT OR Apache-2.0) AND Unicode-3.0 | crates.io | `a2c754d6c33795a1…` |
| `universal-hash` | `0.5.1` | MIT OR Apache-2.0 | crates.io | `fc1de2c688dc1530…` |
| `universal-hash` | `0.6.1` | MIT OR Apache-2.0 | crates.io | `f4987bdc12753382…` |
| `untrusted` | `0.9.0` | ISC | crates.io | `8ecb6da28b8a351d…` |
| `vcpkg` | `0.2.15` | MIT/Apache-2.0 | crates.io | `accd4ea62f7bb7a8…` |
| `version_check` | `0.9.5` | MIT/Apache-2.0 | crates.io | `0b928f33d975fc6a…` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | crates.io | `ccf3ec651a847eb0…` |
| `windows-link` | `0.2.1` | MIT OR Apache-2.0 | crates.io | `f0805222e57f7521…` |
| `windows-sys` | `0.52.0` | MIT OR Apache-2.0 | crates.io | `282be5f36a8ce781…` |
| `windows-sys` | `0.59.0` | MIT OR Apache-2.0 | crates.io | `1e38bc4d79ed67fd…` |
| `windows-sys` | `0.61.2` | MIT OR Apache-2.0 | crates.io | `ae137229bcbd6cdf…` |
| `windows-targets` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `9b724f72796e036a…` |
| `windows_aarch64_gnullvm` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `32a4622180e7a0ec…` |
| `windows_aarch64_msvc` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `09ec2a7bb152e225…` |
| `windows_i686_gnu` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `8e9b5ad5ab802e97…` |
| `windows_i686_gnullvm` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `0eee52d38c090b3c…` |
| `windows_i686_msvc` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `240948bc05c5e7c6…` |
| `windows_x86_64_gnu` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `147a5c80aabfbf0c…` |
| `windows_x86_64_gnullvm` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `24d5b23dc4174126…` |
| `windows_x86_64_msvc` | `0.52.6` | MIT OR Apache-2.0 | crates.io | `589f6da84c646204…` |
| `winnow` | `1.0.5` | MIT | crates.io | `8c3b93199df0ab87…` |
| `wnaf` | `0.14.1` | Apache-2.0 OR MIT | crates.io | `795ca18b3fdb5e62…` |
| `x25519-dalek` | `3.0.0` | BSD-3-Clause | crates.io | `e7e8131a03190127…` |
| `xdg-home` | `1.3.0` | MIT | crates.io | `ec1cdab258fb55c0…` |
| `zbus` | `4.4.0` | MIT | crates.io | `bb97012beadd29e6…` |
| `zbus_macros` | `4.4.0` | MIT | crates.io | `267db9407081e90b…` |
| `zbus_names` | `3.0.0` | MIT | crates.io | `4b9b1fef7d021261…` |
| `zerocopy` | `0.8.66` | BSD-2-Clause OR Apache-2.0 OR MIT | crates.io | `cba8a86aee14fc8c…` |
| `zerocopy-derive` | `0.8.66` | BSD-2-Clause OR Apache-2.0 OR MIT | crates.io | `f89bca3b96ceb3cf…` |
| `zeroize` | `1.8.2` | Apache-2.0 OR MIT | crates.io | `b97154e67e32c854…` |
| `zeroize_derive` | `1.5.0` | Apache-2.0 OR MIT | crates.io | `3c50655cbb0fe3fc…` |
| `zvariant` | `4.2.0` | MIT | crates.io | `2084290ab9a1c471…` |
| `zvariant_derive` | `4.2.0` | MIT | crates.io | `73e2ba546bda683a…` |
| `zvariant_utils` | `2.1.0` | MIT | crates.io | `c51bcff7cc3dbb50…` |

## Regeneration and verification

```sh
python scripts/audit/generate_sbom.py
python scripts/audit/generate_sbom.py --check
```

`--check` fails if the committed inventory or SBOM differs from a fresh
generation. Regenerate after any `Cargo.toml` or `Cargo.lock` change and
include the result in the same change.
