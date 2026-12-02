//! Authenticated, chunked file and folder encryption over the fixed AegisCrypt
//! v1 container profile.
//!
//! Decryption writes only to a private, same-directory temporary file. The
//! destination is published atomically, without overwriting an existing path,
//! only after every chunk and the encrypted end-manifest authenticate and EOF
//! is reached.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
};

use aegis_core::{identifiers::FormatVersion, secret::constant_time_eq};
use aegis_format::{
    validate_chunk_size, FormatError, Header, Manifest, Profile, ProfileFields, RecordHeader,
    HYBRID_KEM_CIPHERTEXT_LEN, MAX_CHUNK_SIZE, MAX_MANIFEST_LEN, MAX_RELATIVE_PATH_LEN,
    MAX_USER_METADATA_LEN, PROFILE_PASSWORD, PROFILE_RECIPIENT, RECORD_CHUNK, RECORD_HEADER_LEN,
    RECORD_MANIFEST, WRAPPED_DEK_LEN,
};
use aegis_kdf::{
    argon2::{
        ARGON2ID_DEFAULT_LANES, ARGON2ID_DEFAULT_MEM_KIB, ARGON2ID_DEFAULT_TIME,
        ARGON2ID_MIN_SALT_LEN,
    },
    Argon2Hasher, HkdfAlg, Kdf, KdfPurpose,
};
use aegis_kem::HybridKem;
use aegis_primitives::{
    aead::{AeadAlgorithm, AeadKey, ManagedCiphertext, NonceState, MAX_MESSAGES_PER_KEY},
    context::{AeadContext, AeadPurpose},
    hash::{hash, hmac, HashAlgorithm},
    kem::{ML_KEM_768_PRIVATE_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN, X25519_KEY_LEN},
    keywrap::{unwrap_key, wrap_key, KeyWrapContext, WrappedKey},
    random::{random_array, RandomError},
    PrimitiveError,
};
use rand_core::{CryptoRngCore, OsRng};
use zeroize::Zeroizing;

#[cfg(test)]
use aegis_format::MIN_CHUNK_SIZE;
#[cfg(test)]
use aegis_primitives::random::fill_random;

const CHUNK_TAG_LEN: usize = 16;
const MAX_FILES_PER_FOLDER: usize = 100_000;
const MAX_DIRECTORY_DEPTH: usize = 64;
const MAX_CONTAINERS_PER_FOLDER: usize = 100_000;
const MAX_TOTAL_FILE_SIZE: u64 = (MAX_MESSAGES_PER_KEY - 1) * MAX_CHUNK_SIZE as u64;
/// Default chunk size: 1 MiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
/// Maximum password input size accepted by the public password profiles.
pub const MAX_PASSWORD_LEN: usize = 1024;
/// Maximum individual ciphertext container size, excluding filesystem overhead.
pub const MAX_CONTAINER_SIZE: u64 = MAX_TOTAL_FILE_SIZE
    + MAX_MESSAGES_PER_KEY * (RECORD_HEADER_LEN as u64 + CHUNK_TAG_LEN as u64)
    + aegis_format::MAX_HEADER_LEN as u64
    + MAX_MANIFEST_LEN as u64
    + CHUNK_TAG_LEN as u64;

/// Chunked file encryption options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOptions {
    /// Chunk size, an integer multiple of 64 KiB between 64 KiB and 4 MiB.
    pub chunk_size: u32,
    /// Encrypted application metadata, capped at 8 KiB.
    pub user_metadata: Vec<u8>,
}

impl Default for FileOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            user_metadata: Vec::new(),
        }
    }
}

/// Summary of successfully completed file or folder work.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperationReport {
    /// Number of source or output files.
    pub files: u64,
    /// Total plaintext bytes processed.
    pub plaintext_bytes: u64,
}

/// Progress for one file operation. Decryption may not know the plaintext
/// total until the authenticated manifest is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationProgress {
    /// Plaintext bytes processed so far.
    pub bytes_processed: u64,
    /// Total plaintext bytes, when known.
    pub total_bytes: Option<u64>,
}

/// Progress for a recursively processed folder. `files_completed` counts only
/// files whose authenticated output has been published. `bytes_processed` may
/// include data from the current, not-yet-published file. The total plaintext
/// size is unknown until the operation completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderProgress {
    /// Number of files with completely published outputs.
    pub files_completed: u64,
    /// Number of regular files/containers discovered before processing.
    pub files_total: u64,
    /// Plaintext bytes processed, including any current staged file.
    pub bytes_processed: u64,
    /// Total plaintext bytes, available only after successful completion.
    pub total_bytes: Option<u64>,
}

/// Recipient public key material for the fixed v1 hybrid profile.
#[derive(Clone, Copy)]
pub struct RecipientPublicKey<'a> {
    /// Application-defined stable 16-byte recipient key identifier.
    pub recipient_id: [u8; 16],
    /// ML-KEM-768 encoded public key.
    pub mlkem_public_key: &'a [u8; ML_KEM_768_PUBLIC_KEY_LEN],
    /// X25519 public key.
    pub x25519_public_key: &'a [u8; X25519_KEY_LEN],
}

/// Recipient private key material for the fixed v1 hybrid profile.
#[derive(Clone, Copy)]
pub struct RecipientPrivateKey<'a> {
    /// Identifier that must match the value supplied during encryption.
    pub recipient_id: [u8; 16],
    /// ML-KEM-768 encoded private key.
    pub mlkem_private_key: &'a [u8; ML_KEM_768_PRIVATE_KEY_LEN],
    /// X25519 private key.
    pub x25519_private_key: &'a [u8; X25519_KEY_LEN],
}

/// File encryption, parsing, authentication, and filesystem errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum FileError {
    /// Filesystem or stream operation failed.
    Io(io::Error),
    /// Output was atomically published, but cleanup or durability sync failed.
    PublicationDurability(io::Error),
    /// Container structure is invalid, unsupported, or truncated.
    Format(FormatError),
    /// Credentials, records, manifest, or framing failed authentication.
    IntegrityFailure,
    /// The requested output already exists; output is never silently replaced.
    OutputExists,
    /// The caller cancelled before authenticated output was published.
    Cancelled,
    /// Invalid password or caller-supplied operation parameter.
    InvalidInput,
    /// Invalid or unsafe path, symlink, or file type.
    UnsafePath,
    /// A configured resource or format bound was exceeded.
    ResourceLimit,
    /// Selected cryptographic operation failed.
    CryptoFailure,
    /// Selected v1 container profile is incompatible with the supplied key.
    WrongProfile,
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(_) => f.write_str("file operation failed"),
            Self::PublicationDurability(_) => {
                f.write_str("output was published but final cleanup or sync failed")
            }
            Self::Format(error) => error.fmt(f),
            Self::IntegrityFailure => f.write_str("container authentication failed"),
            Self::OutputExists => f.write_str("output already exists"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::InvalidInput => f.write_str("invalid password or operation input"),
            Self::UnsafePath => f.write_str("unsafe or unsupported filesystem path"),
            Self::ResourceLimit => f.write_str("file or container exceeds configured limits"),
            Self::CryptoFailure => f.write_str("cryptographic operation failed"),
            Self::WrongProfile => f.write_str("container profile does not match supplied key"),
        }
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::PublicationDurability(error) => Some(error),
            Self::Format(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FileError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Self::OutputExists
        } else {
            Self::Io(error)
        }
    }
}

impl From<FormatError> for FileError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<RandomError> for FileError {
    fn from(_: RandomError) -> Self {
        Self::CryptoFailure
    }
}

impl From<PrimitiveError> for FileError {
    fn from(_: PrimitiveError) -> Self {
        Self::CryptoFailure
    }
}

impl From<aegis_kdf::KdfError> for FileError {
    fn from(_: aegis_kdf::KdfError) -> Self {
        Self::CryptoFailure
    }
}

impl From<aegis_kdf::Argon2Error> for FileError {
    fn from(_: aegis_kdf::Argon2Error) -> Self {
        Self::CryptoFailure
    }
}

/// Encrypts a file with a password-derived wrapping key.
pub fn encrypt_file_with_password(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &[u8],
    options: &FileOptions,
) -> Result<OperationReport, FileError> {
    encrypt_file_with_password_with_progress(input, output, password, options, |_| true)
}

/// Encrypts a file and reports progress after each complete authenticated
/// chunk is written to the private temporary output. Returning `false`
/// cancels the operation; the temporary output is discarded and never
/// published.
pub fn encrypt_file_with_password_with_progress(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &[u8],
    options: &FileOptions,
    mut progress: impl FnMut(OperationProgress) -> bool,
) -> Result<OperationReport, FileError> {
    validate_password(password)?;
    let input = input.as_ref();
    let output = output.as_ref();
    validate_options(options)?;
    let input_file = open_regular_file(input)?;
    let expected_len = input_file.metadata()?.len();
    ensure_file_size(expected_len)?;
    let path_name = safe_file_name(input)?;
    let mode = portable_mode(&input_file.metadata()?);
    let mut source = input_file;
    let mut destination = create_temp(output)?;
    let (header, header_bytes, mut dek) =
        create_password_header(password, options.chunk_size, &options.user_metadata)?;
    destination.file_mut()?.write_all(&header_bytes)?;
    let (chunk_count, plaintext_len) = encrypt_chunks_with_progress(
        &mut source,
        destination.file_mut()?,
        &mut dek,
        &header,
        &header_bytes,
        options.chunk_size,
        expected_len,
        &path_name,
        mode,
        options.user_metadata.clone(),
        &mut progress,
    )?;
    destination.publish(output, mode_private())?;
    Ok(OperationReport {
        files: 1,
        plaintext_bytes: plaintext_len.min(chunk_count.saturating_mul(options.chunk_size as u64)),
    })
}

/// Encrypts a file to a single-recipient hybrid container.
pub fn encrypt_file_for_recipient(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    recipient: RecipientPublicKey<'_>,
    options: &FileOptions,
) -> Result<OperationReport, FileError> {
    let input = input.as_ref();
    let output = output.as_ref();
    validate_options(options)?;
    let mut source = open_regular_file(input)?;
    let expected_len = source.metadata()?.len();
    ensure_file_size(expected_len)?;
    let path_name = safe_file_name(input)?;
    let mode = portable_mode(&source.metadata()?);
    let mut destination = create_temp(output)?;
    let (header, header_bytes, mut dek) =
        create_recipient_header(recipient, options.chunk_size, &options.user_metadata)?;
    destination.file_mut()?.write_all(&header_bytes)?;
    let (chunk_count, plaintext_len) = encrypt_chunks(
        &mut source,
        destination.file_mut()?,
        &mut dek,
        &header,
        &header_bytes,
        options.chunk_size,
        expected_len,
        &path_name,
        mode,
        options.user_metadata.clone(),
    )?;
    destination.publish(output, mode_private())?;
    Ok(OperationReport {
        files: 1,
        plaintext_bytes: plaintext_len.min(chunk_count.saturating_mul(options.chunk_size as u64)),
    })
}

/// Decrypts a password container. Authenticated plaintext is published only
/// after the final manifest and exact end-of-file have been verified.
pub fn decrypt_file_with_password(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &[u8],
) -> Result<OperationReport, FileError> {
    decrypt_file_with_password_with_progress(input, output, password, |_| true)
}

/// Decrypts a password container with per-chunk progress and safe cancellation.
/// Plaintext remains in a private temporary file and is never published if the
/// callback cancels or any record/manifest authentication fails.
pub fn decrypt_file_with_password_with_progress(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    password: &[u8],
    mut progress: impl FnMut(OperationProgress) -> bool,
) -> Result<OperationReport, FileError> {
    validate_password(password)?;
    decrypt_file_with_progress(
        input.as_ref(),
        output.as_ref(),
        Unlock::Password(password),
        &mut progress,
    )
}

/// Decrypts a recipient container. The recipient identifier must match.
pub fn decrypt_file_for_recipient(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    recipient: RecipientPrivateKey<'_>,
) -> Result<OperationReport, FileError> {
    decrypt_file(
        input.as_ref(),
        output.as_ref(),
        Unlock::Recipient(recipient),
    )
}

/// Recursively encrypts regular files with independent DEKs and hidden path
/// metadata. Output container names are random and reveal no source names.
pub fn encrypt_folder_with_password(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    password: &[u8],
    options: &FileOptions,
) -> Result<OperationReport, FileError> {
    encrypt_folder_with_password_with_progress(input_dir, output_dir, password, options, |_| true)
}

/// Recursively encrypts a folder, reporting chunk progress and allowing
/// cancellation. Completed container files remain valid and published after
/// cancellation or a later-file failure; an incomplete current container is
/// discarded. Use a new destination directory to retry.
pub fn encrypt_folder_with_password_with_progress(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    password: &[u8],
    options: &FileOptions,
    mut progress: impl FnMut(FolderProgress) -> bool,
) -> Result<OperationReport, FileError> {
    validate_password(password)?;
    validate_options(options)?;
    let input_dir = input_dir.as_ref();
    let output_dir = output_dir.as_ref();
    validate_folder_paths(input_dir, output_dir)?;

    let mut files = Vec::new();
    collect_files(input_dir, input_dir, 0, &mut files)?;
    let files_total = u64::try_from(files.len()).map_err(|_| FileError::ResourceLimit)?;
    if !progress(FolderProgress {
        files_completed: 0,
        files_total,
        bytes_processed: 0,
        total_bytes: None,
    }) {
        return Err(FileError::Cancelled);
    }
    create_private_directory(output_dir)?;

    let mut report = OperationReport::default();
    for (input, relative) in files {
        let completed_bytes = report.plaintext_bytes;
        let mut published = None;
        for _ in 0..8 {
            let random = random_array::<16>()?;
            let output = output_dir.join(format!("{}.agc", hex::encode(random)));
            let result = encrypt_file_internal_with_progress(
                &input,
                &output,
                options,
                &relative,
                Wrap::Password(password),
                &mut |state| {
                    progress(FolderProgress {
                        files_completed: report.files,
                        files_total,
                        bytes_processed: completed_bytes.saturating_add(state.bytes_processed),
                        total_bytes: None,
                    })
                },
            );
            match result {
                Ok(length) => {
                    published = Some(length);
                    break;
                }
                Err(FileError::OutputExists) => continue,
                Err(error) => return Err(error),
            }
        }
        let length = published.ok_or(FileError::ResourceLimit)?;
        report.files += 1;
        report.plaintext_bytes = report
            .plaintext_bytes
            .checked_add(length)
            .ok_or(FileError::ResourceLimit)?;
        let keep_going = progress(FolderProgress {
            files_completed: report.files,
            files_total,
            bytes_processed: report.plaintext_bytes,
            total_bytes: None,
        });
        if !keep_going && report.files < files_total {
            return Err(FileError::Cancelled);
        }
    }
    let _ = progress(FolderProgress {
        files_completed: report.files,
        files_total,
        bytes_processed: report.plaintext_bytes,
        total_bytes: Some(report.plaintext_bytes),
    });
    Ok(report)
}

/// Recursively encrypts regular files for one hybrid recipient.
pub fn encrypt_folder_for_recipient(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    recipient: RecipientPublicKey<'_>,
    options: &FileOptions,
) -> Result<OperationReport, FileError> {
    encrypt_folder(
        input_dir.as_ref(),
        output_dir.as_ref(),
        options,
        |input, output, path| {
            encrypt_file_internal(input, output, options, path, Wrap::Recipient(recipient))
        },
    )
}

/// Recursively decrypts `.agc` containers into a destination tree. Each file
/// is independently committed only after complete authentication; previous
/// successfully authenticated files remain if a later container fails.
pub fn decrypt_folder_with_password(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    password: &[u8],
) -> Result<OperationReport, FileError> {
    decrypt_folder_with_password_with_progress(input_dir, output_dir, password, |_| true)
}

/// Recursively decrypts a folder with chunk progress and cancellation.
/// Each file is published only after its complete manifest authenticates.
/// Files already published remain after cancellation or later-file failure;
/// the destination must not be treated as a complete folder.
pub fn decrypt_folder_with_password_with_progress(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    password: &[u8],
    mut progress: impl FnMut(FolderProgress) -> bool,
) -> Result<OperationReport, FileError> {
    validate_password(password)?;
    let input_dir = input_dir.as_ref();
    let output_dir = output_dir.as_ref();
    validate_folder_paths(input_dir, output_dir)?;
    let mut containers = Vec::new();
    collect_containers(input_dir, 0, &mut containers)?;
    let files_total = u64::try_from(containers.len()).map_err(|_| FileError::ResourceLimit)?;
    if !progress(FolderProgress {
        files_completed: 0,
        files_total,
        bytes_processed: 0,
        total_bytes: None,
    }) {
        return Err(FileError::Cancelled);
    }
    create_private_directory(output_dir)?;
    let mut report = OperationReport::default();
    for container in containers {
        let stage_destination = output_dir.join(".aegis-staging-target");
        let completed_bytes = report.plaintext_bytes;
        let (mut staged, manifest) = decrypt_to_temp_with_progress(
            &container,
            &stage_destination,
            Unlock::Password(password),
            &mut |state| {
                progress(FolderProgress {
                    files_completed: report.files,
                    files_total,
                    bytes_processed: completed_bytes.saturating_add(state.bytes_processed),
                    total_bytes: None,
                })
            },
        )?;
        validate_relative_path(&manifest.relative_path).map_err(|_| FileError::IntegrityFailure)?;
        let output = safe_join(output_dir, &manifest.relative_path)?;
        create_parent_directories(output_dir, &output)?;
        staged.publish(&output, manifest.permission_bits)?;
        report.files += 1;
        report.plaintext_bytes = report
            .plaintext_bytes
            .checked_add(manifest.plaintext_len)
            .ok_or(FileError::ResourceLimit)?;
        let keep_going = progress(FolderProgress {
            files_completed: report.files,
            files_total,
            bytes_processed: report.plaintext_bytes,
            total_bytes: None,
        });
        if !keep_going && report.files < files_total {
            return Err(FileError::Cancelled);
        }
    }
    let _ = progress(FolderProgress {
        files_completed: report.files,
        files_total,
        bytes_processed: report.plaintext_bytes,
        total_bytes: Some(report.plaintext_bytes),
    });
    Ok(report)
}

/// Recursively decrypts `.agc` containers for one hybrid recipient.
pub fn decrypt_folder_for_recipient(
    input_dir: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    recipient: RecipientPrivateKey<'_>,
) -> Result<OperationReport, FileError> {
    decrypt_folder(
        input_dir.as_ref(),
        output_dir.as_ref(),
        Unlock::Recipient(recipient),
    )
}

#[derive(Clone, Copy)]
enum Wrap<'a> {
    Password(&'a [u8]),
    Recipient(RecipientPublicKey<'a>),
}

#[derive(Clone, Copy)]
enum Unlock<'a> {
    Password(&'a [u8]),
    Recipient(RecipientPrivateKey<'a>),
}

fn validate_options(options: &FileOptions) -> Result<(), FileError> {
    validate_chunk_size(options.chunk_size)?;
    if options.user_metadata.len() > MAX_USER_METADATA_LEN {
        return Err(FileError::ResourceLimit);
    }
    Ok(())
}

fn validate_password(password: &[u8]) -> Result<(), FileError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(FileError::InvalidInput);
    }
    Ok(())
}

fn create_password_header(
    password: &[u8],
    chunk_size: u32,
    _user_metadata: &[u8],
) -> Result<(Header, Vec<u8>, AeadKey), FileError> {
    let file_id = random_array::<16>()?;
    let salt = random_array::<ARGON2ID_MIN_SALT_LEN>()?;
    let dek = Zeroizing::new(random_array::<32>()?);
    create_password_header_from_material(password, chunk_size, file_id, salt, dek)
}

fn create_password_header_from_material(
    password: &[u8],
    chunk_size: u32,
    file_id: [u8; 16],
    salt: [u8; ARGON2ID_MIN_SALT_LEN],
    dek: Zeroizing<[u8; 32]>,
) -> Result<(Header, Vec<u8>, AeadKey), FileError> {
    let fields = ProfileFields::Password {
        salt,
        memory_kib: ARGON2ID_DEFAULT_MEM_KIB,
        time_cost: ARGON2ID_DEFAULT_TIME,
        lanes: ARGON2ID_DEFAULT_LANES,
    };
    let placeholder = Header::new(
        chunk_size,
        file_id,
        fields.clone(),
        [0; 24],
        [0; WRAPPED_DEK_LEN],
        [0; 32],
    )?;
    let context = placeholder.wrap_context();
    let password_key = Argon2Hasher::new().derive(password, &salt)?;
    let wrapping_key_bytes = derive_key(KdfPurpose::Wrap, &file_id, &context, &password_key)?;
    let mut wrapping_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &wrapping_key_bytes,
        NonceState::from_counter(0)?,
    )?;
    let wrap_context = KeyWrapContext::new(FormatVersion::CURRENT, file_id, &context)?;
    let wrapped = wrap_key(&mut wrapping_key, &wrap_context, &dek[..])?;
    let wrapped_dek = fixed_array::<WRAPPED_DEK_LEN>(wrapped.ciphertext())?;
    let mut header = Header::new(
        chunk_size,
        file_id,
        fields,
        fixed_array::<24>(wrapped.nonce())?,
        wrapped_dek,
        [0; 32],
    )?;
    let without_commit = header.encode();
    let commitment = key_commitment(
        &dek[..],
        &file_id,
        &without_commit[..without_commit.len() - 32],
    )?;
    header = Header::new(
        chunk_size,
        file_id,
        header.fields().clone(),
        *header.wrap_nonce(),
        *header.wrapped_dek(),
        commitment,
    )?;
    let header_bytes = header.encode();
    let data_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &dek[..],
        NonceState::from_counter(0)?,
    )?;
    Ok((header, header_bytes, data_key))
}

fn create_recipient_header(
    recipient: RecipientPublicKey<'_>,
    chunk_size: u32,
    _user_metadata: &[u8],
) -> Result<(Header, Vec<u8>, AeadKey), FileError> {
    let mut rng = OsRng;
    create_recipient_header_with_rng(recipient, chunk_size, &mut rng)
}

fn create_recipient_header_with_rng<R: CryptoRngCore>(
    recipient: RecipientPublicKey<'_>,
    chunk_size: u32,
    rng: &mut R,
) -> Result<(Header, Vec<u8>, AeadKey), FileError> {
    let file_id = random_array_with_rng(rng)?;
    let kem_context = Header::recipient_kem_context(chunk_size, file_id, recipient.recipient_id)?;
    let encapsulated = HybridKem::encapsulate(
        recipient.mlkem_public_key,
        recipient.x25519_public_key,
        &kem_context,
        &mut *rng,
    )
    .map_err(|_| FileError::CryptoFailure)?;
    let kem_ciphertext = fixed_array::<HYBRID_KEM_CIPHERTEXT_LEN>(encapsulated.ciphertext())?;
    let fields = ProfileFields::Recipient {
        recipient_id: recipient.recipient_id,
        kem_ciphertext: Box::new(kem_ciphertext),
    };
    let dek = Zeroizing::new(random_array_with_rng::<32, _>(rng)?);
    let placeholder = Header::new(
        chunk_size,
        file_id,
        fields.clone(),
        [0; 24],
        [0; WRAPPED_DEK_LEN],
        [0; 32],
    )?;
    let context = placeholder.wrap_context();
    let wrapping_key_bytes = derive_key(
        KdfPurpose::Wrap,
        &file_id,
        &context,
        encapsulated.shared_secret(),
    )?;
    let mut wrapping_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &wrapping_key_bytes,
        NonceState::from_counter(0)?,
    )?;
    let wrap_context = KeyWrapContext::new(FormatVersion::CURRENT, file_id, &context)?;
    let wrapped = wrap_key(&mut wrapping_key, &wrap_context, &dek[..])?;
    let mut header = Header::new(
        chunk_size,
        file_id,
        fields,
        fixed_array::<24>(wrapped.nonce())?,
        fixed_array::<WRAPPED_DEK_LEN>(wrapped.ciphertext())?,
        [0; 32],
    )?;
    let without_commit = header.encode();
    let commitment = key_commitment(
        &dek[..],
        &file_id,
        &without_commit[..without_commit.len() - 32],
    )?;
    header = Header::new(
        chunk_size,
        file_id,
        header.fields().clone(),
        *header.wrap_nonce(),
        *header.wrapped_dek(),
        commitment,
    )?;
    let header_bytes = header.encode();
    let data_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &dek[..],
        NonceState::from_counter(0)?,
    )?;
    Ok((header, header_bytes, data_key))
}

fn random_array_with_rng<const N: usize, R: CryptoRngCore>(
    rng: &mut R,
) -> Result<[u8; N], FileError> {
    let mut value = [0u8; N];
    rng.try_fill_bytes(&mut value)
        .map_err(|_| FileError::CryptoFailure)?;
    Ok(value)
}

fn derive_key(
    purpose: KdfPurpose,
    file_id: &[u8; 16],
    context: &[u8],
    ikm: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FileError> {
    let kdf = Kdf::new(HkdfAlg::Sha256, FormatVersion::CURRENT)?;
    let context_digest = hash(HashAlgorithm::Sha256, context);
    let mut bounded_context = b"aegis/v1/file-kdf-context/".to_vec();
    bounded_context.extend_from_slice(&context_digest);
    Ok(kdf.derive_with_context(purpose, &bounded_context, file_id, ikm, 32)?)
}

fn key_commitment(
    dek: &[u8],
    file_id: &[u8; 16],
    authenticated_header: &[u8],
) -> Result<[u8; 32], FileError> {
    let key = derive_key(
        KdfPurpose::Auth,
        file_id,
        b"aegis/v1/file-key-commitment",
        dek,
    )?;
    let value = hmac(HashAlgorithm::Sha256, &key, authenticated_header)?;
    fixed_array::<32>(&value)
}

fn encrypt_file_internal(
    input: &Path,
    output: &Path,
    options: &FileOptions,
    relative_path: &str,
    wrapping: Wrap<'_>,
) -> Result<u64, FileError> {
    encrypt_file_internal_with_progress(
        input,
        output,
        options,
        relative_path,
        wrapping,
        &mut |_| true,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_file_internal_with_progress(
    input: &Path,
    output: &Path,
    options: &FileOptions,
    relative_path: &str,
    wrapping: Wrap<'_>,
    progress: &mut impl FnMut(OperationProgress) -> bool,
) -> Result<u64, FileError> {
    validate_options(options)?;
    validate_relative_path(relative_path)?;
    let mut source = open_regular_file(input)?;
    let expected_len = source.metadata()?.len();
    ensure_file_size(expected_len)?;
    let mode = portable_mode(&source.metadata()?);
    let mut destination = create_temp(output)?;
    let (header, header_bytes, mut dek) = match wrapping {
        Wrap::Password(password) => {
            create_password_header(password, options.chunk_size, &options.user_metadata)?
        }
        Wrap::Recipient(recipient) => {
            create_recipient_header(recipient, options.chunk_size, &options.user_metadata)?
        }
    };
    destination.file_mut()?.write_all(&header_bytes)?;
    let (_, plaintext_len) = encrypt_chunks_with_progress(
        &mut source,
        destination.file_mut()?,
        &mut dek,
        &header,
        &header_bytes,
        options.chunk_size,
        expected_len,
        relative_path,
        mode,
        options.user_metadata.clone(),
        progress,
    )?;
    destination.publish(output, mode_private())?;
    Ok(plaintext_len)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_chunks(
    source: &mut File,
    destination: &mut File,
    dek: &mut AeadKey,
    header: &Header,
    header_bytes: &[u8],
    chunk_size: u32,
    expected_len: u64,
    relative_path: &str,
    permission_bits: u32,
    user_metadata: Vec<u8>,
) -> Result<(u64, u64), FileError> {
    encrypt_chunks_with_progress(
        source,
        destination,
        dek,
        header,
        header_bytes,
        chunk_size,
        expected_len,
        relative_path,
        permission_bits,
        user_metadata,
        &mut |_| true,
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_chunks_with_progress(
    source: &mut File,
    destination: &mut File,
    dek: &mut AeadKey,
    header: &Header,
    header_bytes: &[u8],
    chunk_size: u32,
    expected_len: u64,
    relative_path: &str,
    permission_bits: u32,
    user_metadata: Vec<u8>,
    progress: &mut impl FnMut(OperationProgress) -> bool,
) -> Result<(u64, u64), FileError> {
    if !progress(OperationProgress {
        bytes_processed: 0,
        total_bytes: Some(expected_len),
    }) {
        return Err(FileError::Cancelled);
    }
    let mut buffer = vec![0u8; chunk_size as usize];
    let mut chunk_count = 0u64;
    let mut total = 0u64;
    loop {
        let bytes_read = read_chunk(source, &mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        total = total
            .checked_add(bytes_read as u64)
            .ok_or(FileError::ResourceLimit)?;
        ensure_file_size(total)?;
        if chunk_count >= MAX_MESSAGES_PER_KEY - 1 {
            return Err(FileError::ResourceLimit);
        }
        let record = encrypt_record(
            dek,
            header,
            header_bytes,
            RECORD_CHUNK,
            chunk_count,
            &buffer[..bytes_read],
        )?;
        destination.write_all(&record.0.encode())?;
        destination.write_all(&record.1)?;
        chunk_count += 1;
        if !progress(OperationProgress {
            bytes_processed: total,
            total_bytes: Some(expected_len),
        }) {
            return Err(FileError::Cancelled);
        }
    }
    if total != expected_len {
        return Err(FileError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "input file changed while being encrypted",
        )));
    }
    let manifest = Manifest {
        relative_path: relative_path.to_owned(),
        permission_bits: permission_bits & 0o666,
        plaintext_len: total,
        chunk_count,
        user_metadata,
    }
    .encode()?;
    let record = encrypt_record(
        dek,
        header,
        header_bytes,
        RECORD_MANIFEST,
        chunk_count,
        &manifest,
    )?;
    destination.write_all(&record.0.encode())?;
    destination.write_all(&record.1)?;
    if !progress(OperationProgress {
        bytes_processed: total,
        total_bytes: Some(expected_len),
    }) {
        return Err(FileError::Cancelled);
    }
    Ok((chunk_count, total))
}

fn read_chunk(source: &mut File, buffer: &mut [u8]) -> Result<usize, FileError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(FileError::Io(error)),
        }
    }
    Ok(filled)
}

fn encrypt_record(
    key: &mut AeadKey,
    header: &Header,
    header_bytes: &[u8],
    kind: u8,
    index: u64,
    plaintext: &[u8],
) -> Result<(RecordHeader, Vec<u8>), FileError> {
    let ciphertext_len = plaintext
        .len()
        .checked_add(CHUNK_TAG_LEN)
        .and_then(|len| u32::try_from(len).ok())
        .ok_or(FileError::ResourceLimit)?;
    let record_header = RecordHeader {
        kind,
        index,
        ciphertext_len,
    };
    let aad = record_aad(header_bytes, record_header);
    let context = AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        *header.file_id(),
        &aad,
    )?;
    let encrypted = key.seal(&context, plaintext)?;
    if encrypted.ciphertext().len() != ciphertext_len as usize {
        return Err(FileError::CryptoFailure);
    }
    Ok((record_header, encrypted.ciphertext().to_vec()))
}

fn decrypt_file(
    input: &Path,
    output: &Path,
    unlock: Unlock<'_>,
) -> Result<OperationReport, FileError> {
    decrypt_file_with_progress(input, output, unlock, &mut |_| true)
}

fn decrypt_file_with_progress(
    input: &Path,
    output: &Path,
    unlock: Unlock<'_>,
    progress: &mut impl FnMut(OperationProgress) -> bool,
) -> Result<OperationReport, FileError> {
    let (mut destination, manifest) =
        decrypt_to_temp_with_progress(input, output, unlock, progress)?;
    destination.publish(output, manifest.permission_bits)?;
    Ok(OperationReport {
        files: 1,
        plaintext_bytes: manifest.plaintext_len,
    })
}

fn decrypt_to_temp(
    input: &Path,
    staging_destination: &Path,
    unlock: Unlock<'_>,
) -> Result<(TempOutput, Manifest), FileError> {
    decrypt_to_temp_with_progress(input, staging_destination, unlock, &mut |_| true)
}

fn decrypt_to_temp_with_progress(
    input: &Path,
    staging_destination: &Path,
    unlock: Unlock<'_>,
    progress: &mut impl FnMut(OperationProgress) -> bool,
) -> Result<(TempOutput, Manifest), FileError> {
    let mut source = open_regular_file(input)?;
    if source.metadata()?.len() > MAX_CONTAINER_SIZE {
        return Err(FileError::ResourceLimit);
    }
    let (header, header_bytes) = read_header(&mut source)?;
    let dek = unwrap_dek(&header, unlock)?;
    verify_key_commitment(&header, &header_bytes, &dek[..])?;
    let mut data_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &dek,
        NonceState::from_counter(0)?,
    )?;
    let mut destination = create_temp(staging_destination)?;
    let manifest = decrypt_records_with_progress(
        &mut source,
        destination.file_mut()?,
        &mut data_key,
        &header,
        &header_bytes,
        progress,
    )?;
    Ok((destination, manifest))
}

fn unwrap_dek(header: &Header, unlock: Unlock<'_>) -> Result<Zeroizing<Vec<u8>>, FileError> {
    if header.wrap_nonce() != &[0u8; 24] {
        return Err(FileError::IntegrityFailure);
    }
    let context = header.wrap_context();
    let wrapping_key = match (header.profile(), unlock) {
        (Profile::Password, Unlock::Password(password)) => {
            let ProfileFields::Password { salt, .. } = header.fields() else {
                return Err(FileError::WrongProfile);
            };
            let stretched = Argon2Hasher::new()
                .derive(password, salt)
                .map_err(|_| FileError::IntegrityFailure)?;
            derive_key(KdfPurpose::Wrap, header.file_id(), &context, &stretched)?
        }
        (Profile::Recipient, Unlock::Recipient(recipient)) => {
            let ProfileFields::Recipient {
                recipient_id,
                kem_ciphertext,
            } = header.fields()
            else {
                return Err(FileError::WrongProfile);
            };
            if !constant_time_eq(recipient_id, &recipient.recipient_id) {
                return Err(FileError::IntegrityFailure);
            }
            let kem_context = Header::recipient_kem_context(
                header.chunk_size(),
                *header.file_id(),
                *recipient_id,
            )?;
            let shared = HybridKem::decapsulate(
                recipient.mlkem_private_key,
                recipient.x25519_private_key,
                &kem_ciphertext[..],
                &kem_context,
            )
            .map_err(|_| FileError::IntegrityFailure)?;
            derive_key(KdfPurpose::Wrap, header.file_id(), &context, &shared)?
        }
        _ => return Err(FileError::WrongProfile),
    };
    let wrapping_key = AeadKey::restore(
        AeadAlgorithm::XChaCha20Poly1305,
        &wrapping_key,
        NonceState::from_counter(0)?,
    )?;
    let wrapped = WrappedKey::from_parts(
        AeadAlgorithm::XChaCha20Poly1305,
        header.wrap_nonce(),
        header.wrapped_dek(),
    )?;
    let wrap_context = KeyWrapContext::new(FormatVersion::CURRENT, *header.file_id(), &context)?;
    unwrap_key(&wrapping_key, &wrap_context, &wrapped).map_err(|_| FileError::IntegrityFailure)
}

fn verify_key_commitment(
    header: &Header,
    header_bytes: &[u8],
    dek: &[u8],
) -> Result<(), FileError> {
    if header_bytes.len() < 32 {
        return Err(FileError::IntegrityFailure);
    }
    let expected = key_commitment(
        dek,
        header.file_id(),
        &header_bytes[..header_bytes.len() - 32],
    )?;
    if !constant_time_eq(&expected, header.commitment()) {
        return Err(FileError::IntegrityFailure);
    }
    Ok(())
}

fn decrypt_records_with_progress(
    source: &mut File,
    destination: &mut File,
    dek: &mut AeadKey,
    header: &Header,
    header_bytes: &[u8],
    progress: &mut impl FnMut(OperationProgress) -> bool,
) -> Result<Manifest, FileError> {
    if !progress(OperationProgress {
        bytes_processed: 0,
        total_bytes: None,
    }) {
        return Err(FileError::Cancelled);
    }
    let mut expected_index = 0u64;
    let mut total = 0u64;
    let mut saw_short_chunk = false;
    loop {
        let mut encoded_header = [0u8; RECORD_HEADER_LEN];
        read_exact_integrity(source, &mut encoded_header)?;
        let record = RecordHeader::parse(encoded_header)?;
        if record.kind == RECORD_CHUNK {
            if record.index != expected_index
                || expected_index >= MAX_MESSAGES_PER_KEY - 1
                || saw_short_chunk
            {
                return Err(FileError::IntegrityFailure);
            }
            let chunk_size = header.chunk_size() as usize;
            let cipher_len = record.ciphertext_len as usize;
            if cipher_len <= CHUNK_TAG_LEN || cipher_len > chunk_size + CHUNK_TAG_LEN {
                return Err(FileError::ResourceLimit);
            }
            let plaintext_len = cipher_len - CHUNK_TAG_LEN;
            saw_short_chunk = plaintext_len < chunk_size;
            let ciphertext = read_bounded(source, cipher_len)?;
            let plaintext = decrypt_record(dek, header, header_bytes, record, &ciphertext)?;
            if plaintext.len() != plaintext_len {
                return Err(FileError::IntegrityFailure);
            }
            total = total
                .checked_add(plaintext_len as u64)
                .ok_or(FileError::ResourceLimit)?;
            ensure_file_size(total)?;
            destination.write_all(&plaintext)?;
            expected_index += 1;
            if !progress(OperationProgress {
                bytes_processed: total,
                total_bytes: None,
            }) {
                return Err(FileError::Cancelled);
            }
            continue;
        }

        if record.kind != RECORD_MANIFEST
            || record.index != expected_index
            || record.ciphertext_len as usize > MAX_MANIFEST_LEN + CHUNK_TAG_LEN
            || record.ciphertext_len as usize <= CHUNK_TAG_LEN
        {
            return Err(FileError::IntegrityFailure);
        }
        let ciphertext = read_bounded(source, record.ciphertext_len as usize)?;
        let plaintext = decrypt_record(dek, header, header_bytes, record, &ciphertext)?;
        let manifest = Manifest::parse(&plaintext).map_err(|_| FileError::IntegrityFailure)?;
        if manifest.chunk_count != expected_index || manifest.plaintext_len != total {
            return Err(FileError::IntegrityFailure);
        }
        validate_relative_path(&manifest.relative_path).map_err(|_| FileError::IntegrityFailure)?;
        if !progress(OperationProgress {
            bytes_processed: total,
            total_bytes: Some(manifest.plaintext_len),
        }) {
            return Err(FileError::Cancelled);
        }
        let mut trailing = [0u8; 1];
        loop {
            match source.read(&mut trailing) {
                Ok(0) => return Ok(manifest),
                Ok(_) => return Err(FileError::IntegrityFailure),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(FileError::Io(error)),
            }
        }
    }
}

fn decrypt_record(
    key: &AeadKey,
    header: &Header,
    header_bytes: &[u8],
    record: RecordHeader,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FileError> {
    let aad = record_aad(header_bytes, record);
    let context = AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        *header.file_id(),
        &aad,
    )?;
    let nonce = nonce_for_index(record.index)?;
    let serialized =
        ManagedCiphertext::from_parts(AeadAlgorithm::XChaCha20Poly1305, &nonce, ciphertext)?;
    key.open(&context, &serialized)
        .map_err(|_| FileError::IntegrityFailure)
}

fn nonce_for_index(index: u64) -> Result<[u8; 24], FileError> {
    if index >= MAX_MESSAGES_PER_KEY {
        return Err(FileError::ResourceLimit);
    }
    let mut nonce = [0u8; 24];
    nonce[16..].copy_from_slice(&index.to_be_bytes());
    Ok(nonce)
}

fn record_aad(header: &[u8], record: RecordHeader) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + RECORD_HEADER_LEN);
    aad.extend_from_slice(header);
    aad.extend_from_slice(&record.encode());
    aad
}

fn read_header(source: &mut File) -> Result<(Header, Vec<u8>), FileError> {
    let mut common = [0u8; 36];
    read_exact_integrity(source, &mut common)?;
    if &common[..8] != b"AEGCRYPT" {
        return Err(FileError::Format(FormatError::InvalidMagic));
    }
    let header_len = match common[12] {
        PROFILE_PASSWORD => 36 + 28 + 24 + WRAPPED_DEK_LEN + 32,
        PROFILE_RECIPIENT => 36 + 16 + HYBRID_KEM_CIPHERTEXT_LEN + 24 + WRAPPED_DEK_LEN + 32,
        _ => return Err(FileError::Format(FormatError::UnsupportedProfile)),
    };
    if header_len > aegis_format::MAX_HEADER_LEN {
        return Err(FileError::Format(FormatError::HeaderTooLarge));
    }
    let mut bytes = vec![0u8; header_len];
    bytes[..36].copy_from_slice(&common);
    read_exact_integrity(source, &mut bytes[36..])?;
    let (header, consumed) = Header::parse(&bytes)?;
    if consumed != header_len {
        return Err(FileError::Format(FormatError::NonCanonical));
    }
    Ok((header, bytes))
}

fn read_exact_integrity(source: &mut File, output: &mut [u8]) -> Result<(), FileError> {
    source
        .read_exact(output)
        .map_err(|_| FileError::IntegrityFailure)
}

fn read_bounded(source: &mut File, length: usize) -> Result<Vec<u8>, FileError> {
    if length > MAX_CHUNK_SIZE as usize + CHUNK_TAG_LEN {
        return Err(FileError::ResourceLimit);
    }
    let mut bytes = vec![0u8; length];
    read_exact_integrity(source, &mut bytes)?;
    Ok(bytes)
}

fn fixed_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], FileError> {
    bytes.try_into().map_err(|_| FileError::CryptoFailure)
}

fn ensure_file_size(size: u64) -> Result<(), FileError> {
    if size > MAX_TOTAL_FILE_SIZE {
        return Err(FileError::ResourceLimit);
    }
    Ok(())
}

fn open_regular_file(path: &Path) -> Result<File, FileError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(FileError::UnsafePath);
    }
    File::open(path).map_err(FileError::Io)
}

fn safe_file_name(path: &Path) -> Result<String, FileError> {
    let name = path.file_name().ok_or(FileError::UnsafePath)?;
    let name = name.to_str().ok_or(FileError::UnsafePath)?;
    validate_path_component(name)?;
    if name.len() > MAX_RELATIVE_PATH_LEN {
        return Err(FileError::ResourceLimit);
    }
    Ok(name.to_owned())
}

fn validate_relative_path(path: &str) -> Result<(), FileError> {
    if path.is_empty() || path.len() > MAX_RELATIVE_PATH_LEN || path.contains('\\') {
        return Err(FileError::UnsafePath);
    }
    let mut depth = 0usize;
    for component in path.split('/') {
        validate_path_component(component)?;
        depth += 1;
        if depth > MAX_DIRECTORY_DEPTH {
            return Err(FileError::ResourceLimit);
        }
    }
    Ok(())
}

fn validate_path_component(component: &str) -> Result<(), FileError> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.len() > 255
        || component.ends_with(' ')
        || component.ends_with('.')
        || component.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/'
                )
        })
    {
        return Err(FileError::UnsafePath);
    }
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
            | "CONIN$"
            | "CONOUT$"
    ) {
        return Err(FileError::UnsafePath);
    }
    Ok(())
}

fn portable_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o666
    }
    #[cfg(not(unix))]
    {
        if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn mode_private() -> u32 {
    0o600
}

fn set_mode(path: &Path, mode: u32) -> Result<(), FileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o666))?;
    }
    #[cfg(not(unix))]
    {
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(mode & 0o222 == 0);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

struct TempOutput {
    path: PathBuf,
    file: Option<File>,
}

impl TempOutput {
    fn file_mut(&mut self) -> Result<&mut File, FileError> {
        self.file.as_mut().ok_or(FileError::CryptoFailure)
    }

    fn publish(&mut self, destination: &Path, mode: u32) -> Result<(), FileError> {
        let file = self.file.as_mut().ok_or(FileError::CryptoFailure)?;
        file.sync_all()?;
        set_mode(&self.path, mode)?;
        file.sync_all()?;
        drop(self.file.take());
        match fs::hard_link(&self.path, destination) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(FileError::OutputExists)
            }
            Err(error) => return Err(FileError::Io(error)),
        }
        sync_parent(destination).map_err(FileError::PublicationDurability)?;
        fs::remove_file(&self.path).map_err(FileError::PublicationDurability)?;
        sync_parent(destination).map_err(FileError::PublicationDurability)?;
        Ok(())
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

fn create_temp(destination: &Path) -> Result<TempOutput, FileError> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(FileError::UnsafePath);
    }
    for _ in 0..8 {
        let random = random_array::<16>()?;
        let name = format!(".aegis-tmp-{}.tmp", hex::encode(random));
        let path = parent.join(name);
        match private_create_new(&path) {
            Ok(file) => {
                return Ok(TempOutput {
                    path,
                    file: Some(file),
                })
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(FileError::Io(error)),
        }
    }
    Err(FileError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "temporary output name collision",
    )))
}

fn private_create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn encrypt_folder(
    input_dir: &Path,
    output_dir: &Path,
    options: &FileOptions,
    mut encrypt_one: impl FnMut(&Path, &Path, &str) -> Result<u64, FileError>,
) -> Result<OperationReport, FileError> {
    validate_options(options)?;
    validate_folder_paths(input_dir, output_dir)?;
    let mut files = Vec::new();
    collect_files(input_dir, input_dir, 0, &mut files)?;
    if files.len() > MAX_FILES_PER_FOLDER {
        return Err(FileError::ResourceLimit);
    }
    create_private_directory(output_dir)?;
    let mut report = OperationReport::default();
    for (input, relative) in files {
        let mut published = None;
        for _ in 0..8 {
            let random = random_array::<16>()?;
            let output = output_dir.join(format!("{}.agc", hex::encode(random)));
            match encrypt_one(&input, &output, &relative) {
                Ok(length) => {
                    published = Some(length);
                    break;
                }
                Err(FileError::OutputExists) => continue,
                Err(error) => return Err(error),
            }
        }
        let length = published.ok_or(FileError::ResourceLimit)?;
        report.files += 1;
        report.plaintext_bytes = report
            .plaintext_bytes
            .checked_add(length)
            .ok_or(FileError::ResourceLimit)?;
    }
    Ok(report)
}

fn collect_files(
    root: &Path,
    current: &Path,
    depth: usize,
    output: &mut Vec<(PathBuf, String)>,
) -> Result<(), FileError> {
    if depth > MAX_DIRECTORY_DEPTH {
        return Err(FileError::ResourceLimit);
    }
    let children = read_children_bounded(current, MAX_FILES_PER_FOLDER)?;
    for child in children {
        let metadata = fs::symlink_metadata(&child)?;
        if metadata.file_type().is_symlink() {
            return Err(FileError::UnsafePath);
        }
        if metadata.is_dir() {
            collect_files(root, &child, depth + 1, output)?;
        } else if metadata.is_file() {
            let relative = child
                .strip_prefix(root)
                .map_err(|_| FileError::UnsafePath)?;
            let relative = path_to_canonical_string(relative)?;
            validate_relative_path(&relative)?;
            output.push((child, relative));
            if output.len() > MAX_FILES_PER_FOLDER {
                return Err(FileError::ResourceLimit);
            }
        } else {
            return Err(FileError::UnsafePath);
        }
    }
    Ok(())
}

fn path_to_canonical_string(path: &Path) -> Result<String, FileError> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => {
                let value = value.to_str().ok_or(FileError::UnsafePath)?;
                validate_path_component(value)?;
                components.push(value);
            }
            _ => return Err(FileError::UnsafePath),
        }
    }
    let joined = components.join("/");
    if joined.len() > MAX_RELATIVE_PATH_LEN {
        return Err(FileError::ResourceLimit);
    }
    Ok(joined)
}

fn create_private_directory(path: &Path) -> Result<(), FileError> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(FileError::OutputExists)
        }
        Err(error) => return Err(FileError::Io(error)),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn validate_folder_paths(input_dir: &Path, output_dir: &Path) -> Result<(), FileError> {
    let metadata = fs::symlink_metadata(input_dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(FileError::UnsafePath);
    }
    let input_root = fs::canonicalize(input_dir)?;
    let output_parent = output_dir
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let output_parent = fs::canonicalize(output_parent)?;
    let output_name = output_dir
        .file_name()
        .filter(|name| *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or(FileError::UnsafePath)?;
    let output_root = output_parent.join(output_name);
    if output_root.starts_with(&input_root) || input_root.starts_with(&output_root) {
        return Err(FileError::UnsafePath);
    }
    Ok(())
}

fn decrypt_folder(
    input_dir: &Path,
    output_dir: &Path,
    unlock: Unlock<'_>,
) -> Result<OperationReport, FileError> {
    validate_folder_paths(input_dir, output_dir)?;
    let mut containers = Vec::new();
    collect_containers(input_dir, 0, &mut containers)?;
    if containers.len() > MAX_CONTAINERS_PER_FOLDER {
        return Err(FileError::ResourceLimit);
    }
    create_private_directory(output_dir)?;
    let mut report = OperationReport::default();
    for container in containers {
        let stage_destination = output_dir.join(".aegis-staging-target");
        let (mut staged, manifest) = decrypt_to_temp(&container, &stage_destination, unlock)?;
        validate_relative_path(&manifest.relative_path).map_err(|_| FileError::IntegrityFailure)?;
        let output = safe_join(output_dir, &manifest.relative_path)?;
        create_parent_directories(output_dir, &output)?;
        staged.publish(&output, manifest.permission_bits)?;
        report.files += 1;
        report.plaintext_bytes = report
            .plaintext_bytes
            .checked_add(manifest.plaintext_len)
            .ok_or(FileError::ResourceLimit)?;
    }
    Ok(report)
}

fn collect_containers(
    current: &Path,
    depth: usize,
    output: &mut Vec<PathBuf>,
) -> Result<(), FileError> {
    if depth > MAX_DIRECTORY_DEPTH {
        return Err(FileError::ResourceLimit);
    }
    let children = read_children_bounded(current, MAX_CONTAINERS_PER_FOLDER)?;
    for child in children {
        let metadata = fs::symlink_metadata(&child)?;
        if metadata.file_type().is_symlink() {
            return Err(FileError::UnsafePath);
        }
        if metadata.is_dir() {
            collect_containers(&child, depth + 1, output)?;
        } else if metadata.is_file() && child.extension() == Some(OsStr::new("agc")) {
            output.push(child);
            if output.len() > MAX_CONTAINERS_PER_FOLDER {
                return Err(FileError::ResourceLimit);
            }
        }
    }
    Ok(())
}

fn read_children_bounded(current: &Path, maximum: usize) -> Result<Vec<PathBuf>, FileError> {
    let mut children = Vec::new();
    for entry in fs::read_dir(current)? {
        if children.len() >= maximum {
            return Err(FileError::ResourceLimit);
        }
        children.push(entry?.path());
    }
    children.sort();
    Ok(children)
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf, FileError> {
    validate_relative_path(relative)?;
    let mut output = root.to_path_buf();
    for component in relative.split('/') {
        validate_path_component(component)?;
        output.push(component);
    }
    Ok(output)
}

fn create_parent_directories(root: &Path, output: &Path) -> Result<(), FileError> {
    let parent = output.parent().ok_or(FileError::UnsafePath)?;
    let relative = parent
        .strip_prefix(root)
        .map_err(|_| FileError::UnsafePath)?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(value) => {
                current.push(value);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                        return Err(FileError::UnsafePath)
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&current)?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
                        }
                    }
                    Err(error) => return Err(FileError::Io(error)),
                }
            }
            _ => return Err(FileError::UnsafePath),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{CryptoRng, Error as RngError, RngCore};
    use std::{
        collections::BTreeMap,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct VectorRng(u64);

    impl VectorRng {
        fn next_byte(&mut self) -> u8 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes()[0]
        }
    }

    impl RngCore for VectorRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, destination: &mut [u8]) {
            for byte in destination {
                *byte = self.next_byte();
            }
        }

        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RngError> {
            self.fill_bytes(destination);
            Ok(())
        }
    }

    impl CryptoRng for VectorRng {}

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut random = [0u8; 8];
            fill_random(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!(
                "aegis-test-{}-{}",
                std::process::id(),
                hex::encode(random)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn password_file_roundtrip_empty_and_chunk_boundaries() {
        let directory = TestDir::new();
        let password = b"correct horse battery staple";
        let options = FileOptions {
            chunk_size: MIN_CHUNK_SIZE,
            user_metadata: b"metadata".to_vec(),
        };
        for (name, data) in [
            ("empty", Vec::new()),
            ("one", vec![3; 1]),
            ("boundary", vec![7; MIN_CHUNK_SIZE as usize]),
            ("multi", vec![9; MIN_CHUNK_SIZE as usize * 2 + 17]),
        ] {
            let input = directory.path().join(format!("{name}.txt"));
            let encrypted = directory.path().join(format!("{name}.agc"));
            let output = directory.path().join(format!("{name}.out"));
            fs::write(&input, &data).unwrap();
            encrypt_file_with_password(&input, &encrypted, password, &options).unwrap();
            decrypt_file_with_password(&encrypted, &output, password).unwrap();
            assert_eq!(fs::read(output).unwrap(), data);
        }
    }

    #[test]
    fn public_password_operations_reject_empty_and_oversized_passwords() {
        let directory = TestDir::new();
        let options = FileOptions::default();
        let empty = encrypt_file_with_password(
            directory.path().join("missing"),
            directory.path().join("encrypted"),
            b"",
            &options,
        );
        assert!(matches!(empty, Err(FileError::InvalidInput)));

        let oversized = decrypt_file_with_password(
            directory.path().join("missing"),
            directory.path().join("clear"),
            &vec![0u8; MAX_PASSWORD_LEN + 1],
        );
        assert!(matches!(oversized, Err(FileError::InvalidInput)));
        assert!(!directory.path().join("encrypted").exists());
        assert!(!directory.path().join("clear").exists());
    }

    #[test]
    fn progress_cancellation_discards_encryption_and_decryption_staging_files() {
        let directory = TestDir::new();
        let options = FileOptions {
            chunk_size: MIN_CHUNK_SIZE,
            ..FileOptions::default()
        };
        let input = directory.path().join("input.bin");
        let encrypted = directory.path().join("input.agc");
        let cancelled_encrypted = directory.path().join("cancelled.agc");
        let cancelled_clear = directory.path().join("cancelled.bin");
        fs::write(&input, vec![0x5a; MIN_CHUNK_SIZE as usize * 3]).unwrap();

        let mut encryption_updates = 0;
        let result = encrypt_file_with_password_with_progress(
            &input,
            &cancelled_encrypted,
            b"progress test password",
            &options,
            |state| {
                encryption_updates += 1;
                state.bytes_processed < MIN_CHUNK_SIZE as u64
            },
        );
        assert!(matches!(result, Err(FileError::Cancelled)));
        assert!(!cancelled_encrypted.exists());
        assert!(encryption_updates >= 2);

        encrypt_file_with_password(&input, &encrypted, b"progress test password", &options)
            .unwrap();
        let mut decryption_updates = 0;
        let result = decrypt_file_with_password_with_progress(
            &encrypted,
            &cancelled_clear,
            b"progress test password",
            |state| {
                decryption_updates += 1;
                state.bytes_processed < MIN_CHUNK_SIZE as u64
            },
        );
        assert!(matches!(result, Err(FileError::Cancelled)));
        assert!(!cancelled_clear.exists());
        assert!(decryption_updates >= 2);
    }

    #[test]
    fn password_empty_container_matches_cross_platform_vector() {
        let directory = TestDir::new();
        let source_path = directory.path().join("empty.txt");
        let output_path = directory.path().join("vector.agc");
        File::create(&source_path).unwrap();
        let (header, header_bytes, mut data_key) = create_password_header_from_material(
            b"vector password",
            MIN_CHUNK_SIZE,
            [1; 16],
            [2; ARGON2ID_MIN_SALT_LEN],
            Zeroizing::new([3; 32]),
        )
        .unwrap();
        let mut source = File::open(source_path).unwrap();
        let mut output = File::create(&output_path).unwrap();
        output.write_all(&header_bytes).unwrap();
        encrypt_chunks(
            &mut source,
            &mut output,
            &mut data_key,
            &header,
            &header_bytes,
            MIN_CHUNK_SIZE,
            0,
            "empty.txt",
            0o600,
            Vec::new(),
        )
        .unwrap();
        output.sync_all().unwrap();
        drop(output);
        let actual = fs::read(&output_path).unwrap();
        let expected = include_str!("../../../tests/vectors/aegis-file-v1-password-empty.hex");
        assert_eq!(hex::encode(&actual), expected.trim());
        let clear_path = directory.path().join("clear.txt");
        decrypt_file_with_password(&output_path, &clear_path, b"vector password").unwrap();
        assert_eq!(fs::read(clear_path).unwrap(), b"");
    }

    #[test]
    fn password_one_byte_container_matches_cross_platform_vector() {
        let directory = TestDir::new();
        let source_path = directory.path().join("one.bin");
        let output_path = directory.path().join("vector.agc");
        fs::write(&source_path, [0x41]).unwrap();
        let (header, header_bytes, mut data_key) = create_password_header_from_material(
            b"vector password",
            MIN_CHUNK_SIZE,
            [4; 16],
            [5; ARGON2ID_MIN_SALT_LEN],
            Zeroizing::new([6; 32]),
        )
        .unwrap();
        let mut source = File::open(source_path).unwrap();
        let mut output = File::create(&output_path).unwrap();
        output.write_all(&header_bytes).unwrap();
        encrypt_chunks(
            &mut source,
            &mut output,
            &mut data_key,
            &header,
            &header_bytes,
            MIN_CHUNK_SIZE,
            1,
            "one.bin",
            0o600,
            vec![0xaa],
        )
        .unwrap();
        output.sync_all().unwrap();
        drop(output);
        let actual = fs::read(&output_path).unwrap();
        let expected = include_str!("../../../tests/vectors/aegis-file-v1-password-one-byte.hex");
        assert_eq!(hex::encode(&actual), expected.trim());
        let clear_path = directory.path().join("clear.bin");
        decrypt_file_with_password(&output_path, &clear_path, b"vector password").unwrap();
        assert_eq!(fs::read(clear_path).unwrap(), [0x41]);
    }

    #[test]
    fn recipient_one_byte_container_matches_cross_platform_vector() {
        use aegis_primitives::kem::{ml_kem_768_generate, x25519_generate};

        let directory = TestDir::new();
        let source_path = directory.path().join("one.bin");
        let output_path = directory.path().join("vector.agc");
        fs::write(&source_path, [0x41]).unwrap();
        let mut key_rng = VectorRng(0x9a71_2d4c_6e83_b50f);
        let mlkem = ml_kem_768_generate(&mut key_rng).unwrap();
        let x25519 = x25519_generate(&mut key_rng);
        let recipient_id = [0x77; 16];
        let recipient = RecipientPublicKey {
            recipient_id,
            mlkem_public_key: mlkem.public_key(),
            x25519_public_key: x25519.public_key(),
        };
        let mut encapsulation_rng = VectorRng(0x1357_9bdf_2468_ace0);
        let (header, header_bytes, mut data_key) =
            create_recipient_header_with_rng(recipient, MIN_CHUNK_SIZE, &mut encapsulation_rng)
                .unwrap();
        let mut source = File::open(source_path).unwrap();
        let mut output = File::create(&output_path).unwrap();
        output.write_all(&header_bytes).unwrap();
        encrypt_chunks(
            &mut source,
            &mut output,
            &mut data_key,
            &header,
            &header_bytes,
            MIN_CHUNK_SIZE,
            1,
            "one.bin",
            0o600,
            vec![0xaa],
        )
        .unwrap();
        output.sync_all().unwrap();
        drop(output);
        let actual = fs::read(&output_path).unwrap();
        let expected = include_str!("../../../tests/vectors/aegis-file-v1-recipient-one-byte.hex");
        assert_eq!(hex::encode(&actual), expected.trim());
        let clear_path = directory.path().join("clear.bin");
        decrypt_file_for_recipient(
            &output_path,
            &clear_path,
            RecipientPrivateKey {
                recipient_id,
                mlkem_private_key: mlkem.private_key(),
                x25519_private_key: x25519.private_key(),
            },
        )
        .unwrap();
        assert_eq!(fs::read(clear_path).unwrap(), [0x41]);
    }

    #[test]
    fn tampering_truncation_trailing_bytes_and_wrong_password_publish_nothing() {
        let directory = TestDir::new();
        let input = directory.path().join("input.bin");
        let encrypted = directory.path().join("input.agc");
        fs::write(&input, vec![5; MIN_CHUNK_SIZE as usize + 8]).unwrap();
        encrypt_file_with_password(
            &input,
            &encrypted,
            b"password",
            &FileOptions {
                chunk_size: MIN_CHUNK_SIZE,
                user_metadata: vec![],
            },
        )
        .unwrap();
        let valid = fs::read(&encrypted).unwrap();
        let output = directory.path().join("out");
        assert!(matches!(
            decrypt_file_with_password(&encrypted, &output, b"wrong"),
            Err(FileError::IntegrityFailure)
        ));
        assert!(!output.exists());

        let (_, header_len) = Header::parse(&valid).unwrap();
        let first = RecordHeader::parse(
            valid[header_len..header_len + RECORD_HEADER_LEN]
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let tag_offset = header_len + RECORD_HEADER_LEN + first.ciphertext_len as usize - 1;
        let mut bad_tag = valid.clone();
        bad_tag[tag_offset] ^= 0x80;
        let mut bad_nonce = valid.clone();
        bad_nonce[64] ^= 0x80;
        let mut truncated = valid.clone();
        truncated.truncate(valid.len() - 1);
        let mut trailing = valid.clone();
        trailing.push(0);
        for (name, bytes) in [
            ("bad-tag", bad_tag),
            ("bad-nonce", bad_nonce),
            ("truncate", truncated),
            ("trailing", trailing),
        ] {
            fs::write(&encrypted, bytes).unwrap();
            let output = directory.path().join(format!("out-{name}"));
            assert!(decrypt_file_with_password(&encrypted, &output, b"password").is_err());
            assert!(!output.exists());
        }
    }

    #[test]
    fn chunk_reordering_and_duplicate_indices_are_rejected() {
        let directory = TestDir::new();
        let input = directory.path().join("input.bin");
        let encrypted = directory.path().join("input.agc");
        fs::write(&input, vec![4; MIN_CHUNK_SIZE as usize * 2]).unwrap();
        encrypt_file_with_password(
            &input,
            &encrypted,
            b"password",
            &FileOptions {
                chunk_size: MIN_CHUNK_SIZE,
                user_metadata: vec![],
            },
        )
        .unwrap();
        let bytes = fs::read(&encrypted).unwrap();
        let (_, header_len) = Header::parse(&bytes).unwrap();
        let first = header_len;
        let first_len =
            u32::from_be_bytes(bytes[first + 9..first + 13].try_into().unwrap()) as usize;
        let second = first + RECORD_HEADER_LEN + first_len;
        let second_len =
            u32::from_be_bytes(bytes[second + 9..second + 13].try_into().unwrap()) as usize;
        let first_record_end = first + RECORD_HEADER_LEN + first_len;
        let second_record_end = second + RECORD_HEADER_LEN + second_len;
        let first_record = bytes[first..first_record_end].to_vec();
        let second_record = bytes[second..second_record_end].to_vec();
        let mut duplicate_index = bytes.clone();
        duplicate_index[second + 1..second + 9].copy_from_slice(&0u64.to_be_bytes());
        fs::write(&encrypted, duplicate_index).unwrap();
        let duplicate_output = directory.path().join("duplicate.out");
        assert!(decrypt_file_with_password(&encrypted, &duplicate_output, b"password").is_err());
        assert!(!duplicate_output.exists());

        let mut reordered = bytes[..first].to_vec();
        reordered.extend_from_slice(&second_record);
        reordered.extend_from_slice(&first_record);
        reordered.extend_from_slice(&bytes[second_record_end..]);
        fs::write(&encrypted, reordered).unwrap();
        let output = directory.path().join("reordered.out");
        assert!(decrypt_file_with_password(&encrypted, &output, b"password").is_err());
        assert!(!output.exists());
    }

    #[test]
    fn folder_password_roundtrip_hides_names_and_authenticates_paths() {
        let directory = TestDir::new();
        let source = directory.path().join("source");
        let encrypted = directory.path().join("encrypted");
        let output = directory.path().join("output");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("sub/file.txt"), b"folder data").unwrap();
        let options = FileOptions {
            chunk_size: MIN_CHUNK_SIZE,
            user_metadata: vec![],
        };
        let report = encrypt_folder_with_password(&source, &encrypted, b"pw", &options).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(fs::read_dir(&encrypted).unwrap().count(), 1);
        let decrypted = decrypt_folder_with_password(&encrypted, &output, b"pw").unwrap();
        assert_eq!(decrypted.files, 1);
        assert_eq!(
            fs::read(output.join("sub/file.txt")).unwrap(),
            b"folder data"
        );
        assert!(matches!(
            encrypt_folder_with_password(&source, &encrypted, b"pw", &options),
            Err(FileError::OutputExists)
        ));
        let nested = source.join("nested-output");
        assert!(matches!(
            encrypt_folder_with_password(&source, &nested, b"pw", &options),
            Err(FileError::UnsafePath)
        ));
        assert!(!nested.exists());
    }

    #[test]
    fn folder_cancellation_keeps_only_complete_individually_authenticated_files() {
        let directory = TestDir::new();
        let source = directory.path().join("source");
        let encrypted = directory.path().join("encrypted");
        let cancelled_encrypted = directory.path().join("cancelled-encrypted");
        let cancelled_output = directory.path().join("cancelled-output");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("a.txt"), b"first file").unwrap();
        fs::write(source.join("b.txt"), b"second file").unwrap();
        let options = FileOptions {
            chunk_size: MIN_CHUNK_SIZE,
            ..FileOptions::default()
        };

        let cancelled = encrypt_folder_with_password_with_progress(
            &source,
            &cancelled_encrypted,
            b"folder progress password",
            &options,
            |state| state.files_completed < 1,
        );
        assert!(matches!(cancelled, Err(FileError::Cancelled)));
        let partial_containers = fs::read_dir(&cancelled_encrypted)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(partial_containers.len(), 1);
        let restored = directory.path().join("authenticated-partial.bin");
        decrypt_file_with_password(
            &partial_containers[0],
            &restored,
            b"folder progress password",
        )
        .unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"first file");

        encrypt_folder_with_password(&source, &encrypted, b"folder progress password", &options)
            .unwrap();
        let cancelled = decrypt_folder_with_password_with_progress(
            &encrypted,
            &cancelled_output,
            b"folder progress password",
            |state| state.files_completed < 1,
        );
        assert!(matches!(cancelled, Err(FileError::Cancelled)));
        let published_files = fs::read_dir(&cancelled_output)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .count();
        assert_eq!(published_files, 1);
    }

    #[cfg(unix)]
    #[test]
    fn folder_encryption_rejects_symlink_sources() {
        use std::os::unix::fs::symlink;

        let directory = TestDir::new();
        let source = directory.path().join("source");
        let encrypted = directory.path().join("encrypted");
        fs::create_dir(&source).unwrap();
        let target = directory.path().join("target.txt");
        fs::write(&target, b"outside source tree").unwrap();
        symlink(&target, source.join("linked.txt")).unwrap();
        assert!(matches!(
            encrypt_folder_with_password(&source, &encrypted, b"pw", &FileOptions::default()),
            Err(FileError::UnsafePath)
        ));
        assert!(!encrypted.exists());
    }

    #[test]
    fn recipient_folder_roundtrip() {
        use aegis_primitives::kem::ml_kem_768_generate;
        use rand_core::OsRng;

        let directory = TestDir::new();
        let source = directory.path().join("source");
        let encrypted = directory.path().join("encrypted");
        let output = directory.path().join("output");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/file.bin"), b"recipient folder").unwrap();
        let mut rng = OsRng;
        let mlkem = ml_kem_768_generate(&mut rng).unwrap();
        let x25519 = aegis_primitives::kem::x25519_generate(&mut rng);
        let id = [0x42; 16];
        let options = FileOptions {
            chunk_size: MIN_CHUNK_SIZE,
            user_metadata: vec![],
        };
        let encrypted_report = encrypt_folder_for_recipient(
            &source,
            &encrypted,
            RecipientPublicKey {
                recipient_id: id,
                mlkem_public_key: mlkem.public_key(),
                x25519_public_key: x25519.public_key(),
            },
            &options,
        )
        .unwrap();
        assert_eq!(encrypted_report.files, 1);
        let decrypted_report = decrypt_folder_for_recipient(
            &encrypted,
            &output,
            RecipientPrivateKey {
                recipient_id: id,
                mlkem_private_key: mlkem.private_key(),
                x25519_private_key: x25519.private_key(),
            },
        )
        .unwrap();
        assert_eq!(decrypted_report.files, 1);
        assert_eq!(
            fs::read(output.join("nested/file.bin")).unwrap(),
            b"recipient folder"
        );
    }

    #[test]
    fn recipient_file_roundtrip() {
        use aegis_primitives::kem::ml_kem_768_generate;
        use rand_core::OsRng;

        let directory = TestDir::new();
        let mut rng = OsRng;
        let mlkem = ml_kem_768_generate(&mut rng).unwrap();
        let x25519 = aegis_primitives::kem::x25519_generate(&mut rng);
        let input = directory.path().join("input.txt");
        let encrypted = directory.path().join("input.agc");
        let output = directory.path().join("output.txt");
        fs::write(&input, b"recipient profile").unwrap();
        let public = RecipientPublicKey {
            recipient_id: [6; 16],
            mlkem_public_key: mlkem.public_key(),
            x25519_public_key: x25519.public_key(),
        };
        encrypt_file_for_recipient(&input, &encrypted, public, &FileOptions::default()).unwrap();
        let private = RecipientPrivateKey {
            recipient_id: [6; 16],
            mlkem_private_key: mlkem.private_key(),
            x25519_private_key: x25519.private_key(),
        };
        let wrong_recipient = RecipientPrivateKey {
            recipient_id: [7; 16],
            ..private
        };
        assert!(matches!(
            decrypt_file_for_recipient(&encrypted, &output, wrong_recipient),
            Err(FileError::IntegrityFailure)
        ));
        assert!(!output.exists());
        decrypt_file_for_recipient(&encrypted, &output, private).unwrap();
        assert_eq!(fs::read(output).unwrap(), b"recipient profile");
    }

    #[test]
    fn parser_fuzz_smoke_totality() {
        let mut samples = BTreeMap::new();
        samples.insert(0usize, vec![]);
        samples.insert(1, b"AEGCRYPT".to_vec());
        samples.insert(2, vec![0xff; 4096]);
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        for index in 0..64 {
            let mut bytes = vec![0u8; (index * 37 + 1).min(4096)];
            let mut state = seed.wrapping_add(index as u64);
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            samples.insert(index + 3, bytes);
        }
        for (_, bytes) in samples {
            let _ = Header::parse(&bytes);
            if bytes.len() >= RECORD_HEADER_LEN {
                let _ = RecordHeader::parse(bytes[..RECORD_HEADER_LEN].try_into().unwrap());
            }
            let _ = Manifest::parse(&bytes);
        }
    }

    #[test]
    fn refuses_existing_outputs_and_unsafe_names() {
        let directory = TestDir::new();
        let input = directory.path().join("CON");
        fs::write(&input, b"data").unwrap();
        let output = directory.path().join("output.agc");
        let options = FileOptions::default();
        assert_eq!(
            encrypt_file_with_password(&input, &output, b"pw", &options)
                .err()
                .map(|error| error.to_string()),
            Some(FileError::UnsafePath.to_string())
        );
        let safe = directory.path().join("safe");
        fs::write(&safe, b"data").unwrap();
        fs::write(&output, b"existing").unwrap();
        assert!(matches!(
            encrypt_file_with_password(&safe, &output, b"pw", &options),
            Err(FileError::OutputExists)
        ));
        assert_eq!(fs::read(output).unwrap(), b"existing");
        assert!(validate_relative_path("sub//file.txt").is_err());
        assert!(validate_relative_path("CONIN$/file.txt").is_err());
    }
}
