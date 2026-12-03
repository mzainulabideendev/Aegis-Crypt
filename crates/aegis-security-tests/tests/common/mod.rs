//! Shared deterministic helpers for the Phase 10 security tests.
//!
//! The pseudo-random generator is a fixed SplitMix64 stream. It is used to make
//! adversarial inputs reproducible and is not a cryptographic generator.

#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use aegis_core::FormatVersion;
use aegis_format::{Header, RecordHeader, RECORD_HEADER_LEN};
use aegis_message::{
    Handshake, Identity, IdentityPublicKey, PeerTrust, Session, SessionConfig, SessionLimits,
};
use aegis_primitives::context::{AeadContext, AeadPurpose};

/// Fixed test wall-clock value used by messaging tests.
pub const NOW: u64 = 1_700_000_000;

/// Small deterministic PRNG for reproducible non-cryptographic test input.
pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Returns `len` deterministic pseudo-random bytes.
pub fn pseudo_bytes(state: &mut u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(&splitmix64(state).to_le_bytes());
    }
    out.truncate(len);
    out
}

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Returns a process-unique temporary path.
pub fn unique_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "aegis-sec-{}-{}-{tag}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Temporary directory removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh directory.
    pub fn new(tag: &str) -> Self {
        let path = unique_path(tag);
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    /// Borrows the directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Builds a valid data-encryption context.
pub fn data_context(object_id: [u8; 16], metadata: &'static [u8]) -> AeadContext<'static> {
    AeadContext::new(
        FormatVersion::CURRENT,
        AeadPurpose::Data,
        object_id,
        metadata,
    )
    .expect("valid context")
}

fn config(identity: &Identity, peer: IdentityPublicKey, limits: SessionLimits) -> SessionConfig {
    SessionConfig::new(identity.clone(), PeerTrust::Pinned(peer))
        .with_limits(limits)
        .expect("valid session limits")
}

/// Drives a full XX handshake and returns both established sessions.
pub fn establish_with_limits(limits: SessionLimits) -> (Session, Session) {
    let initiator_id = Identity::generate().expect("initiator identity");
    let responder_id = Identity::generate().expect("responder identity");
    let mut initiator =
        Handshake::start_initiator(config(&initiator_id, responder_id.public(), limits))
            .expect("start initiator");
    let mut responder =
        Handshake::start_responder(config(&responder_id, initiator_id.public(), limits))
            .expect("start responder");

    let msg1 = initiator.write_message().expect("handshake message 1");
    responder.read_message(&msg1).expect("read message 1");
    let msg2 = responder.write_message().expect("handshake message 2");
    initiator.read_message(&msg2).expect("read message 2");
    let msg3 = initiator.write_message().expect("handshake message 3");
    responder.read_message(&msg3).expect("read message 3");

    (
        initiator.finish(NOW).expect("finish initiator"),
        responder.finish(NOW).expect("finish responder"),
    )
}

/// Drives a full handshake with default limits.
pub fn establish() -> (Session, Session) {
    establish_with_limits(SessionLimits::default())
}

/// Splits a complete v1 container into its header and record byte ranges.
///
/// Returns `(header_length, ranges)` where each range includes the 13-byte
/// clear record header and the authenticated ciphertext.
pub fn segment_file_records(bytes: &[u8]) -> (usize, Vec<(usize, usize)>) {
    let (_, header_len) = Header::parse(bytes).expect("valid container header");
    let mut offset = header_len;
    let mut records = Vec::new();
    while offset < bytes.len() {
        assert!(
            bytes.len() - offset >= RECORD_HEADER_LEN,
            "truncated record header at {offset}"
        );
        let encoded: [u8; RECORD_HEADER_LEN] = bytes[offset..offset + RECORD_HEADER_LEN]
            .try_into()
            .unwrap();
        let record = RecordHeader::parse(encoded).expect("valid record header");
        let end = offset + RECORD_HEADER_LEN + record.ciphertext_len as usize;
        assert!(end <= bytes.len(), "record runs past container end");
        records.push((offset, end));
        offset = end;
    }
    assert_eq!(offset, bytes.len(), "container has trailing bytes");
    (header_len, records)
}
