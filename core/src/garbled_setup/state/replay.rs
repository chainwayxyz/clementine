//! Replay hash helpers for source-bound setup messages.

use sha2::{Digest as ShaDigest, Sha256};

use crate::garbled_setup::protocol::Digest;

pub(crate) const MESSAGE_DOMAIN: &[u8] = b"garbled-setup/message/v1";

/// `sha256(payload_bytes)` over the received bytes, used for idempotent replay/conflict checks.
pub(crate) fn payload_hash(payload_bytes: &[u8]) -> Digest {
    Sha256::digest(payload_bytes).into()
}

/// Source-bound peer-message hash signed by setup participants.
pub(crate) fn message_hash(source_outpoint_bytes: &[u8], payload_bytes: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(MESSAGE_DOMAIN);
    hasher.update(source_outpoint_bytes);
    hasher.update(payload_bytes);
    hasher.finalize().into()
}
