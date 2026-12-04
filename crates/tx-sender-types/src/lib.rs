//! Shared types for tx-sender JSON-RPC and related client helpers.

/// Maximum JSON-RPC request body size shared by the tx-sender server and client.
pub const MAX_JSONRPC_REQUEST_BODY_SIZE: u32 = 50 * 1024 * 1024;

#[cfg(feature = "citrea")]
pub mod citrea;
#[cfg(feature = "clementine")]
pub mod clementine;
pub mod tracking;

#[cfg(feature = "citrea")]
pub use citrea::CitreaTxRequest;

#[cfg(feature = "clementine")]
pub use clementine::{
    ActivatedWithTxid, FeePayingType, InsertTryToSendParams, RbfSigningInfo, RbfSigningSpendPath,
    TxMetadata,
};
pub use tracking::{
    ActivationBlocker, ActivationBlockerReason, ActivationState, BitcoinTxStatus, TrackRequest,
    TrackResponse, TrackStatus, TxStatus,
};
#[cfg(feature = "citrea")]
pub use tracking::{CommitRevealKind, CommitRevealStatus, RevealStatus};
