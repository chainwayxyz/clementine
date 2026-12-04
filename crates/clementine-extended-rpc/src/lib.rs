//! Extended Bitcoin RPC client with retry logic.
//!
//! This crate provides [`ExtendedBitcoinRpc`], a wrapper around the Bitcoin RPC client
//! that includes retry logic for transient errors and utility methods for common operations.

mod client;
mod mempool_space;
mod retry;
#[cfg(feature = "test-utils")]
mod test_utils;

pub use clementine_errors::BitcoinRPCError;
pub use client::{
    is_already_known_error, is_expected_cpfp_resubmit_error, is_not_found_error,
    package_is_held_by_core, rpc_error_method, ActiveBlockInfo, ConfirmedSpend, ExtendedBitcoinRpc,
    RetryConfig, Spender, SpenderRef,
};
#[cfg(feature = "test-utils")]
pub use test_utils::{start_regtest_node, RegtestNode, RegtestNodeConfig};
