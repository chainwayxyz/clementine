//! # Clementine Config
//!
//! Configuration types for the clementine bridge.
//!
//! This crate contains protocol parameters and configuration structures
//! that are shared across clementine crates.

pub mod connection;
pub mod env;
pub mod finality;
pub mod grpc;
pub mod protocol;
pub mod telemetry;
pub mod tx_sender;

pub use connection::{BitcoinRpcConfig, MempoolConfig, PostgresConfig};
pub use finality::FinalityDepth;
pub use grpc::{GrpcLimits, MIN_GRPC_MESSAGE_SIZE};
pub use protocol::{
    GarblingParams, ProtocolParamset, BLOCKS_PER_DAY, BLOCKS_PER_HALF_DAY, BLOCKS_PER_HOUR,
    BRIDGE_VERSION, CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN, DEVNET_PARAMSET, MAINNET_PARAMSET,
    NON_EPHEMERAL_ANCHOR_AMOUNT, PRODUCTION_GARBLING, REGTEST_GARBLING, REGTEST_PARAMSET,
    TESTNET4_PARAMSET, VSSS_BLOCK_SIZE,
};
pub use telemetry::TelemetryConfig;
pub use tx_sender::TxSenderLimits;
