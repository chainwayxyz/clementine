//! # Clementine Errors
//!
//! This crate defines globally shared error types, the main error wrapper ([`BridgeError`]),
//! and extension traits for error/result conversion.
//!
//! ## Error Hierarchy
//!
//! The crate provides a two-level error hierarchy:
//!
//! 1. **Domain-specific errors** - Errors for specific subsystems (e.g., [`BitcoinRPCError`],
//!    [`SendTxError`]). These can wrap `eyre::Report` to capture arbitrary errors.
//!
//! 2. **[`BridgeError`]** - The main error wrapper that:
//!    - Wraps domain-specific errors with additional context
//!    - Wraps external crate errors directly
//!    - Provides shared error variants used across the codebase
//!    - Converts to [`tonic::Status`] for gRPC responses
//!
//! ## Design Principles
//!
//! 1. Domain-specific errors define their own error types when they need shared error messages.
//! 2. [`BridgeError`] wraps domain errors and attaches extra context (e.g., which subsystem caused the error).
//! 3. External crate errors are always wrapped by [`BridgeError`], never by domain-specific errors.
//! 4. Extension traits ([`ErrorExt`], [`ResultExt`]) convert errors into `eyre::Report` via [`BridgeError`].
//! 5. [`BridgeError`] converts to a [`tonic::Status`] with the code from [`BridgeError::grpc_code`].
//!    Errors without a typed variant are `Internal` unless they are a [`BridgeError::RPCStatus`].
//! 6. Use `eyre::Context::wrap_err` to add context without hindering error matching.
//!
//! ## Usage
//!
//! ```rust,ignore
//! use clementine_errors::{BridgeError, ErrorExt, ResultExt};
//!
//! // External crate function
//! fn external_crate() -> Result<(), hex::FromHexError> {
//!     Err(hex::FromHexError::InvalidStringLength)
//! }
//!
//! // Internal function
//! fn internal_function() -> Result<(), BridgeError> {
//!     Err(eyre::eyre!("I just failed").into())
//! }
//!
//! // Convert external errors to eyre::Report via BridgeError
//! fn example() -> Result<(), eyre::Report> {
//!     external_crate().map_to_eyre()?;
//!     internal_function().map_to_eyre()?;
//!     Ok(())
//! }
//! ```

use bitcoin::{Amount, BlockHash, OutPoint, Txid, XOnlyPublicKey};
use clementine_primitives::{KickoffConnector, TransactionType};
use core::fmt::Debug;
use hex::FromHexError;
use thiserror::Error;
use tonic::{Code, Status};

// ============================================================================
// Module-level errors
// ============================================================================

/// Errors that can occur during Bitcoin RPC operations.
#[derive(Debug, Error)]
pub enum BitcoinRPCError {
    #[error("Transaction is already in block: {0}")]
    TransactionAlreadyInBlock(BlockHash),
    #[error("Transaction is not confirmed")]
    TransactionNotConfirmed,

    #[error(transparent)]
    Other(#[from] eyre::Report),
}

/// Errors from the header chain prover.
#[derive(Debug, Error)]
pub enum HeaderChainProverError {
    #[error("Error while de/serializing object")]
    ProverDeSerializationError,
    #[error("Unsupported network")]
    UnsupportedNetwork,

    #[error(transparent)]
    Other(#[from] eyre::Report),
}

/// Transaction sending errors.
#[derive(Debug, Error)]
pub enum SendTxError {
    #[error("Insufficient fee payer amount")]
    InsufficientFeePayerAmount,

    #[error("Transaction input value overflow")]
    TransactionInputValueOverflow,

    #[error("Transaction output value overflow")]
    TransactionOutputValueOverflow,

    #[error("Transaction outputs exceed inputs: inputs={inputs}, outputs={outputs}")]
    TransactionOutputsExceedInputs { inputs: Amount, outputs: Amount },

    /// `submitpackage` rejected a transaction of the package, with Bitcoin Core's reason.
    #[error("submitpackage rejected a transaction: {0}")]
    PackageRejected(String),

    #[error(transparent)]
    Other(#[from] eyre::Report),
}

/// State machine errors.
#[derive(Debug, Error)]
pub enum StateMachineError {
    #[error("State machine received event that it doesn't know how to handle: {0}")]
    UnhandledEvent(String),

    #[error(transparent)]
    Other(#[from] eyre::Report),
}

// ============================================================================
// Transaction Error
// ============================================================================

/// Errors that can occur during transaction construction.
#[derive(Debug, Error)]
pub enum TxError {
    #[error("Could not find output of transaction")]
    TxOutputNotFound,
    #[error("Attempted to set witness when it's already set")]
    WitnessAlreadySet,
    #[error("Insufficient Context data for the requested TxHandler")]
    InsufficientContext,
    #[error("public key of Checksig in script is not owned by Actor")]
    NotOwnedScriptPath,
    #[error("Couldn't find needed txhandler during creation for tx: {:?}", _0)]
    TxHandlerNotFound(TransactionType),
    #[error("Transaction input is missing spend info")]
    MissingSpendInfo,
    #[error("Burn-unused kickoff connectors transaction requires at least one connector")]
    EmptyBurnUnusedKickoffConnectors,
    #[error("Duplicate burn-unused kickoff connector {0:?}")]
    DuplicateBurnUnusedKickoffConnector(KickoffConnector),
    #[error(
        "Burn-unused kickoff connector {connector:?} index {index} is out of range for {connector_count} connectors"
    )]
    BurnUnusedKickoffConnectorIndexOutOfRange {
        connector: KickoffConnector,
        index: usize,
        connector_count: usize,
    },
    #[error("Extended-round generator and extended kickoff connectors cannot be burned together")]
    ConflictingBurnUnusedKickoffConnectors,
    #[error("Invalid multisig: threshold {threshold} with {pubkey_count} pubkeys, expected 1 <= threshold <= pubkey count")]
    InvalidMultisig { pubkey_count: usize, threshold: u32 },
    #[error(transparent)]
    KickoffOperatorMismatch(#[from] Box<KickoffOperatorMismatch>),

    #[error(transparent)]
    Other(#[from] eyre::Report),
}

#[derive(Debug, Error)]
#[error(
    "Kickoff operator mismatch: shared context operator {expected}, kickoff data operator {actual}"
)]
pub struct KickoffOperatorMismatch {
    pub expected: XOnlyPublicKey,
    pub actual: XOnlyPublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WitnessError {
    #[error("invalid preimage length: expected {expected} bytes, got {actual}")]
    InvalidPreimageLength { expected: usize, actual: usize },
    #[error("preimage hash does not match script hash160")]
    InvalidPreimageHash,
    #[error("message: {0}")]
    Message(String),
}

// ============================================================================
// Bridge Error - Main crate-level error wrapper
// ============================================================================

/// Errors returned by the bridge.
///
/// This is the crate-level error wrapper that wraps errors from modules and
/// attaches extra context (e.g., which module caused the error).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BridgeError {
    #[error("Witness error: {0}")]
    Witness(#[from] WitnessError),
    #[error("Header chain prover returned an error: {0}")]
    Prover(#[from] HeaderChainProverError),
    #[error("Failed to build transactions: {0}")]
    Transaction(#[from] TxError),
    #[error("Failed to send transactions: {0}")]
    SendTx(#[from] SendTxError),
    #[error("Bitcoin RPC error: {0}")]
    BitcoinRPC(#[from] BitcoinRPCError),
    #[error("State machine error: {0}")]
    StateMachine(#[from] StateMachineError),

    // Shared error messages
    #[error("Unsupported network")]
    UnsupportedNetwork,
    #[error("Invalid configuration: {0}")]
    ConfigError(String),
    #[error("Missing environment variable {1}: {0}")]
    EnvVarNotSet(std::env::VarError, &'static str),
    #[error("Environment variable {0} is malformed: {1}")]
    EnvVarMalformed(&'static str, String),

    #[error("Failed to convert between integer types")]
    IntConversionError,
    #[error("Failed to encode/decode data using borsh")]
    BorshError,
    #[error("Signer with public key {0} was not found among the signer clients")]
    SignerNotFound(XOnlyPublicKey),
    #[error("Deposit not found in DB: {0:?}")]
    DepositNotFound(OutPoint),
    #[error("Deposit is invalid due to {0}")]
    InvalidDeposit(String),
    #[error("Deposit data mismatch. Data already stored in DB doesn't match the new data for deposit {0:?}")]
    DepositDataMismatch(OutPoint),
    #[error(
        "Missing deposit signatures for move transaction {move_txid} and operator {operator_xonly_pk}"
    )]
    MissingDepositSignatures {
        move_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
    },
    #[error("Invalid operator index")]
    InvalidOperatorIndex,
    #[error("Invalid protocol paramset")]
    InvalidProtocolParamset,
    #[error("Deposit already signed and move txid {0} is in chain")]
    DepositAlreadySigned(Txid),
    #[error("Invalid withdrawal ECDSA verification signature")]
    InvalidECDSAVerificationSignature,
    #[error("Withdrawal ECDSA verification signature missing")]
    ECDSAVerificationSignatureMissing,
    #[error("Clementine versions or configs are not compatible: {0}")]
    ClementineNotCompatible(String),

    // External crate error wrappers
    #[error("Failed to call database: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Failed to convert hex string: {0}")]
    FromHexError(#[from] FromHexError),
    #[error("Failed to convert to hash from slice: {0}")]
    FromSliceError(#[from] bitcoin::hashes::FromSliceError),
    #[error("Error while calling EVM contract: {0}")]
    AlloyContract(#[from] alloy::contract::Error),
    #[error("Error while calling EVM RPC function: {0}")]
    AlloyRpc(#[from] alloy::transports::RpcError<alloy::transports::TransportErrorKind>),
    #[error("Error while encoding/decoding EVM type: {0}")]
    AlloySolTypes(#[from] alloy::sol_types::Error),
    #[error(transparent)]
    RPCStatus(#[from] Box<Status>),

    #[error("Arithmetic overflow occurred: {0}")]
    ArithmeticOverflow(&'static str),
    #[error("Insufficient funds: {0}")]
    InsufficientFunds(&'static str),

    // Base wrapper for eyre
    #[error(transparent)]
    Eyre(#[from] eyre::Report),
}

// ============================================================================
// Conversions
// ============================================================================

impl BridgeError {
    /// Returns the gRPC code for this error.
    ///
    /// [`BridgeError::RPCStatus`] keeps the code of its [`Status`], also when an
    /// [`eyre::Report`] wraps it. A [`Status`] that goes into an [`eyre::Report`] without
    /// becoming a [`BridgeError`] first (for example a peer's error with `wrap_err`) is
    /// `Internal`. Typed errors that the request causes get a client code, and all other
    /// errors are `Internal`.
    pub fn grpc_code(&self) -> Code {
        match self {
            BridgeError::RPCStatus(status) => status.code(),
            BridgeError::Eyre(report) => report
                .downcast_ref::<BridgeError>()
                .map_or(Code::Internal, BridgeError::grpc_code),
            BridgeError::InvalidDeposit(_) => Code::InvalidArgument,
            BridgeError::DepositDataMismatch(_) => Code::AlreadyExists,
            BridgeError::MissingDepositSignatures { .. } => Code::FailedPrecondition,
            BridgeError::BitcoinRPC(BitcoinRPCError::TransactionNotConfirmed) => Code::Unavailable,
            BridgeError::ECDSAVerificationSignatureMissing
            | BridgeError::InvalidECDSAVerificationSignature => Code::Unauthenticated,
            _ => Code::Internal,
        }
    }
}

impl From<Status> for BridgeError {
    fn from(status: Status) -> Self {
        BridgeError::RPCStatus(Box::new(status))
    }
}

impl From<BridgeError> for tonic::Status {
    fn from(val: BridgeError) -> Self {
        if let BridgeError::RPCStatus(status) = val {
            return *status;
        }
        let code = val.grpc_code();
        let err = format!("{val:#}");
        // delete escape characters
        let flattened = err
            .replace("\\n", " ") // remove escaped newlines
            .replace("\n", " ") // remove real newlines
            .replace("\"", "") // delete quotes
            .replace("\\", ""); // remove any remaining backslashes
        let whitespace_removed = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
        tonic::Status::new(code, whitespace_removed)
    }
}

// ============================================================================
// Extension traits
// ============================================================================

/// Extension trait for errors to easily convert them to eyre::Report and
/// tonic::Status through BridgeError.
pub trait ErrorExt: Sized {
    /// Converts the error into an eyre::Report, first wrapping in
    /// BridgeError if necessary. It does not rewrap in eyre::Report if
    /// the given error is already an eyre::Report.
    fn into_eyre(self) -> eyre::Report;
    /// Converts the error into a [`tonic::Status`] with the code from [`BridgeError::grpc_code`]
    /// and the error's full chain as one line.
    fn into_status(self) -> tonic::Status;
}

/// Extension trait for results to easily convert them to eyre::Report and
/// tonic::Status through BridgeError.
pub trait ResultExt: Sized {
    type Output;

    fn map_to_eyre(self) -> Result<Self::Output, eyre::Report>;
    fn map_to_status(self) -> Result<Self::Output, tonic::Status>;
}

impl<T: Into<BridgeError>> ErrorExt for T {
    fn into_eyre(self) -> eyre::Report {
        match self.into() {
            BridgeError::Eyre(report) => report,
            other => eyre::eyre!(other),
        }
    }
    fn into_status(self) -> tonic::Status {
        self.into().into()
    }
}

impl<U: Sized, T: Into<BridgeError>> ResultExt for Result<U, T> {
    type Output = U;

    fn map_to_eyre(self) -> Result<Self::Output, eyre::Report> {
        self.map_err(ErrorExt::into_eyre)
    }

    fn map_to_status(self) -> Result<Self::Output, tonic::Status> {
        self.map_err(ErrorExt::into_status)
    }
}

#[cfg(test)]
mod tests {
    use eyre::Context;

    use super::*;

    #[test]
    fn test_downcast() {
        assert_eq!(
            BridgeError::IntConversionError
                .into_eyre()
                .wrap_err("Some other error")
                .into_eyre()
                .wrap_err("some other")
                .downcast_ref::<BridgeError>()
                .expect("should downcast")
                .to_string(),
            BridgeError::IntConversionError.to_string()
        );
    }

    #[test]
    fn test_status_shows_all_errors_in_chain() {
        let err: BridgeError = Err::<(), BridgeError>(BridgeError::BitcoinRPC(
            BitcoinRPCError::TransactionNotConfirmed,
        ))
        .wrap_err(tonic::Status::deadline_exceeded("Error A"))
        .wrap_err("Error B")
        .expect_err("should be error")
        .into();

        let status: Status = err.into();
        assert!(status.message().contains("Error A"));
        assert!(status.message().contains("Error B"));
        assert!(status.message().contains("Bitcoin"));
    }

    #[test]
    fn test_status_code_follows_error() {
        let wrapped: BridgeError = Err::<(), BridgeError>(Status::not_found("missing").into())
            .wrap_err("context")
            .expect_err("should be error")
            .into();
        assert_eq!(Status::from(wrapped).code(), Code::NotFound);

        let deposit: BridgeError = BridgeError::InvalidDeposit("bad amount".to_string())
            .into_eyre()
            .wrap_err("context")
            .into();
        assert_eq!(Status::from(deposit).code(), Code::InvalidArgument);

        // The aggregator resends signature bundles only on this code from FinalizeDeposit.
        let missing = BridgeError::MissingDepositSignatures {
            move_txid: bitcoin::hashes::Hash::all_zeros(),
            operator_xonly_pk: XOnlyPublicKey::from_slice(
                &bitcoin::secp256k1::constants::GENERATOR_X,
            )
            .expect("generator x is a valid key"),
        };
        assert_eq!(Status::from(missing).code(), Code::FailedPrecondition);

        assert_eq!(
            Status::from(BridgeError::IntConversionError).code(),
            Code::Internal
        );
    }

    #[test]
    fn test_tx_error_conversion() {
        let tx_err = TxError::TxOutputNotFound;
        let bridge_err: BridgeError = tx_err.into();
        assert!(matches!(bridge_err, BridgeError::Transaction(_)));
    }
}
