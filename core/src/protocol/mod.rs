//! # Clementine protocol transactions
//!
//! Every transaction of the bridge and how to build it. [`TxHandler`] wraps a Bitcoin transaction
//! with the scripts and spend information that signing needs. For the transactions themselves
//! see the [clementine whitepaper](https://citrea.xyz/clementine_whitepaper.pdf).
//!
//! - [`ids`]: transaction, input, output and leaf identifiers ([`TransactionType`]).
//! - [`tx`]: one module per protocol transaction.
//! - [`create`]: builds single transactions and named batches from a build context.
//! - `context`: the build contexts and the data they hold, such as [`OperatorBuildData`].
//! - [`deposit`]: deposit data and the deposit spend tree.
//! - [`sighash`]: the sighash streams that signers and operators sign during a deposit.
//! - [`round_chain`]: an operator's collateral chain and round connectors.
//! - [`winternitz`]: Winternitz commitment parsing.
//! - [`custom`]: tx-builder spec for local transactions outside the protocol.

#[cfg(not(test))]
mod context;
#[cfg(test)]
pub(crate) mod context;
pub mod create;
pub mod custom;
pub mod deposit;
pub mod ids;
pub mod round_chain;
pub mod sighash;
pub mod signed_kickoffs;
pub mod spec;
pub mod tx;
pub mod winternitz;

use crate::constants::NON_EPHEMERAL_ANCHOR_AMOUNT;
use crate::protocol::ids::{Input, Leaf, Output, TransactionType};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Builder;
use bitcoin::{Amount, TxOut};
use tx_builder::input::SpendableTxIn as RuntimeSpendableTxIn;
use tx_builder::output::UnspentTxOut as RuntimeUnspentTxOut;
pub use tx_builder::txhandler::SigningSighash;
use tx_builder::txhandler::{
    TxHandler as RuntimeTxHandler, TxHandlerBuilder as RuntimeTxHandlerBuilder,
};

pub use clementine_primitives::DEFAULT_SEQUENCE;
pub use context::{
    BuildContextView, ChallengePathBuildContext, ChallengePathBuildData,
    ChallengePathParticipantData, DepositBuildContext, GarblingSetupBuildContext,
    KickoffBuildContext, KickoffSharedContext, OperatorBuildData, PayoutBuildContext, PayoutData,
    ReplacementDepositBuildContext, ReplacementDepositBuildData, RoundBuildContext, TxCache,
    TxCacheExt, WithdrawalBuildContext, WithdrawalData,
};
pub use signed_kickoffs::{
    signed_extended_kickoff_indices, signed_kickoff_count, signed_kickoff_ids,
};
pub type SpendableTxIn = RuntimeSpendableTxIn<Leaf>;
pub type UnspentTxOut = RuntimeUnspentTxOut<Leaf>;
pub type TxHandler = RuntimeTxHandler<TransactionType, Input, Output, Leaf>;
pub type TxHandlerBuilder = RuntimeTxHandlerBuilder<TransactionType, Input, Output, Leaf>;
pub use create::{build_batch, build_batch_cached, build_tx, BatchName};

/// Creates a P2A (anchor) output for Child Pays For Parent (CPFP) fee bumping.
///
/// # Returns
///
/// A [`TxOut`] with a statically defined script and value, used as an anchor output in protocol transactions. The TxOut is spendable by anyone.
pub fn anchor_output(amount: Amount) -> TxOut {
    TxOut {
        value: amount,
        script_pubkey: clementine_utils::address::p2a_anchor_script(),
    }
}

/// A non-ephemeral anchor output. It is used in tx's that should have a non-ephemeral anchor.
/// Because ephemeral anchors force the tx to have 0 fee.
pub fn non_ephemeral_anchor_output() -> TxOut {
    TxOut {
        value: NON_EPHEMERAL_ANCHOR_AMOUNT,
        script_pubkey: clementine_utils::address::p2a_anchor_script(),
    }
}

/// Creates an OP_RETURN output with the given data slice.
///
/// # Arguments
///
/// * `slice` - The data to embed in the OP_RETURN output.
///
/// # Returns
///
/// A [`TxOut`] with an OP_RETURN script containing the provided data.
pub fn op_return_txout<S: AsRef<bitcoin::script::PushBytes>>(slice: S) -> TxOut {
    let script = Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(slice)
        .into_script();

    TxOut {
        value: Amount::from_sat(0),
        script_pubkey: script,
    }
}
