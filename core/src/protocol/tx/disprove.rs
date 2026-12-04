//! Disprove transaction.
//!
//! The watchtower spends Assert's disprove connector through leaf `Disprove(i)`
//! with the key preimage of hidden instance `i`, which it gets only when the
//! operator's proof is invalid. It is not presigned. All `Disprove(i)` share one
//! txid; only the witness differs.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::assert_tx::{AssertLeaf, AssertOutput};
use crate::protocol::tx::common::{non_ephemeral_anchor_output_utxo, tx_size_padding_output_utxo};
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::TapSighashType;
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisproveInput {
    DisproveConnector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisproveOutput {
    Anchor,
    Padding,
}

pub(crate) fn spec() -> TxSpec<DisproveInput, DisproveOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![DisproveInput::DisproveConnector],
        vec![DisproveOutput::Anchor, DisproveOutput::Padding],
    )
}

impl DisproveInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        let Self::DisproveConnector = self;
        let TransactionType::Disprove(hidden_idx) = tx_type else {
            panic!("Disprove input resolved for unexpected tx type {tx_type:?}");
        };
        InputSpec::parent(
            TransactionType::Assert,
            AssertOutput::DisproveConnector,
            DEFAULT_SEQUENCE,
        )
        .leaf(AssertLeaf::Disprove(*hidden_idx), TapSighashType::Default)
    }
}

impl From<DisproveInput> for Input {
    fn from(value: DisproveInput) -> Self {
        Input::Disprove(value)
    }
}

impl DisproveOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        _datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        match self {
            Self::Anchor => Ok(non_ephemeral_anchor_output_utxo()),
            Self::Padding => Ok(tx_size_padding_output_utxo()),
        }
    }
}

impl From<DisproveOutput> for Output {
    fn from(value: DisproveOutput) -> Self {
        Output::Disprove(value)
    }
}
