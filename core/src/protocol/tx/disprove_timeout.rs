//! DisproveTimeout transaction.
//!
//! Operator timeout path if Disprove is not posted: the operator's proof was
//! valid. It also spends the round's freeze, which unblocks the operator's
//! reimbursement. There is one for each round a FreezeRound can name.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::assert_tx::{AssertLeaf, AssertOutput};
use crate::protocol::tx::common::{non_ephemeral_anchor_output_utxo, tx_size_padding_output_utxo};
use crate::protocol::tx::freeze_round::{FreezeRoundLeaf, FreezeRoundOutput};
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Sequence, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisproveTimeoutInput {
    DisproveConnector,
    Freeze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisproveTimeoutOutput {
    Anchor,
    Padding,
}

pub(crate) fn spec() -> TxSpec<DisproveTimeoutInput, DisproveTimeoutOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![
            DisproveTimeoutInput::DisproveConnector,
            DisproveTimeoutInput::Freeze,
        ],
        vec![
            DisproveTimeoutOutput::Anchor,
            DisproveTimeoutOutput::Padding,
        ],
    )
}

impl DisproveTimeoutInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let round = tx_type
            .round_idx()
            .expect("DisproveTimeoutInput used with wrong tx_type");
        match self {
            DisproveTimeoutInput::DisproveConnector => InputSpec::parent(
                TransactionType::Assert,
                AssertOutput::DisproveConnector,
                Sequence::from_height(datasources.params().disprove_timeout_timelock),
            )
            .leaf(AssertLeaf::DisproveTimeout, TapSighashType::Default),
            DisproveTimeoutInput::Freeze => InputSpec::parent(
                TransactionType::FreezeRound(round),
                FreezeRoundOutput::Freeze,
                DEFAULT_SEQUENCE,
            )
            .leaf(FreezeRoundLeaf::OperatorWatchtower, TapSighashType::Default),
        }
    }
}

impl From<DisproveTimeoutInput> for Input {
    fn from(value: DisproveTimeoutInput) -> Self {
        Input::DisproveTimeout(value)
    }
}

impl DisproveTimeoutOutput {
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

impl From<DisproveTimeoutOutput> for Output {
    fn from(value: DisproveTimeoutOutput) -> Self {
        Output::DisproveTimeout(value)
    }
}
