//! Ready-to-reimburse transaction.
//!
//! This transaction rolls the remaining round collateral forward so the next
//! round can be chained and reimbursement connectors can be generated.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::end_round::EndRoundOutput;
use crate::protocol::{anchor_output, BuildContextView, TxCache, TxCacheExt, UnspentTxOut};
use bitcoin::{Amount, Sequence, TapSighashType};
use clementine_errors::{BridgeError, TxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadyToReimburseInput {
    CollateralInEndRound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadyToReimburseOutput {
    Collateral,
    Anchor,
}

pub(crate) fn spec() -> TxSpec<ReadyToReimburseInput, ReadyToReimburseOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![ReadyToReimburseInput::CollateralInEndRound],
        vec![
            ReadyToReimburseOutput::Collateral,
            ReadyToReimburseOutput::Anchor,
        ],
    )
}

impl ReadyToReimburseInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        match self {
            Self::CollateralInEndRound => {
                let round = tx_type
                    .round_idx()
                    .expect("ready_to_reimburse::ReadyToReimburseInput used with wrong tx_type");
                InputSpec::parent(
                    TransactionType::EndRound(round),
                    EndRoundOutput::Collateral,
                    Sequence::from_height(datasources.params().timelock_to_ready_to_reimburse),
                )
                .key_path(TapSighashType::Default)
            }
        }
    }
}

impl From<ReadyToReimburseInput> for Input {
    fn from(value: ReadyToReimburseInput) -> Self {
        Input::ReadyToReimburse(value)
    }
}

impl ReadyToReimburseOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let round = tx_type.round_idx().ok_or(TxError::InsufficientContext)?;
        let parent = cache.get_required(TransactionType::EndRound(round))?;
        let prevout = parent.get_spendable_output(EndRoundOutput::Collateral)?;
        let prev_value = prevout.get_prevout().value;

        match self {
            Self::Collateral => Ok(datasources.operator()?.key_path_output(prev_value)),
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
        }
    }
}

impl From<ReadyToReimburseOutput> for Output {
    fn from(value: ReadyToReimburseOutput) -> Self {
        Output::ReadyToReimburse(value)
    }
}
