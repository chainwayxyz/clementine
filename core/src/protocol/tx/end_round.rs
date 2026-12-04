//! End-round transaction.
//!
//! This transaction ends the round. It moves the collateral toward ReadyToReimburse and creates
//! the generator that BurnConnectors spends to burn the round's freezes.

use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::{anchor_output, BuildContextView, TxCache, TxCacheExt, UnspentTxOut};
use bitcoin::{Amount, TapSighashType};
use clementine_errors::{BridgeError, TxError};

use super::round::RoundOutput;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndRoundInput {
    CollateralInRound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndRoundOutput {
    Collateral,
    BurnConnectorsGenerator,
    Anchor,
}

pub(crate) fn spec() -> TxSpec<EndRoundInput, EndRoundOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![EndRoundInput::CollateralInRound],
        vec![
            EndRoundOutput::Collateral,
            EndRoundOutput::BurnConnectorsGenerator,
            EndRoundOutput::Anchor,
        ],
    )
}

impl EndRoundInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        match self {
            Self::CollateralInRound => {
                let round = tx_type
                    .round_idx()
                    .expect("end_round::EndRoundInput used with wrong tx_type");
                InputSpec::parent(
                    TransactionType::Round(round),
                    RoundOutput::RemainingCollateral,
                    crate::protocol::DEFAULT_SEQUENCE,
                )
                .key_path(TapSighashType::Default)
            }
        }
    }
}

impl From<EndRoundInput> for Input {
    fn from(value: EndRoundInput) -> Self {
        Input::EndRound(value)
    }
}

impl EndRoundOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let round = tx_type.round_idx().ok_or(TxError::InsufficientContext)?;
        let parent = cache.get_required(TransactionType::Round(round))?;
        let prevout = parent.get_spendable_output(RoundOutput::RemainingCollateral)?;
        let prev_value = prevout.get_prevout().value;

        match self {
            Self::Collateral => Ok(datasources.operator()?.key_path_output(
                prev_value.checked_sub(MIN_TAPROOT_AMOUNT).ok_or(
                    BridgeError::InsufficientFunds(
                        "round collateral cannot fund the BurnConnectors generator",
                    ),
                )?,
            )),
            Self::BurnConnectorsGenerator => {
                Ok(datasources.operator()?.key_path_output(MIN_TAPROOT_AMOUNT))
            }
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
        }
    }
}

impl From<EndRoundOutput> for Output {
    fn from(value: EndRoundOutput) -> Self {
        Output::EndRound(value)
    }
}
