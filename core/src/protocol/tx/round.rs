//! Round transaction family.
//!
//! Round transactions control the long-lived collateral chain of the protocol.
//! A round creates the next collateral output, kickoff outputs for the current
//! round, reimbursement connectors, and an anchor.

use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, RoundIdx, TransactionType};
use crate::protocol::spec::{ExternalInput, InputSpec, TxSpec};
use crate::protocol::{
    anchor_output, BuildContextView, SpendableTxIn, TxCache, TxCacheExt, UnspentTxOut,
};
use bitcoin::{Amount, TapSighashType, TxOut};
use clementine_errors::BridgeError;
use std::sync::Arc;
use tx_builder::output::create_taproot_address;

use super::ready_to_reimburse::ReadyToReimburseOutput;

pub(crate) fn external_collateral_input(
    datasources: &mut impl BuildContextView,
) -> Result<SpendableTxIn, BridgeError> {
    let operator_data = datasources.operator()?;
    let paramset = datasources.params();
    let (op_address, op_spend) =
        create_taproot_address(&[], Some(operator_data.xonly_pk()), paramset.network);
    Ok(SpendableTxIn::new(
        operator_data.collateral_funding_outpoint(),
        TxOut {
            value: paramset.collateral_funding_amount,
            script_pubkey: op_address.script_pubkey(),
        },
        vec![],
        Some(Arc::new(op_spend)),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoundInput {
    // Round 0: Collateral funding, Round > 0: ReadyToReimburse
    Collateral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoundOutput {
    RemainingCollateral,
    Kickoff(usize),
    Reimburse(usize),
    ExtendedRoundGenerator,
    Anchor,
}

pub(crate) fn spec(num_kickoffs: usize) -> TxSpec<RoundInput, RoundOutput> {
    let mut outputs = vec![RoundOutput::RemainingCollateral];
    for i in 0..num_kickoffs {
        outputs.push(RoundOutput::Kickoff(i));
    }
    for i in 0..num_kickoffs {
        outputs.push(RoundOutput::Reimburse(i));
    }
    outputs.push(RoundOutput::ExtendedRoundGenerator);
    outputs.push(RoundOutput::Anchor);

    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![RoundInput::Collateral],
        outputs,
    )
}

impl RoundInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let round = tx_type
            .round_idx()
            .expect("round::RoundInput used with wrong tx_type");

        match self {
            Self::Collateral => {
                if round.0 == 0 {
                    InputSpec::external(
                        ExternalInput::OperatorCollateral,
                        crate::protocol::DEFAULT_SEQUENCE,
                    )
                    .key_path(TapSighashType::Default)
                } else {
                    let prev_round = RoundIdx::new(round.0 - 1);
                    InputSpec::parent(
                        TransactionType::ReadyToReimburse(prev_round),
                        ReadyToReimburseOutput::Collateral,
                        bitcoin::Sequence::from_height(datasources.params().timelock_to_round),
                    )
                    .key_path(TapSighashType::Default)
                }
            }
        }
    }
}

impl From<RoundInput> for Input {
    fn from(value: RoundInput) -> Self {
        Input::Round(value)
    }
}

impl RoundOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let round = tx_type
            .round_idx()
            .expect("round::RoundOutput used with wrong tx_type");
        let paramset = datasources.params();
        let operator_data = datasources.operator()?;

        match self {
            Self::RemainingCollateral => {
                let input_amount = if round.0 == 0 {
                    paramset.collateral_funding_amount
                } else {
                    let prev_round = RoundIdx::new(round.0 - 1);
                    let prev_ready =
                        cache.get_required(TransactionType::ReadyToReimburse(prev_round))?;
                    let prevout =
                        prev_ready.get_spendable_output(ReadyToReimburseOutput::Collateral)?;
                    prevout.get_prevout().value
                };

                let regular_connector_count =
                    paramset.num_kickoffs_per_round.checked_mul(2).ok_or(
                        BridgeError::ArithmeticOverflow("regular connector count overflow"),
                    )?;
                let connector_count = regular_connector_count.checked_add(1).ok_or(
                    BridgeError::ArithmeticOverflow("total connector count overflow"),
                )?;
                let total_required = MIN_TAPROOT_AMOUNT
                    .checked_mul(connector_count as u64)
                    .ok_or(BridgeError::ArithmeticOverflow(
                        "total round output amount overflow",
                    ))?;
                let remaining_amount = input_amount.checked_sub(total_required).ok_or(
                    BridgeError::InsufficientFunds(
                        "Input amount insufficient for required outputs",
                    ),
                )?;

                Ok(operator_data.key_path_output(remaining_amount))
            }
            Self::Kickoff(_) | Self::Reimburse(_) | Self::ExtendedRoundGenerator => {
                Ok(operator_data.key_path_output(MIN_TAPROOT_AMOUNT))
            }
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
        }
    }
}

impl From<RoundOutput> for Output {
    fn from(value: RoundOutput) -> Self {
        Output::Round(value)
    }
}
