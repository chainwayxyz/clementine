//! Reimburse transaction.
//!
//! This transaction reimburses the operator after it fronted a user payout and
//! no successful challenge or disprove blocked reimbursement.
//!
//! The kickoff input carries a relative timelock of `timelock_to_ready_to_reimburse + timelock_to_round`.
//! A kickoff sent before `EndRound` is already old enough once the next round exists. A later kickoff
//! cannot be reimbursed until that many blocks after it confirms.

use crate::constants::V3;
use crate::protocol::ids::{Input, KickoffSlot, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::{
    anchor_output_zero_sat, kickoff_id_from, non_ephemeral_anchor_output_utxo,
};
use crate::protocol::{BuildContextView, TxCache, TxCacheExt, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Sequence, TapSighashType, TxOut};
use clementine_errors::BridgeError;

use super::move_to_vault::MoveToVaultLeaf;
use super::{
    extended_round::ExtendedRoundOutput, kickoff::KickoffOutput, move_to_vault::MoveToVaultOutput,
    round::RoundOutput,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReimburseInput {
    DepositInMove,
    ReimburseInKickoff,
    ReimburseInRound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReimburseOutput {
    OperatorReimbursement,
    Anchor,
}

pub(crate) fn spec() -> TxSpec<ReimburseInput, ReimburseOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![
            ReimburseInput::DepositInMove,
            ReimburseInput::ReimburseInKickoff,
            ReimburseInput::ReimburseInRound,
        ],
        vec![
            ReimburseOutput::OperatorReimbursement,
            ReimburseOutput::Anchor,
        ],
    )
}

impl ReimburseInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let kickoff = kickoff_id_from(tx_type);
        let next_round = kickoff.round.next_round();
        match self {
            Self::DepositInMove => InputSpec::parent(
                TransactionType::MoveToVault,
                MoveToVaultOutput::DepositInMove,
                DEFAULT_SEQUENCE,
            )
            .leaf(MoveToVaultLeaf::SignerMultisigSpend, TapSighashType::None),
            Self::ReimburseInKickoff => InputSpec::parent(
                TransactionType::Kickoff(kickoff),
                KickoffOutput::Reimburse,
                Sequence::from_height(datasources.params().reimburse_kickoff_timelock()),
            )
            .key_path(TapSighashType::Default),
            Self::ReimburseInRound => match kickoff.slot {
                KickoffSlot::Regular(index) => InputSpec::parent(
                    TransactionType::Round(next_round),
                    RoundOutput::Reimburse(index),
                    DEFAULT_SEQUENCE,
                ),
                KickoffSlot::Extended(index) => InputSpec::parent(
                    TransactionType::ExtendedRound(next_round),
                    ExtendedRoundOutput::Reimburse(index),
                    DEFAULT_SEQUENCE,
                ),
            }
            .key_path(TapSighashType::Default),
        }
    }
}

impl From<ReimburseInput> for Input {
    fn from(value: ReimburseInput) -> Self {
        Input::Reimburse(value)
    }
}

impl ReimburseOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        match self {
            ReimburseOutput::OperatorReimbursement => {
                let move_to_vault = cache.get_required(TransactionType::MoveToVault)?;
                let deposit_in_move =
                    move_to_vault.get_spendable_output(MoveToVaultOutput::DepositInMove)?;
                Ok(UnspentTxOut::from_partial(TxOut {
                    value: deposit_in_move.get_prevout().value,
                    script_pubkey: datasources.operator_reimburse_script()?,
                }))
            }
            ReimburseOutput::Anchor => {
                if kickoff_id_from(tx_type).slot.is_extended() {
                    Ok(anchor_output_zero_sat())
                } else {
                    Ok(non_ephemeral_anchor_output_utxo())
                }
            }
        }
    }
}

impl From<ReimburseOutput> for Output {
    fn from(value: ReimburseOutput) -> Self {
        Output::Reimburse(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ids::{KickoffId, RoundIdx};
    use crate::protocol::spec::InputSource;
    use crate::protocol::tx::common::test_round_build_context;

    #[test]
    fn extended_reimbursement_uses_matching_extended_round_connector() {
        let kickoff = KickoffId::new(RoundIdx::new(2), KickoffSlot::Extended(3));
        let input = ReimburseInput::ReimburseInRound.resolve(
            &TransactionType::Reimburse(kickoff),
            &test_round_build_context(),
        );

        let InputSource::ParentOutput { tx_type, vout } = input.source else {
            panic!("extended reimbursement should use a parent output");
        };
        assert_eq!(tx_type, TransactionType::ExtendedRound(RoundIdx::new(3)));
        assert_eq!(vout, ExtendedRoundOutput::Reimburse(3).into());
        assert_eq!(input.sequence, DEFAULT_SEQUENCE);

        let anchor = ReimburseOutput::Anchor
            .materialize(
                &TransactionType::Reimburse(kickoff),
                &mut test_round_build_context(),
                &TxCache::new(),
            )
            .unwrap();
        assert_eq!(anchor.txout().value, bitcoin::Amount::ZERO);
    }

    #[test]
    fn kickoff_input_waits_out_the_round_that_follows_end_round() {
        let ctx = test_round_build_context();
        let kickoff = KickoffId::new(RoundIdx::new(1), KickoffSlot::Regular(0));
        let input =
            ReimburseInput::ReimburseInKickoff.resolve(&TransactionType::Reimburse(kickoff), &ctx);
        let blocks = ctx.params().timelock_to_ready_to_reimburse + ctx.params().timelock_to_round;

        assert_eq!(ctx.params().reimburse_kickoff_timelock(), blocks);
        assert_eq!(input.sequence, Sequence::from_height(blocks));
    }
}
