//! Slash transaction.
//!
//! This transaction burns the round collateral together with the round's freeze. There is one for
//! each output that holds the collateral during a round, so a watchtower can slash wherever the
//! collateral is instead of waiting for the operator to reach ReadyToReimburse.
//!
//! The ReadyToReimburse one opens `ready_to_reimburse_slash_timelock` after FreezeRound, which is
//! short enough to slash before the next Round reimburses the challenged kickoff. The Round and
//! EndRound ones open after `round_slash_timelock`, because an operator with a live freeze keeps
//! its collateral there until it settles the challenge.
//!
//! By design, the operator can retrieve its collateral before this tx confirms. Without the
//! collateral, the operator cannot create new rounds, so it cannot send new kickoffs.

use crate::constants::V3;
use crate::protocol::ids::{CollateralOutpoint, Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::non_ephemeral_anchor_output_utxo;
use crate::protocol::tx::end_round::EndRoundOutput;
use crate::protocol::tx::freeze_round::{FreezeRoundLeaf, FreezeRoundOutput};
use crate::protocol::tx::ready_to_reimburse::ReadyToReimburseOutput;
use crate::protocol::tx::round::RoundOutput;
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Sequence, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlashInput {
    Collateral,
    Freeze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlashOutput {
    Anchor,
}

pub(crate) fn spec() -> TxSpec<SlashInput, SlashOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![SlashInput::Collateral, SlashInput::Freeze],
        vec![SlashOutput::Anchor],
    )
}

impl SlashInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let (round, collateral) = match tx_type {
            TransactionType::Slash(round, collateral) => (*round, *collateral),
            _ => unreachable!("slash::SlashInput used with wrong tx_type"),
        };

        match self {
            Self::Collateral => {
                let (parent, output): (TransactionType, Output) = match collateral {
                    CollateralOutpoint::Round => (
                        TransactionType::Round(round),
                        RoundOutput::RemainingCollateral.into(),
                    ),
                    CollateralOutpoint::EndRound => (
                        TransactionType::EndRound(round),
                        EndRoundOutput::Collateral.into(),
                    ),
                    CollateralOutpoint::ReadyToReimburse => (
                        TransactionType::ReadyToReimburse(round),
                        ReadyToReimburseOutput::Collateral.into(),
                    ),
                };
                InputSpec::parent(parent, output, DEFAULT_SEQUENCE)
                    .key_path(TapSighashType::Default)
            }
            Self::Freeze => {
                let params = datasources.params();
                let timelock = match collateral {
                    CollateralOutpoint::Round | CollateralOutpoint::EndRound => {
                        params.round_slash_timelock
                    }
                    CollateralOutpoint::ReadyToReimburse => {
                        params.ready_to_reimburse_slash_timelock
                    }
                };
                InputSpec::parent(
                    TransactionType::FreezeRound(round),
                    FreezeRoundOutput::Freeze,
                    Sequence::from_height(timelock),
                )
                .leaf(FreezeRoundLeaf::OperatorWatchtower, TapSighashType::Default)
            }
        }
    }
}

impl From<SlashInput> for Input {
    fn from(value: SlashInput) -> Self {
        Input::Slash(value)
    }
}

impl SlashOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        _datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        match self {
            Self::Anchor => Ok(non_ephemeral_anchor_output_utxo()),
        }
    }
}

impl From<SlashOutput> for Output {
    fn from(value: SlashOutput) -> Self {
        Output::Slash(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ids::RoundIdx;
    use crate::protocol::spec::InputSource;
    use crate::protocol::tx::common::test_round_build_context;

    #[test]
    fn only_ready_to_reimburse_slash_uses_the_short_timelock() {
        let ctx = test_round_build_context();
        let params = ctx.params();
        let round = RoundIdx::new(1);
        for (collateral, parent, timelock) in [
            (
                CollateralOutpoint::Round,
                TransactionType::Round(round),
                params.round_slash_timelock,
            ),
            (
                CollateralOutpoint::EndRound,
                TransactionType::EndRound(round),
                params.round_slash_timelock,
            ),
            (
                CollateralOutpoint::ReadyToReimburse,
                TransactionType::ReadyToReimburse(round),
                params.ready_to_reimburse_slash_timelock,
            ),
        ] {
            let slash = TransactionType::Slash(round, collateral);
            let InputSource::ParentOutput { tx_type, .. } =
                SlashInput::Collateral.resolve(&slash, &ctx).source
            else {
                panic!("slash collateral should be a parent output");
            };
            assert_eq!(tx_type, parent);
            let freeze = SlashInput::Freeze.resolve(&slash, &ctx);
            assert_eq!(freeze.sequence, Sequence::from_height(timelock));
        }
    }
}
