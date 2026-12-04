//! ChallengeTimeout transaction.
//!
//! Operator timeout path if PostChallenge is not posted after a round's FreezeRound. PostChallenge
//! spends the operator connector too, so a posted claim closes this path.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::circuit_generated::{CircuitGeneratedLeaf, CircuitGeneratedOutput};
use crate::protocol::tx::common::{non_ephemeral_anchor_output_utxo, tx_size_padding_output_utxo};
use crate::protocol::tx::freeze_round::{FreezeRoundLeaf, FreezeRoundOutput};
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Sequence, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeTimeoutInput {
    OperatorConnector,
    Freeze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeTimeoutOutput {
    Anchor,
    Padding,
}

pub(crate) fn spec() -> TxSpec<ChallengeTimeoutInput, ChallengeTimeoutOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![
            ChallengeTimeoutInput::OperatorConnector,
            ChallengeTimeoutInput::Freeze,
        ],
        vec![
            ChallengeTimeoutOutput::Anchor,
            ChallengeTimeoutOutput::Padding,
        ],
    )
}

impl ChallengeTimeoutInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let round = tx_type
            .round_idx()
            .expect("ChallengeTimeoutInput used with wrong tx_type");
        match self {
            Self::OperatorConnector => InputSpec::parent(
                TransactionType::CircuitGenerated,
                CircuitGeneratedOutput::OperatorConnector,
                DEFAULT_SEQUENCE,
            )
            .leaf(
                CircuitGeneratedLeaf::OperatorWatchtowerConnector,
                TapSighashType::Default,
            ),
            Self::Freeze => InputSpec::parent(
                TransactionType::FreezeRound(round),
                FreezeRoundOutput::Freeze,
                Sequence::from_height(datasources.params().challenge_timeout_timelock),
            )
            .leaf(FreezeRoundLeaf::OperatorWatchtower, TapSighashType::Default),
        }
    }
}

impl From<ChallengeTimeoutInput> for Input {
    fn from(value: ChallengeTimeoutInput) -> Self {
        Input::ChallengeTimeout(value)
    }
}

impl ChallengeTimeoutOutput {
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

impl From<ChallengeTimeoutOutput> for Output {
    fn from(value: ChallengeTimeoutOutput) -> Self {
        Output::ChallengeTimeout(value)
    }
}
