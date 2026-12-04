//! BurnChallenge transaction.
//!
//! The operator burns a round's freeze with one BurnConnectors connector, with no wait. Each
//! garbled setup's watchtower presigns its freeze input for a few connectors of every round, so
//! the operator can burn every freeze of a round once BurnConnectors exists.
//!
//! Manual only: the operator's `InternalCreateSignedTxs` returns these for a round, and the
//! operator picks a different connector for each live freeze.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::burn_connectors::BurnConnectorsOutput;
use crate::protocol::tx::common::{non_ephemeral_anchor_output_utxo, tx_size_padding_output_utxo};
use crate::protocol::tx::freeze_round::{FreezeRoundLeaf, FreezeRoundOutput};
use crate::protocol::{UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::TapSighashType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BurnChallengeInput {
    Connector,
    Freeze,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BurnChallengeOutput {
    Anchor,
    Padding,
}

pub(crate) fn spec() -> TxSpec<BurnChallengeInput, BurnChallengeOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![BurnChallengeInput::Connector, BurnChallengeInput::Freeze],
        vec![BurnChallengeOutput::Anchor, BurnChallengeOutput::Padding],
    )
}

impl BurnChallengeInput {
    pub(crate) fn resolve(self, tx_type: &TransactionType) -> InputSpec {
        let TransactionType::BurnChallenge(round, connector) = tx_type else {
            unreachable!("BurnChallengeInput used with wrong tx_type: {tx_type:?}");
        };
        match self {
            Self::Connector => InputSpec::parent(
                TransactionType::BurnConnectors(*round),
                BurnConnectorsOutput::Connector(*connector),
                DEFAULT_SEQUENCE,
            )
            .key_path(TapSighashType::Default),
            Self::Freeze => InputSpec::parent(
                TransactionType::FreezeRound(*round),
                FreezeRoundOutput::Freeze,
                DEFAULT_SEQUENCE,
            )
            .leaf(FreezeRoundLeaf::OperatorWatchtower, TapSighashType::Default),
        }
    }
}

impl From<BurnChallengeInput> for Input {
    fn from(value: BurnChallengeInput) -> Self {
        Input::BurnChallenge(value)
    }
}

impl BurnChallengeOutput {
    pub(crate) fn materialize(self) -> UnspentTxOut {
        match self {
            Self::Anchor => non_ephemeral_anchor_output_utxo(),
            Self::Padding => tx_size_padding_output_utxo(),
        }
    }
}

impl From<BurnChallengeOutput> for Output {
    fn from(value: BurnChallengeOutput) -> Self {
        Output::BurnChallenge(value)
    }
}
