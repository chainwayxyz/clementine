//! AssertTimeout transaction.
//!
//! Watchtower timeout path if Assert is not posted.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::{non_ephemeral_anchor_output_utxo, tx_size_padding_output_utxo};
use crate::protocol::tx::post_challenge::{PostChallengeLeaf, PostChallengeOutput};
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut};
use bitcoin::{Sequence, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssertTimeoutInput {
    AssertConnector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssertTimeoutOutput {
    Anchor,
    Padding,
}

pub(crate) fn spec() -> TxSpec<AssertTimeoutInput, AssertTimeoutOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![AssertTimeoutInput::AssertConnector],
        vec![AssertTimeoutOutput::Anchor, AssertTimeoutOutput::Padding],
    )
}

impl AssertTimeoutInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let Self::AssertConnector = self;
        InputSpec::parent(
            TransactionType::PostChallenge,
            PostChallengeOutput::AssertConnector,
            Sequence::from_height(datasources.params().assert_timeout_timelock),
        )
        .leaf(PostChallengeLeaf::AssertTimeout, TapSighashType::Default)
    }
}

impl From<AssertTimeoutInput> for Input {
    fn from(value: AssertTimeoutInput) -> Self {
        Input::AssertTimeout(value)
    }
}

impl AssertTimeoutOutput {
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

impl From<AssertTimeoutOutput> for Output {
    fn from(value: AssertTimeoutOutput) -> Self {
        Output::AssertTimeout(value)
    }
}
