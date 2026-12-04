//! Assert transaction.
//!
//! This transaction spends PostChallenge's connector with one completed
//! watchtower adaptor pre-signature per proof row and the operator's signature.
//! The completed signatures reveal the labels of the operator's proof. It
//! creates the connector for Disprove and DisproveTimeout.

use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::anchor_output_zero_sat;
use crate::protocol::tx::post_challenge::{PostChallengeLeaf, PostChallengeOutput};
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::TapSighashType;
use clementine_errors::{BridgeError, TxError};
use tx_builder::scripts::{PreimageRevealScript, TimelockScript};

/// HASH160 of one hidden instance's disprove preimage.
pub type DisproveHash = [u8; 20];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssertInput {
    AssertConnector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssertOutput {
    DisproveConnector,
    Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssertLeaf {
    /// Watchtower reveal of the key preimage of hidden instance `i`.
    Disprove(usize),
    DisproveTimeout,
}

pub(crate) fn spec() -> TxSpec<AssertInput, AssertOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![AssertInput::AssertConnector],
        vec![AssertOutput::DisproveConnector, AssertOutput::Anchor],
    )
}

impl AssertInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        let Self::AssertConnector = self;
        InputSpec::parent(
            TransactionType::PostChallenge,
            PostChallengeOutput::AssertConnector,
            DEFAULT_SEQUENCE,
        )
        .leaf(
            PostChallengeLeaf::AssertAdaptorSignatures,
            TapSighashType::Default,
        )
    }
}

impl From<AssertInput> for Input {
    fn from(value: AssertInput) -> Self {
        Input::Assert(value)
    }
}

impl AssertOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let data = datasources.challenge_path()?;
        let paramset = datasources.params();
        let operator_pk = data.participating_operator.xonly_pk;
        let watchtower_pk = data.participating_watchtower.xonly_pk;

        match self {
            Self::DisproveConnector => {
                if data.disprove_hashes.is_empty() {
                    return Err(TxError::Other(eyre::eyre!(
                        "disprove connector requires at least one disprove hash"
                    ))
                    .into());
                }
                let mut leaves: Vec<_> = data
                    .disprove_hashes
                    .iter()
                    .enumerate()
                    .map(|(hidden_idx, disprove_hash)| {
                        (
                            AssertLeaf::Disprove(hidden_idx).into(),
                            PreimageRevealScript::new(watchtower_pk, *disprove_hash).into(),
                        )
                    })
                    .collect();
                leaves.push((
                    AssertLeaf::DisproveTimeout.into(),
                    TimelockScript::new(Some(operator_pk), paramset.disprove_timeout_timelock)
                        .into(),
                ));
                Ok(UnspentTxOut::from_leaves(MIN_TAPROOT_AMOUNT, None, leaves))
            }
            Self::Anchor => Ok(anchor_output_zero_sat()),
        }
    }
}

impl From<AssertOutput> for Output {
    fn from(value: AssertOutput) -> Self {
        Output::Assert(value)
    }
}
