//! PostChallenge transaction.
//!
//! This transaction spends CircuitGenerated's challenge connector with the watchtower's
//! Winternitz-committed claim, and creates the connector that Assert spends.

use crate::config::protocol::VSSS_BLOCK_SIZE;
use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::circuit_generated::{CircuitGeneratedLeaf, CircuitGeneratedOutput};
use crate::protocol::tx::common::non_ephemeral_anchor_output_utxo;
use crate::protocol::{BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::TapSighashType;
use clementine_errors::BridgeError;
use std::num::NonZeroUsize;
use tx_builder::scripts::{AdaptorSignatures, TimelockScript};

/// Adaptor-signature rows of Assert: [`VSSS_BLOCK_SIZE`] proof bits each.
pub const ASSERT_ROW_COUNT: usize = vsss::argo::ROW_COUNT;
/// Values one Assert row can take.
pub const ASSERT_ROW_VALUES: usize = vsss::argo::ROW_VALUES;

const _: () = assert!(VSSS_BLOCK_SIZE == vsss::argo::ROW_BITS);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostChallengeInput {
    ChallengeConnector,
    OperatorConnector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostChallengeOutput {
    AssertConnector,
    Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostChallengeLeaf {
    /// One completed watchtower pre-signature per proof row, then the operator's signature.
    AssertAdaptorSignatures,
    AssertTimeout,
}

pub(crate) fn spec() -> TxSpec<PostChallengeInput, PostChallengeOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![
            PostChallengeInput::ChallengeConnector,
            PostChallengeInput::OperatorConnector,
        ],
        vec![
            PostChallengeOutput::AssertConnector,
            PostChallengeOutput::Anchor,
        ],
    )
}

impl PostChallengeInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        match self {
            Self::ChallengeConnector => InputSpec::parent(
                TransactionType::CircuitGenerated,
                CircuitGeneratedOutput::ChallengeConnector,
                DEFAULT_SEQUENCE,
            )
            .leaf(
                CircuitGeneratedLeaf::PostChallengeWinternitz,
                TapSighashType::Default,
            ),
            Self::OperatorConnector => InputSpec::parent(
                TransactionType::CircuitGenerated,
                CircuitGeneratedOutput::OperatorConnector,
                DEFAULT_SEQUENCE,
            )
            .leaf(
                CircuitGeneratedLeaf::OperatorWatchtowerConnector,
                TapSighashType::Default,
            ),
        }
    }
}

impl From<PostChallengeInput> for Input {
    fn from(value: PostChallengeInput) -> Self {
        Input::PostChallenge(value)
    }
}

impl PostChallengeOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let data = datasources.challenge_path()?;
        let paramset = datasources.params();

        match self {
            // Both keys are required, so neither party can spend AssertConnector alone before
            // the timeout.
            Self::AssertConnector => Ok(UnspentTxOut::from_leaves(
                MIN_TAPROOT_AMOUNT,
                None,
                vec![
                    (
                        PostChallengeLeaf::AssertAdaptorSignatures.into(),
                        AdaptorSignatures::new(
                            data.required_assert_adaptor_key()?,
                            NonZeroUsize::new(ASSERT_ROW_COUNT)
                                .expect("Assert row count is non-zero"),
                            data.participating_operator.xonly_pk,
                        )
                        .into(),
                    ),
                    // The watchtower key is required, so no other party can pin AssertTimeout
                    // with its own spend after the timelock.
                    (
                        PostChallengeLeaf::AssertTimeout.into(),
                        TimelockScript::new(
                            Some(data.participating_watchtower.xonly_pk),
                            paramset.assert_timeout_timelock,
                        )
                        .into(),
                    ),
                ],
            )),
            Self::Anchor => Ok(non_ephemeral_anchor_output_utxo()),
        }
    }
}

impl From<PostChallengeOutput> for Output {
    fn from(value: PostChallengeOutput) -> Self {
        Output::PostChallenge(value)
    }
}
