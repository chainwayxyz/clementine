//! BurnConnectors transaction.
//!
//! After `burn_connectors_timelock` past EndRound, the operator spends EndRound's generator into
//! zero-value connectors that every garbled setup of the operator shares. Each BurnChallenge spends
//! one of them with the round's freeze. Nonstandard by design, like ExtendedRound.
//!
//! Manual only: no duty sends it. The operator's `InternalCreateSignedTxs` returns it for a round.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::anchor_output_zero_sat;
use crate::protocol::tx::end_round::EndRoundOutput;
use crate::protocol::{BuildContextView, UnspentTxOut};
use bitcoin::{Amount, Sequence, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BurnConnectorsInput {
    Generator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BurnConnectorsOutput {
    Connector(usize),
    Anchor,
}

pub(crate) fn spec(num_connectors: usize) -> TxSpec<BurnConnectorsInput, BurnConnectorsOutput> {
    let mut outputs = (0..num_connectors)
        .map(BurnConnectorsOutput::Connector)
        .collect::<Vec<_>>();
    outputs.push(BurnConnectorsOutput::Anchor);
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![BurnConnectorsInput::Generator],
        outputs,
    )
}

impl BurnConnectorsInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        datasources: &impl BuildContextView,
    ) -> InputSpec {
        let round = tx_type
            .round_idx()
            .expect("BurnConnectorsInput used with wrong tx_type");
        match self {
            Self::Generator => InputSpec::parent(
                TransactionType::EndRound(round),
                EndRoundOutput::BurnConnectorsGenerator,
                Sequence::from_height(datasources.params().burn_connectors_timelock),
            )
            .key_path(TapSighashType::Default),
        }
    }
}

impl From<BurnConnectorsInput> for Input {
    fn from(value: BurnConnectorsInput) -> Self {
        Self::BurnConnectors(value)
    }
}

impl BurnConnectorsOutput {
    pub(crate) fn materialize(
        self,
        datasources: &mut impl BuildContextView,
    ) -> Result<UnspentTxOut, BridgeError> {
        Ok(match self {
            Self::Connector(_) => datasources.operator()?.key_path_output(Amount::ZERO),
            Self::Anchor => anchor_output_zero_sat(),
        })
    }
}

impl From<BurnConnectorsOutput> for Output {
    fn from(value: BurnConnectorsOutput) -> Self {
        Self::BurnConnectors(value)
    }
}
