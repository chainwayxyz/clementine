//! Extended-round transaction.
//!
//! An extended round spends the round's generator and creates zero-value kickoff
//! and reimbursement connectors.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::anchor_output_zero_sat;
use crate::protocol::tx::round::RoundOutput;
use crate::protocol::{BuildContextView, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Amount, TapSighashType};
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedRoundInput {
    Generator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedRoundOutput {
    Kickoff(usize),
    Reimburse(usize),
    Anchor,
}

pub(crate) fn spec(num_kickoffs: usize) -> TxSpec<ExtendedRoundInput, ExtendedRoundOutput> {
    let mut outputs = (0..num_kickoffs)
        .map(ExtendedRoundOutput::Kickoff)
        .chain((0..num_kickoffs).map(ExtendedRoundOutput::Reimburse))
        .collect::<Vec<_>>();
    outputs.push(ExtendedRoundOutput::Anchor);
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![ExtendedRoundInput::Generator],
        outputs,
    )
}

impl ExtendedRoundInput {
    pub(crate) fn resolve(self, tx_type: &TransactionType) -> InputSpec {
        let round = tx_type
            .round_idx()
            .expect("ExtendedRoundInput used with wrong tx_type");
        match self {
            Self::Generator => InputSpec::parent(
                TransactionType::Round(round),
                RoundOutput::ExtendedRoundGenerator,
                DEFAULT_SEQUENCE,
            )
            .key_path(TapSighashType::Default),
        }
    }
}

impl From<ExtendedRoundInput> for Input {
    fn from(value: ExtendedRoundInput) -> Self {
        Self::ExtendedRound(value)
    }
}

impl ExtendedRoundOutput {
    pub(crate) fn materialize(
        self,
        datasources: &mut impl BuildContextView,
    ) -> Result<UnspentTxOut, BridgeError> {
        Ok(match self {
            Self::Kickoff(_) | Self::Reimburse(_) => {
                datasources.operator()?.key_path_output(Amount::ZERO)
            }
            Self::Anchor => anchor_output_zero_sat(),
        })
    }
}

impl From<ExtendedRoundOutput> for Output {
    fn from(value: ExtendedRoundOutput) -> Self {
        Self::ExtendedRound(value)
    }
}
