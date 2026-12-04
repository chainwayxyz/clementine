//! Presigned watchtower transaction for one unused round connector.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::{kickoff_connector_parent, non_ephemeral_anchor_output_utxo};
use crate::protocol::tx::end_round::EndRoundOutput;
use crate::protocol::{UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::TapSighashType;
use clementine_errors::BridgeError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnspentKickoffInput {
    CollateralInEndRound,
    Connector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnspentKickoffOutput {
    Anchor,
}

pub(crate) fn spec() -> TxSpec<UnspentKickoffInput, UnspentKickoffOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![
            UnspentKickoffInput::CollateralInEndRound,
            UnspentKickoffInput::Connector,
        ],
        vec![UnspentKickoffOutput::Anchor],
    )
}

impl UnspentKickoffInput {
    pub(crate) fn resolve(self, tx_type: &TransactionType) -> InputSpec {
        let (round, connector) = match tx_type {
            TransactionType::UnspentKickoff(round, connector) => (*round, *connector),
            _ => unreachable!("UnspentKickoffInput used with wrong tx_type"),
        };
        match self {
            Self::CollateralInEndRound => InputSpec::parent(
                TransactionType::EndRound(round),
                EndRoundOutput::Collateral,
                DEFAULT_SEQUENCE,
            )
            .key_path(TapSighashType::Default),
            Self::Connector => {
                let (parent, output) = kickoff_connector_parent(round, connector);
                InputSpec::parent(parent, output, DEFAULT_SEQUENCE)
                    .key_path(TapSighashType::Default)
            }
        }
    }
}

impl From<UnspentKickoffInput> for Input {
    fn from(value: UnspentKickoffInput) -> Self {
        Self::UnspentKickoff(value)
    }
}

impl UnspentKickoffOutput {
    pub(crate) fn materialize(self) -> Result<UnspentTxOut, BridgeError> {
        match self {
            Self::Anchor => Ok(non_ephemeral_anchor_output_utxo()),
        }
    }
}

impl From<UnspentKickoffOutput> for Output {
    fn from(value: UnspentKickoffOutput) -> Self {
        Self::UnspentKickoff(value)
    }
}
