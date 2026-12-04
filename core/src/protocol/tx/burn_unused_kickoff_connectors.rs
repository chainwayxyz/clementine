//! Burn transaction for any valid selection of unused kickoff connectors.

use std::collections::BTreeSet;

use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, KickoffConnector, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::common::{kickoff_connector_parent, tx_size_padding_output_utxo};
use crate::protocol::{anchor_output, BuildContextView, UnspentTxOut, DEFAULT_SEQUENCE};
use bitcoin::{Amount, TapSighashType};
use clementine_errors::{BridgeError, TxError};

fn validate_connectors(
    connectors: &[KickoffConnector],
    regular_count: usize,
    extended_count: usize,
) -> Result<(), BridgeError> {
    if connectors.is_empty() {
        return Err(TxError::EmptyBurnUnusedKickoffConnectors.into());
    }

    let mut unique = BTreeSet::new();
    let mut has_generator = false;
    let mut has_extended = false;
    for &connector in connectors {
        if !unique.insert(connector) {
            return Err(TxError::DuplicateBurnUnusedKickoffConnector(connector).into());
        }
        let (index, connector_count) = match connector {
            KickoffConnector::ExtendedRoundGenerator => {
                has_generator = true;
                continue;
            }
            KickoffConnector::Regular(index) | KickoffConnector::Reimburse(index) => {
                (index, regular_count)
            }
            KickoffConnector::Extended(index) | KickoffConnector::ExtendedReimburse(index) => {
                (index, extended_count)
            }
        };
        if index >= connector_count {
            return Err(TxError::BurnUnusedKickoffConnectorIndexOutOfRange {
                connector,
                index,
                connector_count,
            }
            .into());
        }
        has_extended |= connector.needs_extended_round();
    }

    if has_generator && has_extended {
        return Err(TxError::ConflictingBurnUnusedKickoffConnectors.into());
    }
    Ok(())
}

fn connector_input_amount(connectors: &[KickoffConnector]) -> Result<Amount, BridgeError> {
    connectors
        .iter()
        .try_fold(Amount::ZERO, |total, connector| {
            let amount = match connector {
                KickoffConnector::Regular(_)
                | KickoffConnector::Reimburse(_)
                | KickoffConnector::ExtendedRoundGenerator => MIN_TAPROOT_AMOUNT,
                KickoffConnector::Extended(_) | KickoffConnector::ExtendedReimburse(_) => {
                    Amount::ZERO
                }
            };
            total
                .checked_add(amount)
                .ok_or(BridgeError::ArithmeticOverflow(
                    "connector input amount overflow",
                ))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BurnUnusedKickoffConnectorsInput(pub KickoffConnector);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BurnUnusedKickoffConnectorsOutput {
    Change,
    Anchor,
    Padding,
}

pub(crate) fn spec(
    connectors: &[KickoffConnector],
    datasources: &impl BuildContextView,
) -> Result<TxSpec<BurnUnusedKickoffConnectorsInput, BurnUnusedKickoffConnectorsOutput>, BridgeError>
{
    validate_connectors(
        connectors,
        datasources.params().num_kickoffs_per_round,
        datasources.params().extended_round_num_kickoffs,
    )?;

    let inputs = connectors
        .iter()
        .copied()
        .map(BurnUnusedKickoffConnectorsInput)
        .collect();
    let mut outputs = Vec::with_capacity(2);
    let has_change = connector_input_amount(connectors)? >= MIN_TAPROOT_AMOUNT;
    if has_change {
        outputs.push(BurnUnusedKickoffConnectorsOutput::Change);
    }
    outputs.push(BurnUnusedKickoffConnectorsOutput::Anchor);
    // Without change, a one-input burn is 64 bytes without witness, below Bitcoin Core's
    // 65-byte standardness minimum.
    if !has_change {
        outputs.push(BurnUnusedKickoffConnectorsOutput::Padding);
    }

    Ok(TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        inputs,
        outputs,
    ))
}

impl BurnUnusedKickoffConnectorsInput {
    pub(crate) fn resolve(self, tx_type: &TransactionType) -> InputSpec {
        let round = match tx_type {
            TransactionType::BurnUnusedKickoffConnectors(round, _) => *round,
            _ => unreachable!("BurnUnusedKickoffConnectorsInput used with wrong tx_type"),
        };
        let (parent, output) = kickoff_connector_parent(round, self.0);
        InputSpec::parent(parent, output, DEFAULT_SEQUENCE).key_path(TapSighashType::Default)
    }
}

impl From<BurnUnusedKickoffConnectorsInput> for Input {
    fn from(value: BurnUnusedKickoffConnectorsInput) -> Self {
        Self::BurnUnusedKickoffConnectors(value)
    }
}

impl BurnUnusedKickoffConnectorsOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
    ) -> Result<UnspentTxOut, BridgeError> {
        let connectors = match tx_type {
            TransactionType::BurnUnusedKickoffConnectors(_, connectors) => connectors,
            _ => unreachable!("BurnUnusedKickoffConnectorsOutput used with wrong tx_type"),
        };
        match self {
            Self::Change => Ok(datasources
                .operator()?
                .key_path_output(connector_input_amount(connectors)?)),
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
            Self::Padding => Ok(tx_size_padding_output_utxo()),
        }
    }
}

impl From<BurnUnusedKickoffConnectorsOutput> for Output {
    fn from(value: BurnUnusedKickoffConnectorsOutput) -> Self {
        Self::BurnUnusedKickoffConnectors(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::build_tx;
    use crate::protocol::ids::RoundIdx;
    use crate::protocol::tx::common::test_round_build_context;

    #[test]
    fn accepts_opened_and_unopened_extended_round_selections() {
        assert!(validate_connectors(
            &[
                KickoffConnector::Regular(0),
                KickoffConnector::ExtendedRoundGenerator,
            ],
            2,
            2,
        )
        .is_ok());
        assert!(validate_connectors(
            &[KickoffConnector::Regular(0), KickoffConnector::Extended(0)],
            2,
            2,
        )
        .is_ok());
    }

    #[test]
    fn builds_mixed_connector_selections_through_build_tx() {
        let round = RoundIdx::new(0);
        for connectors in [
            vec![
                KickoffConnector::Regular(0),
                KickoffConnector::ExtendedRoundGenerator,
            ],
            vec![KickoffConnector::Regular(0), KickoffConnector::Extended(0)],
        ] {
            let transaction = build_tx(
                &mut test_round_build_context(),
                TransactionType::BurnUnusedKickoffConnectors(round, connectors),
            )
            .unwrap()
            .into_transaction();
            assert_eq!(transaction.input.len(), 2);
        }
    }

    #[test]
    fn single_zero_value_connector_burn_meets_minimum_size() {
        let transaction = build_tx(
            &mut test_round_build_context(),
            TransactionType::BurnUnusedKickoffConnectors(
                RoundIdx::new(0),
                vec![KickoffConnector::Extended(0)],
            ),
        )
        .unwrap()
        .into_transaction();
        assert!(transaction.base_size() >= 65);
    }

    #[test]
    fn rejects_generator_with_extended_connectors() {
        assert!(matches!(
            validate_connectors(
                &[
                    KickoffConnector::ExtendedRoundGenerator,
                    KickoffConnector::Extended(0),
                ],
                1,
                1,
            ),
            Err(BridgeError::Transaction(
                TxError::ConflictingBurnUnusedKickoffConnectors
            ))
        ));
    }

    #[test]
    fn full_burn_and_extended_round_fit_truc() {
        use crate::actor::Actor;
        use crate::config::protocol::{
            DEVNET_PARAMSET, MAINNET_PARAMSET, REGTEST_PARAMSET, TESTNET4_PARAMSET,
        };
        use crate::protocol::{OperatorBuildData, RoundBuildContext};
        use bitcoin::hashes::Hash as _;

        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
        let round = RoundIdx::new(0);

        for paramset in [
            &MAINNET_PARAMSET,
            &TESTNET4_PARAMSET,
            &DEVNET_PARAMSET,
            &REGTEST_PARAMSET,
        ] {
            let actor = Actor::new(secret, paramset.network);
            let mut ctx = RoundBuildContext::new(
                paramset,
                OperatorBuildData::presigning(
                    actor.xonly_pk,
                    bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([8; 32]), 0),
                ),
            );

            let mut extended_round =
                build_tx(&mut ctx, TransactionType::ExtendedRound(round)).unwrap();
            actor.sign_schnorr(&mut extended_round, None).unwrap();
            let extended_tx = extended_round
                .ensure_fully_signed()
                .unwrap()
                .into_transaction();
            assert!(
                extended_tx.vsize() <= 10_000,
                "{}: ExtendedRound is {} vB, above the TRUC limit",
                paramset.network,
                extended_tx.vsize()
            );

            let connectors: Vec<_> = (0..paramset.num_kickoffs_per_round)
                .flat_map(|i| [KickoffConnector::Regular(i), KickoffConnector::Reimburse(i)])
                .chain((0..paramset.extended_round_num_kickoffs).flat_map(|i| {
                    [
                        KickoffConnector::Extended(i),
                        KickoffConnector::ExtendedReimburse(i),
                    ]
                }))
                .collect();
            let mut burn = build_tx(
                &mut ctx,
                TransactionType::BurnUnusedKickoffConnectors(round, connectors),
            )
            .unwrap();
            actor.sign_schnorr(&mut burn, None).unwrap();
            let burn_tx = burn.ensure_fully_signed().unwrap().into_transaction();
            assert!(
                burn_tx.vsize() <= 10_000,
                "{}: BurnUnusedKickoffConnectors is {} vB, above the TRUC limit",
                paramset.network,
                burn_tx.vsize()
            );
        }
    }
}
