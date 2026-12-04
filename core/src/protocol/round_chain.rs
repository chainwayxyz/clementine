//! The round chain of an operator: its collateral chain and the connectors of every round,
//! derived from the paramset and the collateral alone, without any RPC.

use bitcoin::OutPoint;

use crate::config::protocol::ProtocolParamset;
use crate::protocol::create::BatchName;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::{
    end_round::EndRoundOutput, extended_round::ExtendedRoundOutput,
    ready_to_reimburse::ReadyToReimburseOutput, round::RoundOutput,
};
use crate::protocol::{OperatorBuildData, RoundBuildContext, TxCache, TxCacheExt};
use clementine_errors::BridgeError;
use clementine_primitives::RoundIdx;

/// Confirmed spenders of a set of outpoints, keyed by outpoint.
pub(crate) type Spenders = std::collections::HashMap<OutPoint, bitcoin::Txid>;

/// The connectors and collateral chain of one kickoff round, all derivable without touching the chain.
pub(crate) struct RoundConnectors {
    pub(crate) round: RoundIdx,
    /// Outpoint `Round(r)` spends: operator funding, or the previous `ReadyToReimburse`.
    pub(crate) collateral: OutPoint,
    /// `Round(r).RemainingCollateral`, spent by `EndRound(r)`, so a confirmed spender here means
    /// the round ended.
    pub(crate) round_collateral: OutPoint,
    /// `EndRound(r).Collateral`, spent by `ReadyToReimburse(r)`.
    pub(crate) end_round_collateral: OutPoint,
    /// Protocol spender of `end_round_collateral`.
    pub(crate) ready_txid: bitcoin::Txid,
    /// Kickoff and reimbursement connectors of the round transaction.
    pub(crate) connectors: Vec<OutPoint>,
    /// The kickoff connectors among [`Self::connectors`].
    pub(crate) kickoff_connectors: Vec<OutPoint>,
    pub(crate) generator: OutPoint,
    pub(crate) extended_round_txid: bitcoin::Txid,
    /// Kickoff and reimbursement connectors of the extended round, which only exist if the
    /// generator opened it.
    pub(crate) extended_connectors: Vec<OutPoint>,
    /// The kickoff connectors among [`Self::extended_connectors`].
    pub(crate) extended_kickoff_connectors: Vec<OutPoint>,
}

impl RoundConnectors {
    /// Collateral outpoints of this round, each with the only protocol tx that may spend it.
    pub(crate) fn collateral_steps(&self) -> [(OutPoint, bitcoin::Txid); 3] {
        [
            (self.collateral, self.round_collateral.txid),
            (self.round_collateral, self.end_round_collateral.txid),
            (self.end_round_collateral, self.ready_txid),
        ]
    }
}

/// Everything about an operator's round chain that follows from the paramset and its collateral.
pub(crate) struct RoundChainLayout {
    pub(crate) rounds: Vec<RoundConnectors>,
    /// `ReadyToReimburse(last).Collateral`, where the collateral ends up after the last round.
    pub(crate) final_collateral: OutPoint,
}

impl RoundChainLayout {
    /// Every outpoint that holds the operator's collateral along the chain, funding included.
    pub(crate) fn collateral_outpoints(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.rounds
            .iter()
            .flat_map(|round| {
                [
                    round.collateral,
                    round.round_collateral,
                    round.end_round_collateral,
                ]
            })
            .chain(std::iter::once(self.final_collateral))
    }
}

/// Last kickoff round (`num_round_txs - 1`). Looked up by index, not `rounds.last()`, so an extra
/// reimburse-only round appended later cannot be mistaken for it.
pub(crate) fn last_kickoff_round(paramset: &ProtocolParamset) -> RoundIdx {
    RoundIdx::new(
        paramset
            .num_round_txs
            .checked_sub(1)
            .expect("protocol has at least one kickoff round"),
    )
}

/// Derives the collateral chain and every round connector, without any RPC.
pub(crate) fn round_chain_layout(
    operator_data: &OperatorBuildData,
    paramset: &'static ProtocolParamset,
) -> std::result::Result<RoundChainLayout, BridgeError> {
    let mut tx_cache = TxCache::new();
    let mut rounds = Vec::new();
    let mut collateral = operator_data.collateral_funding_outpoint();

    for round in RoundIdx::iter(paramset.num_round_txs) {
        let mut ctx = RoundBuildContext::new(paramset, operator_data.clone());
        let txhandlers = crate::protocol::build_batch_cached(
            &mut ctx,
            &BatchName::Txs(vec![
                TransactionType::Round(round),
                TransactionType::ExtendedRound(round),
                TransactionType::EndRound(round),
                TransactionType::ReadyToReimburse(round),
            ]),
            &mut tx_cache,
        )?;
        let round_tx = txhandlers.get_required(TransactionType::Round(round))?;
        let end_round_tx = txhandlers.get_required(TransactionType::EndRound(round))?;
        let ready_tx = txhandlers.get_required(TransactionType::ReadyToReimburse(round))?;
        let extended_tx = txhandlers.get_required(TransactionType::ExtendedRound(round))?;

        let round_txid = round_tx.txid();
        let mut connectors = Vec::new();
        let mut kickoff_connectors = Vec::new();
        for index in 0..paramset.num_kickoffs_per_round {
            let kickoff = OutPoint::new(
                round_txid,
                round_tx.output_index(RoundOutput::Kickoff(index))?,
            );
            kickoff_connectors.push(kickoff);
            connectors.push(kickoff);
            connectors.push(OutPoint::new(
                round_txid,
                round_tx.output_index(RoundOutput::Reimburse(index))?,
            ));
        }
        let extended_round_txid = extended_tx.txid();
        let mut extended_connectors = Vec::new();
        let mut extended_kickoff_connectors = Vec::new();
        for index in 0..paramset.extended_round_num_kickoffs {
            let kickoff = OutPoint::new(
                extended_round_txid,
                extended_tx.output_index(ExtendedRoundOutput::Kickoff(index))?,
            );
            extended_kickoff_connectors.push(kickoff);
            extended_connectors.push(kickoff);
            extended_connectors.push(OutPoint::new(
                extended_round_txid,
                extended_tx.output_index(ExtendedRoundOutput::Reimburse(index))?,
            ));
        }
        let round_collateral = OutPoint::new(
            round_txid,
            round_tx.output_index(RoundOutput::RemainingCollateral)?,
        );
        let end_round_collateral = OutPoint::new(
            end_round_tx.txid(),
            end_round_tx.output_index(EndRoundOutput::Collateral)?,
        );
        let ready_txid = ready_tx.txid();
        rounds.push(RoundConnectors {
            round,
            collateral,
            round_collateral,
            end_round_collateral,
            ready_txid,
            connectors,
            kickoff_connectors,
            generator: OutPoint::new(
                round_txid,
                round_tx.output_index(RoundOutput::ExtendedRoundGenerator)?,
            ),
            extended_round_txid,
            extended_connectors,
            extended_kickoff_connectors,
        });

        collateral = OutPoint::new(
            ready_txid,
            ready_tx.output_index(ReadyToReimburseOutput::Collateral)?,
        );
    }

    Ok(RoundChainLayout {
        rounds,
        final_collateral: collateral,
    })
}

/// The rounds that have already ended, in order, stopping at the first one still open.
///
/// A round ends when EndRound spends its round collateral, so a confirmed spender there is the
/// signal. The still-open round is excluded because its reimbursement connectors legitimately stay
/// unspent until the previous round's kickoffs are reimbursed, and everything after it has not
/// started.
pub(crate) fn ended_rounds<'a>(
    layout: &'a RoundChainLayout,
    spenders: &'a Spenders,
) -> impl Iterator<Item = &'a RoundConnectors> {
    layout
        .rounds
        .iter()
        .take_while(|round| spenders.contains_key(&round.round_collateral))
}

/// Kickoff, reimbursement, and generator of an ended round that `finalized` does not list.
///
/// `spenders` decides which rounds ended. Extended connectors are not included: they only exist
/// if the generator opened the extended round, and that query is separate.
pub(crate) fn missing_ended_round_connector(
    layout: &RoundChainLayout,
    spenders: &Spenders,
    finalized: &Spenders,
) -> Option<(RoundIdx, OutPoint)> {
    for round in ended_rounds(layout, spenders) {
        for connector in &round.connectors {
            if !finalized.contains_key(connector) {
                return Some((round.round, *connector));
            }
        }
        if !finalized.contains_key(&round.generator) {
            return Some((round.round, round.generator));
        }
    }
    None
}

/// Whether an operator whose leftover ended-round connectors are clean is still usable.
///
/// Sitting on `EndRound` of the last kickoff round means every deposit-signed kickoff connector of
/// that round is already spent (otherwise settlement failed), and `ReadyToReimburse` of the last
/// round creates no further signed slots.
pub(crate) fn usable_at_unspent_collateral(
    round: &RoundConnectors,
    unspent: OutPoint,
    last_kickoff: RoundIdx,
) -> bool {
    round.round != last_kickoff || unspent != round.end_round_collateral
}

#[cfg(test)]
mod tests {
    use crate::config::protocol::REGTEST_PARAMSET;
    use bitcoin::hashes::Hash;
    use bitcoin::OutPoint;
    use clementine_primitives::RoundIdx;
    use clementine_primitives::SECP;

    fn test_operator_data() -> crate::protocol::OperatorBuildData {
        let public_key = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32])
            .expect("test secret key")
            .public_key(&SECP);
        crate::protocol::OperatorBuildData::presigning(
            public_key.x_only_public_key().0,
            OutPoint::new(bitcoin::Txid::all_zeros(), 0),
        )
    }

    #[test]
    fn collateral_outpoints_cover_every_step_of_the_chain() {
        let operator_data = test_operator_data();
        let layout = super::round_chain_layout(&operator_data, &REGTEST_PARAMSET).unwrap();
        let outpoints = layout
            .collateral_outpoints()
            .collect::<std::collections::HashSet<_>>();

        assert_eq!(outpoints.len(), 3 * REGTEST_PARAMSET.num_round_txs + 1);
        assert!(outpoints.contains(&operator_data.collateral_funding_outpoint()));
        for pair in layout.rounds.windows(2) {
            assert_eq!(pair[1].collateral.txid, pair[0].ready_txid);
        }
        let last = layout.rounds.last().unwrap();
        assert_eq!(layout.final_collateral.txid, last.ready_txid);
    }

    /// Marks `outpoints` as spent by an arbitrary transaction, which is all the settlement check
    /// looks at for anything other than a generator.
    fn spent(outpoints: impl IntoIterator<Item = OutPoint>) -> super::Spenders {
        outpoints
            .into_iter()
            .map(|outpoint| (outpoint, bitcoin::Txid::all_zeros()))
            .collect()
    }

    /// A round is behind the collateral once EndRound spent its round collateral. Keying off
    /// where the collateral currently sits instead would skip the round whose slashing window just
    /// closed, which is the one an operator parked at ReadyToReimburse is exploiting.
    #[test]
    fn ended_rounds_stop_at_the_first_round_still_open() {
        let operator_data = test_operator_data();
        let layout = super::round_chain_layout(&operator_data, &REGTEST_PARAMSET)
            .expect("layout is derived without any chain access");
        const { assert!(REGTEST_PARAMSET.num_round_txs >= 2) };

        // Nothing ended yet.
        assert_eq!(super::ended_rounds(&layout, &spent([])).count(), 0);

        // EndRound(0) confirmed while the collateral is parked at ReadyToReimburse(0): round 0 is
        // behind the collateral and must be checked, round 1 has not started.
        let ended_first = spent([layout.rounds[0].round_collateral]);
        assert_eq!(
            super::ended_rounds(&layout, &ended_first)
                .map(|round| round.round)
                .collect::<Vec<_>>(),
            vec![RoundIdx::new(0)]
        );

        // A later round ending without the earlier one is not reachable on chain, and the walk
        // stops at the first gap rather than skipping it.
        let gap = spent([layout.rounds[1].round_collateral]);
        assert_eq!(super::ended_rounds(&layout, &gap).count(), 0);
    }

    #[test]
    fn last_round_end_round_is_not_usable_even_if_connectors_are_spent() {
        let layout = super::round_chain_layout(&test_operator_data(), &REGTEST_PARAMSET).unwrap();
        let last_kickoff = super::last_kickoff_round(&REGTEST_PARAMSET);
        let last = layout
            .rounds
            .iter()
            .find(|round| round.round == last_kickoff)
            .expect("layout includes the last kickoff round by RoundIdx");

        assert!(
            !super::usable_at_unspent_collateral(last, last.end_round_collateral, last_kickoff),
            "EndRound of the last kickoff round has no remaining deposit-signed kickoff slot"
        );
        for round in &layout.rounds {
            assert!(super::usable_at_unspent_collateral(
                round,
                round.collateral,
                last_kickoff
            ));
            assert!(super::usable_at_unspent_collateral(
                round,
                round.round_collateral,
                last_kickoff
            ));
            if round.round != last_kickoff {
                assert!(super::usable_at_unspent_collateral(
                    round,
                    round.end_round_collateral,
                    last_kickoff
                ));
            }
        }
    }

    #[test]
    fn an_ended_round_is_unsettled_until_every_connector_spend_is_finalized() {
        let layout = super::round_chain_layout(&test_operator_data(), &REGTEST_PARAMSET).unwrap();
        let round = &layout.rounds[0];
        let leftover = round.connectors[0];
        let mut spenders = spent(
            std::iter::once(round.round_collateral)
                .chain(std::iter::once(round.generator))
                .chain(round.connectors.iter().copied().filter(|c| *c != leftover)),
        );

        assert_eq!(
            super::missing_ended_round_connector(&layout, &spenders, &spenders),
            Some((round.round, leftover))
        );

        // A shallow spend can still be reorged out, which revives the connector.
        let finalized = spenders.clone();
        spenders.insert(leftover, bitcoin::Txid::all_zeros());
        assert_eq!(
            super::missing_ended_round_connector(&layout, &spenders, &finalized),
            Some((round.round, leftover))
        );
        assert_eq!(
            super::missing_ended_round_connector(&layout, &spenders, &spenders),
            None
        );
    }

    #[test]
    fn round_chain_layout_links_every_round_to_its_protocol_spender() {
        let operator_data = test_operator_data();
        let layout = super::round_chain_layout(&operator_data, &REGTEST_PARAMSET)
            .expect("layout is derived without any chain access");

        assert_eq!(layout.rounds.len(), REGTEST_PARAMSET.num_round_txs);
        for (index, round) in layout.rounds.iter().enumerate() {
            assert_eq!(round.round, RoundIdx::new(index));
            let [(collateral, round_txid), (round_collateral, end_round_txid), (end_round_collateral, ready_txid)] =
                round.collateral_steps();
            assert_eq!(collateral, round.collateral);
            assert_eq!(round_collateral, round.round_collateral);
            assert_eq!(end_round_collateral, round.end_round_collateral);
            assert_eq!(round_txid, round_collateral.txid);
            assert_eq!(end_round_txid, end_round_collateral.txid);
            assert_eq!(ready_txid, round.ready_txid);
            if index == 0 {
                assert_eq!(
                    round.collateral,
                    operator_data.collateral_funding_outpoint()
                );
            } else {
                assert_eq!(round.collateral.txid, layout.rounds[index - 1].ready_txid);
            }
            assert_eq!(
                round.connectors.len(),
                2 * REGTEST_PARAMSET.num_kickoffs_per_round
            );
            assert_eq!(
                round.extended_connectors.len(),
                2 * REGTEST_PARAMSET.extended_round_num_kickoffs
            );
            assert_eq!(
                round.kickoff_connectors.len(),
                REGTEST_PARAMSET.num_kickoffs_per_round
            );
            assert_eq!(
                round.extended_kickoff_connectors.len(),
                REGTEST_PARAMSET.extended_round_num_kickoffs
            );
            assert!(round
                .kickoff_connectors
                .iter()
                .all(|connector| round.connectors.contains(connector)));
            assert!(round
                .extended_kickoff_connectors
                .iter()
                .all(|connector| round.extended_connectors.contains(connector)));
        }
    }
}
