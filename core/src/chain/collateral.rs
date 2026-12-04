//! Checks an operator's collateral and round chain against the Bitcoin node.

use std::collections::HashMap;

use bitcoin::OutPoint;
use clementine_config::FinalityDepth;
use clementine_extended_rpc::{ExtendedBitcoinRpc, SpenderRef};
use eyre::Context;

use crate::config::protocol::ProtocolParamset;
use crate::protocol::round_chain::{
    ended_rounds, last_kickoff_round, missing_ended_round_connector, round_chain_layout,
    usable_at_unspent_collateral, RoundChainLayout, Spenders,
};
use crate::protocol::OperatorBuildData;
use clementine_errors::BridgeError;
use clementine_primitives::RoundIdx;
use tx_builder::output::create_taproot_address;

/// Outcome of [`inspect_operator_collateral`].
pub(crate) enum CollateralStatus {
    /// Off-mainnet funding tx is still in the mempool, so no round transaction can be confirmed yet.
    UnconfirmedMempool,
    /// Collateral sits at a usable protocol step and every ended round behind it is settled.
    Usable {
        collateral_height: u32,
        finalized_height: u32,
        kickoff_spends: Vec<(OutPoint, SpenderRef)>,
    },
    /// Collateral is invalid, exited the round chain, left an ended round unsettled, or exhausted
    /// its kickoff rounds.
    Unusable(String),
}

/// Checks if an operator's collateral is valid and available for use.
pub(crate) async fn collateral_check(
    rpc: &ExtendedBitcoinRpc,
    operator_data: &OperatorBuildData,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<bool, BridgeError> {
    Ok(matches!(
        inspect_operator_collateral(rpc, operator_data, paramset, finality_depth).await?,
        CollateralStatus::UnconfirmedMempool | CollateralStatus::Usable { .. }
    ))
}

/// Validates an operator's collateral and round chain in a single pass and returns the confirmed
/// kickoff connector spends across all rounds and opened extended rounds.
///
/// 1. Verifies the collateral UTXO exists with the expected amount and taproot key.
/// 2. Requires the funding outpoint to be confirmed on mainnet (a mempool txid can change if the
///    fee is bumped; other networks allow mempool collateral so tests do not wait for a block).
/// 3. Requires a confirmed funding tx to be above protocol genesis height, so later kickoffs and
///    payouts can sit in the HCP MMR.
/// 4. Tracks the current collateral position along the derived round chain and rejects non-protocol
///    spends or an operator that already sent `EndRound` of the last kickoff round.
/// 5. Checks that every ended round spent all of its connectors (including opened extended rounds)
///    in blocks final under `finality_depth`, see [`past_rounds_unsettled_reason`].
pub(crate) async fn inspect_operator_collateral(
    rpc: &ExtendedBitcoinRpc,
    operator_data: &OperatorBuildData,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<CollateralStatus, BridgeError> {
    let funding = operator_data.collateral_funding_outpoint();
    let tx = rpc.get_tx_of_txid(&funding.txid).await.wrap_err(format!(
        "Failed to find collateral utxo in chain for outpoint {funding:?}",
    ))?;
    let Some(collateral_outpoint) = tx.output.get(funding.vout as usize) else {
        tracing::warn!(
            "No output at index {} for txid {} while checking for collateral existence",
            funding.vout,
            funding.txid
        );
        return Ok(CollateralStatus::Unusable(format!(
            "collateral tx {} has no output at index {}",
            funding.txid, funding.vout
        )));
    };

    if collateral_outpoint.value != paramset.collateral_funding_amount {
        tracing::error!(
            "Collateral amount for collateral {funding:?} is not correct: expected {}, got {}",
            paramset.collateral_funding_amount,
            collateral_outpoint.value
        );
        return Ok(CollateralStatus::Unusable(format!(
            "collateral {funding} amount is {}, expected {}",
            collateral_outpoint.value, paramset.collateral_funding_amount
        )));
    }

    let operator_tpr_address =
        create_taproot_address(&[], Some(operator_data.xonly_pk()), paramset.network).0;

    if collateral_outpoint.script_pubkey != operator_tpr_address.script_pubkey() {
        tracing::error!(
            "Collateral script pubkey for collateral {funding:?} is not correct: expected {}, got {}",
            operator_tpr_address.script_pubkey(),
            collateral_outpoint.script_pubkey
        );
        return Ok(CollateralStatus::Unusable(format!(
            "collateral {funding} script pubkey does not match operator key"
        )));
    }

    // On mainnet the funding tx must be confirmed: a mempool txid can change if the fee is
    // bumped. Other networks allow mempool collateral so tests do not wait for a block.
    let tx_heights = rpc.confirmed_tx_heights(&[funding.txid]).await?;
    let Some((_, collateral_height)) = tx_heights.first().copied() else {
        return Ok(match paramset.network {
            bitcoin::Network::Bitcoin => CollateralStatus::Unusable(format!(
                "collateral funding tx {} is not confirmed",
                funding.txid
            )),
            _ => CollateralStatus::UnconfirmedMempool,
        });
    };

    if collateral_height <= paramset.genesis_height {
        tracing::error!(
            "Collateral {funding:?} is at height {collateral_height}, which is not above genesis height {}",
            paramset.genesis_height
        );
        return Ok(CollateralStatus::Unusable(format!(
            "collateral {funding} at height {collateral_height} is not above genesis height {}",
            paramset.genesis_height
        )));
    }

    // The whole round chain and every connector it creates are derived from the paramset and
    // this collateral alone, so one batched spender query (plus one for any opened extended
    // rounds) answers where the collateral sits, whether past rounds settled, and which kickoff
    // connectors were spent.
    let layout = round_chain_layout(operator_data, paramset)?;
    let last_kickoff = last_kickoff_round(paramset);
    let mut query = Vec::new();
    for round in &layout.rounds {
        query.extend(round.collateral_steps().map(|(outpoint, _)| outpoint));
        query.extend(round.connectors.iter().copied());
        query.push(round.generator);
    }
    let finalized_height = finality_depth
        .latest_finalized_height(rpc.get_current_chain_height().await?)
        .ok_or_else(|| {
            eyre::eyre!("Bitcoin chain has not reached finality depth {finality_depth}")
        })?;
    let mut spends = rpc.confirmed_spender_refs(&query, None).await?;

    let mut unspent_step = None;
    for round in &layout.rounds {
        for (outpoint, expected_spender) in round.collateral_steps() {
            let Some(spend) = spends.get(&outpoint) else {
                unspent_step = Some((round, outpoint));
                break;
            };
            if spend.txid != expected_spender {
                tracing::warn!(
                    "Collateral {outpoint} of operator {} was spent by {}, which is not the protocol transaction that follows it",
                    operator_data.xonly_pk(),
                    spend.txid
                );
                return Ok(CollateralStatus::Unusable(format!(
                    "collateral {outpoint} was spent by non-protocol tx {}",
                    spend.txid
                )));
            }
        }
        if unspent_step.is_some() {
            break;
        }
    }

    let Some((current_round, unspent_outpoint)) = unspent_step else {
        // The chain ran out once ReadyToReimburse spent the last kickoff round's EndRound
        // collateral, so no more deposit-signed kickoffs are possible.
        return Ok(CollateralStatus::Unusable(
            "last kickoff round's ReadyToReimburse is already confirmed".to_string(),
        ));
    };

    let extended_outpoints = layout
        .rounds
        .iter()
        .filter(|round| {
            spends.get(&round.generator).map(|spend| spend.txid) == Some(round.extended_round_txid)
        })
        .flat_map(|round| round.extended_connectors.iter().copied())
        .collect::<Vec<_>>();
    if !extended_outpoints.is_empty() {
        spends.extend(
            rpc.confirmed_spender_refs(&extended_outpoints, None)
                .await?,
        );
    }

    let spenders = spenders_through(&spends, u32::MAX);
    let finalized = spenders_through(&spends, finalized_height);
    if let Some(reason) =
        past_rounds_unsettled_reason(operator_data, &layout, &spenders, &finalized)
    {
        return Ok(CollateralStatus::Unusable(reason));
    }
    if !usable_at_unspent_collateral(current_round, unspent_outpoint, last_kickoff) {
        return Ok(CollateralStatus::Unusable(format!(
            "last kickoff round {} has already ended",
            current_round.round
        )));
    }

    let kickoff_spends = layout
        .rounds
        .iter()
        .flat_map(|round| {
            round
                .kickoff_connectors
                .iter()
                .chain(&round.extended_kickoff_connectors)
        })
        .filter_map(|connector| spends.get(connector).map(|spend| (*connector, *spend)))
        .collect();

    Ok(CollateralStatus::Usable {
        collateral_height,
        finalized_height,
        kickoff_spends,
    })
}

/// Returns why an ended round is not settled, or `None` when every connector created by an ended
/// round has a finalized spender.
///
/// Their connectors all had to be consumed before the round could end, and a watchtower slashes the
/// operator for any that was not. That punishment runs on `EndRound(r).Collateral`, so it stops
/// being possible the moment ReadyToReimburse spends it. A leftover connector is then a loose end
/// nobody can punish anymore, while the operator can still spend it: a stale kickoff connector lets
/// it send an unslashable kickoff, and a stale reimbursement connector lets it collect a
/// reimbursement for one.
///
/// The check keys off the round having ended rather than off where the collateral currently sits,
/// because an operator that stops at ReadyToReimburse and never opens the next round is exactly the
/// case this exists for.
///
/// The reimbursement connectors of last-round kickoffs live in the extra round
/// `num_round_txs`, which this layout never enters — matching the presigned
/// UnspentKickoff set. Last-round kickoff connectors themselves are still
/// checked once `EndRound` spends that round's `round_collateral`.
///
/// A round counts as ended once its EndRound confirms, but a connector counts as spent only once
/// its spend is finalized: a shallower spend can be reorged out after a watchtower setup or signer
/// signature, which revives the connector. An honest operator sends EndRound only after every
/// connector spend of the round is final under its own finality depth, so this delays it only while
/// this node's depth is deeper than the operator's. A spend still in the mempool reads as open.
/// `gettxspendingprevout` errors if `txospenderindex` is not synced, so a missing spender is
/// unspent, not a lagging index.
fn past_rounds_unsettled_reason(
    operator_data: &OperatorBuildData,
    layout: &RoundChainLayout,
    spenders: &Spenders,
    finalized: &Spenders,
) -> Option<String> {
    if let Some((round, connector)) = missing_ended_round_connector(layout, spenders, finalized) {
        return Some(leftover_connector(operator_data, round, connector));
    }
    for round in ended_rounds(layout, spenders) {
        if spenders.get(&round.generator).copied() == Some(round.extended_round_txid) {
            for connector in &round.extended_connectors {
                if !finalized.contains_key(connector) {
                    return Some(leftover_connector(operator_data, round.round, *connector));
                }
            }
        }
    }
    None
}

fn leftover_connector(
    operator_data: &OperatorBuildData,
    round: RoundIdx,
    connector: OutPoint,
) -> String {
    tracing::warn!(
        "Connector {connector} of {round} of operator {} has no finalized spend, so that round was left open",
        operator_data.xonly_pk()
    );
    format!("connector {connector} of {round} has no finalized spend")
}

/// Txids of the spends in `spends` confirmed at or below `max_height`.
fn spenders_through(spends: &HashMap<OutPoint, SpenderRef>, max_height: u32) -> Spenders {
    spends
        .iter()
        .filter(|(_, spend)| spend.height <= max_height)
        .map(|(outpoint, spend)| (*outpoint, spend.txid))
        .collect()
}
