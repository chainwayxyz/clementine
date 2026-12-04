//! The operator history check that a watchtower runs before its garbled setup with an operator,
//! and a signer before it signs an operator's reimbursements of a deposit.
//!
//! A watchtower challenges the first malicious kickoff it sees once its setup is done, and the
//! timelocks let that freeze land before the kickoff's round can move on. A malicious kickoff the
//! operator sent before the setup may sit in a round that already moved on, where a freeze slashes
//! nothing, so the watchtower refuses such an operator instead. Signers run the same check as
//! defense in depth; the bridge's safety does not rely on it.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use bitcoin::Txid;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context as _;

use super::collateral::{inspect_operator_collateral, CollateralStatus};
use super::kickoff_check::{classify_kickoff, KickoffVerdict};
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::protocol::tx::kickoff::kickoff_move_txid_for_operator;
use crate::protocol::OperatorBuildData;

/// Outcome of [`check_operator_history`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OperatorHistory {
    /// Every finalized kickoff was valid, and every round behind the collateral is settled at a
    /// finalized height. Unfinalized kickoffs in the current open round are left to the kickoff
    /// watcher.
    Clean,
    /// The operator must not get a new setup or new reimbursement signatures.
    Rejected(String),
    /// No finalized kickoff was found invalid, but mainnet collateral funding or the Citrea light
    /// client has not reached a finalized verdict yet.
    Undecided(String),
}

/// Kickoffs this node already judged valid. A finalized kickoff's verdict does not change, so a
/// node that checks the same operator again classifies each kickoff once.
#[derive(Debug, Clone, Default)]
pub(crate) struct ValidKickoffs(Arc<Mutex<HashSet<Txid>>>);

impl ValidKickoffs {
    fn contains(&self, txid: &Txid) -> bool {
        self.0
            .lock()
            .expect("valid kickoff set is never poisoned")
            .contains(txid)
    }

    fn insert(&self, txid: Txid) {
        self.0
            .lock()
            .expect("valid kickoff set is never poisoned")
            .insert(txid);
    }
}

/// Checks the operator's whole round chain.
///
/// - The collateral is usable and every round it moved past is settled, see
///   [`inspect_operator_collateral`]: each of those rounds spent all of its connectors, including
///   those of an opened extended round, at heights final under this node's finality depth, so no
///   `< F` reorg can reopen one. Only the round the collateral sits in can still have unspent or
///   unfinalized ones.
/// - Every finalized kickoff of every round and opened extended round is valid. Unfinalized
///   kickoffs can only sit in the current open round (an ended round with any unfinalized
///   connector spend is rejected above), so the watchtower's kickoff watcher catches them once
///   they finalize.
///
/// Returns [`OperatorHistory::Undecided`] while mainnet collateral funding or the Citrea light
/// client has not reached a finalized verdict yet, and `Err` when a node it reads from fails.
pub(crate) async fn check_operator_history<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    citrea_client: &C,
    config: &BridgeConfig,
    operator: &OperatorBuildData,
    valid_kickoffs: &ValidKickoffs,
) -> Result<OperatorHistory, BridgeError> {
    let paramset = config.protocol_paramset();
    let (collateral_height, finalized_height, kickoff_spends) =
        match inspect_operator_collateral(rpc, operator, paramset, config.finality_depth).await? {
            CollateralStatus::UnconfirmedMempool => return Ok(OperatorHistory::Clean),
            CollateralStatus::Unusable(reason) => {
                return Ok(OperatorHistory::Rejected(format!(
                    "operator {} collateral is not usable: {reason}",
                    operator.xonly_pk()
                )));
            }
            CollateralStatus::Usable {
                collateral_height,
                finalized_height,
                kickoff_spends,
            } => (collateral_height, finalized_height, kickoff_spends),
        };

    if matches!(paramset.network, bitcoin::Network::Bitcoin) && collateral_height > finalized_height
    {
        return Ok(OperatorHistory::Undecided(format!(
            "operator {} collateral funding {} at height {collateral_height} \
             is above finalized height {finalized_height}",
            operator.xonly_pk(),
            operator.collateral_funding_outpoint()
        )));
    }

    let mut undecided_reasons = Vec::new();
    for (connector, spend) in kickoff_spends {
        // Ended rounds with any unfinalized connector spend were already rejected by
        // `inspect_operator_collateral`, so any spend above `finalized_height` sits in the
        // current open round, where the kickoff watcher will judge and challenge it once final.
        if spend.height > finalized_height {
            continue;
        }
        if valid_kickoffs.contains(&spend.txid) {
            continue;
        }
        let spender = rpc.get_tx_of_txid(&spend.txid).await.wrap_err_with(|| {
            format!(
                "failed to fetch spender {} of kickoff connector",
                spend.txid
            )
        })?;
        // BurnUnusedKickoffConnectors and UnspentKickoff also spend kickoff connectors.
        if kickoff_move_txid_for_operator(&spender, connector, operator.xonly_pk()).is_none() {
            continue;
        }
        match classify_kickoff(
            rpc,
            citrea_client,
            config,
            operator.xonly_pk(),
            &spender,
            spend.height,
        )
        .await?
        {
            KickoffVerdict::Valid => valid_kickoffs.insert(spend.txid),
            KickoffVerdict::LightClientBehind(reason) => undecided_reasons.push(reason),
            KickoffVerdict::Invalid(reason) | KickoffVerdict::Malicious(reason) => {
                return Ok(OperatorHistory::Rejected(format!(
                    "operator {} sent kickoff {} at height {} that is not valid: {reason}",
                    operator.xonly_pk(),
                    spend.txid,
                    spend.height
                )));
            }
        }
    }

    if !undecided_reasons.is_empty() {
        return Ok(OperatorHistory::Undecided(format!(
            "operator {} history is not finalized yet: {}",
            operator.xonly_pk(),
            undecided_reasons.join("; ")
        )));
    }
    Ok(OperatorHistory::Clean)
}

#[cfg(test)]
mod tests {
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Address, OutPoint, Transaction};
    use bitcoincore_rpc::RpcApi as _;
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use clementine_primitives::{
        EVMAddress, KickoffConnector, KickoffId, KickoffSlot, RoundIdx, SECP,
    };

    use super::{check_operator_history, OperatorHistory, ValidKickoffs};
    use crate::actor::Actor;
    use crate::config::BridgeConfig;
    use crate::protocol::deposit::{
        BaseDepositData, DepositData, DepositInfo, DepositType, KickoffData,
    };
    use crate::protocol::ids::TransactionType;
    use crate::protocol::{build_tx, KickoffSharedContext, OperatorBuildData, RoundBuildContext};
    use crate::test::common::citrea::MockCitreaClient;
    use crate::test::common::{
        create_regtest_rpc, create_test_config_with_thread_name, test_security_council,
        WithProcessCleanup,
    };
    use tx_builder::output::create_taproot_address;

    struct EndedRoundZeroCase {
        config: BridgeConfig,
        rpc: ExtendedBitcoinRpc,
        citrea: MockCitreaClient,
        actor: Actor,
        operator: OperatorBuildData,
        _regtest: WithProcessCleanup,
    }

    /// Funds operator collateral and mines `Round(0)` + `EndRound(0)` while leaving
    /// `KickoffSlot::Regular(0)` unspent.
    async fn setup_ended_round_zero_with_open_slot(sk_byte: u8) -> EndedRoundZeroCase {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let citrea = MockCitreaClient::from_config(&config).await.unwrap();
        let paramset = config.protocol_paramset();

        let sk = SecretKey::from_slice(&[sk_byte; 32]).unwrap();
        let actor = Actor::new(sk, paramset.network);
        let coll_addr = create_taproot_address(&[], Some(actor.xonly_pk), paramset.network).0;
        let coll_outpoint = rpc
            .send_to_address(&coll_addr, paramset.collateral_funding_amount)
            .await
            .unwrap();
        rpc.mine_blocks(u64::from(config.finality_depth.get()))
            .await
            .unwrap();

        let operator = OperatorBuildData::presigning(actor.xonly_pk, coll_outpoint);
        let r0 = RoundIdx::new(0);
        let round_0 = sign_round_tx(&actor, &operator, paramset, TransactionType::Round(r0));
        let mut partial_burn_conns = (1..paramset.num_kickoffs_per_round)
            .map(|i| KickoffSlot::Regular(i).connector())
            .collect::<Vec<_>>();
        partial_burn_conns.extend(
            (0..paramset.num_kickoffs_per_round)
                .map(|i| KickoffConnector::reimburse_for(KickoffSlot::Regular(i))),
        );
        partial_burn_conns.push(KickoffConnector::ExtendedRoundGenerator);
        let partial_burn = sign_round_tx(
            &actor,
            &operator,
            paramset,
            TransactionType::BurnUnusedKickoffConnectors(r0, partial_burn_conns),
        );
        let end_0 = sign_round_tx(&actor, &operator, paramset, TransactionType::EndRound(r0));
        mine_raw_txs(&rpc, &[&round_0, &partial_burn, &end_0]).await;

        EndedRoundZeroCase {
            config,
            rpc,
            citrea,
            actor,
            operator,
            _regtest: regtest,
        }
    }

    async fn mine_raw_txs(rpc: &ExtendedBitcoinRpc, txs: &[&Transaction]) {
        let addr = rpc.get_new_wallet_address().await.unwrap();
        let hexes: Vec<String> = txs.iter().map(|tx| serialize_hex(*tx)).collect();
        let _: serde_json::Value = rpc
            .call(
                "generateblock",
                &[
                    serde_json::json!(addr.to_string()),
                    serde_json::json!(hexes),
                ],
            )
            .await
            .unwrap();
    }

    fn sign_round_tx(
        actor: &Actor,
        operator: &OperatorBuildData,
        paramset: &'static crate::config::protocol::ProtocolParamset,
        tx_type: TransactionType,
    ) -> Transaction {
        let mut ctx = RoundBuildContext::new(paramset, operator.clone());
        let mut tx = build_tx(&mut ctx, tx_type).unwrap();
        actor.sign_schnorr(&mut tx, None).unwrap();
        tx.ensure_fully_signed().unwrap().into_transaction()
    }

    fn sign_dummy_kickoff_tx(
        actor: &Actor,
        operator: &OperatorBuildData,
        config: &BridgeConfig,
        kickoff_id: KickoffId,
    ) -> Transaction {
        let paramset = config.protocol_paramset();
        let deposit_data = DepositData::new(
            paramset.bridge_version,
            DepositInfo {
                deposit_outpoint: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([7; 32]),
                    vout: 0,
                },
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([7; 20]),
                    recovery_taproot_address: Address::p2tr(
                        &SECP,
                        actor.xonly_pk,
                        None,
                        paramset.network,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            vec![actor.xonly_pk],
            test_security_council(config),
        )
        .unwrap();
        let mut ctx = KickoffSharedContext::for_deposit(paramset, operator.clone(), deposit_data)
            .unwrap()
            .for_kickoff(KickoffData::new(actor.xonly_pk, kickoff_id))
            .unwrap();
        let mut tx = build_tx(&mut ctx, TransactionType::Kickoff(kickoff_id)).unwrap();
        actor.sign_schnorr(&mut tx, None).unwrap();
        tx.ensure_fully_signed().unwrap().into_transaction()
    }

    /// Regression test for the setup-blinding exploit: an operator that moved past Round(0) while
    /// leaving `Kickoff(0, 0)` unspent and mines a 1-conf dummy kickoff right before setup must be
    /// `Rejected` for the unfinalized connector spend, and for the kickoff itself once finalized
    /// (never `Clean`).
    #[tokio::test]
    async fn unfinalized_kickoff_on_ended_round_is_rejected() {
        let case = setup_ended_round_zero_with_open_slot(21).await;
        let paramset = case.config.protocol_paramset();
        let r0 = RoundIdx::new(0);

        case.rpc
            .mine_blocks(u64::from(paramset.timelock_to_ready_to_reimburse))
            .await
            .unwrap();
        let rtr_0 = sign_round_tx(
            &case.actor,
            &case.operator,
            paramset,
            TransactionType::ReadyToReimburse(r0),
        );
        mine_raw_txs(&case.rpc, &[&rtr_0]).await;

        case.rpc
            .mine_blocks(u64::from(paramset.timelock_to_round))
            .await
            .unwrap();
        let round_1 = sign_round_tx(
            &case.actor,
            &case.operator,
            paramset,
            TransactionType::Round(RoundIdx::new(1)),
        );
        mine_raw_txs(&case.rpc, &[&round_1]).await;
        case.rpc
            .mine_blocks(u64::from(case.config.finality_depth.get()))
            .await
            .unwrap();

        // While Kickoff(0, 0) is still unspent, collateral inspection rejects immediately.
        let valid = ValidKickoffs::default();
        assert!(matches!(
            check_operator_history(
                &case.rpc,
                &case.citrea,
                &case.config,
                &case.operator,
                &valid
            )
            .await
            .unwrap(),
            OperatorHistory::Rejected(_)
        ));

        // Operator mines a 1-conf dummy malicious kickoff on Round(0).Kickoff(0) right before setup.
        let dummy_kickoff = sign_dummy_kickoff_tx(
            &case.actor,
            &case.operator,
            &case.config,
            KickoffId::new(r0, KickoffSlot::Regular(0)),
        );
        mine_raw_txs(&case.rpc, &[&dummy_kickoff]).await;

        let OperatorHistory::Rejected(reason) = check_operator_history(
            &case.rpc,
            &case.citrea,
            &case.config,
            &case.operator,
            &valid,
        )
        .await
        .unwrap() else {
            panic!("an unfinalized connector spend of an ended round must be rejected");
        };
        assert!(
            reason.contains("collateral is not usable")
                && reason.contains("has no finalized spend"),
            "{reason}"
        );

        // Once finalized, the dummy kickoff is classified as Malicious and permanently rejected.
        case.rpc
            .mine_blocks(u64::from(case.config.finality_depth.get() - 1))
            .await
            .unwrap();
        let OperatorHistory::Rejected(reason) = check_operator_history(
            &case.rpc,
            &case.citrea,
            &case.config,
            &case.operator,
            &valid,
        )
        .await
        .unwrap() else {
            panic!("a finalized malicious kickoff must be rejected");
        };
        assert!(
            reason.contains(&format!("sent kickoff {}", dummy_kickoff.compute_txid())),
            "{reason}"
        );
    }

    /// Regression test for the 1-conf burn + `< F` reorg exploit: an ended round whose connector
    /// burn is not yet finalized must return `Rejected` until it reaches `finality_depth`, and
    /// `Clean` thereafter.
    #[tokio::test]
    async fn unfinalized_burn_on_ended_round_is_rejected_then_clean() {
        let case = setup_ended_round_zero_with_open_slot(22).await;
        let paramset = case.config.protocol_paramset();
        let r0 = RoundIdx::new(0);
        case.rpc
            .mine_blocks(u64::from(case.config.finality_depth.get()))
            .await
            .unwrap();

        // Mine a 1-conf burn of the remaining Kickoff(0, 0) connector at current tip.
        let last_burn = sign_round_tx(
            &case.actor,
            &case.operator,
            paramset,
            TransactionType::BurnUnusedKickoffConnectors(
                r0,
                vec![KickoffSlot::Regular(0).connector()],
            ),
        );
        mine_raw_txs(&case.rpc, &[&last_burn]).await;

        let valid = ValidKickoffs::default();
        assert!(matches!(
            check_operator_history(
                &case.rpc,
                &case.citrea,
                &case.config,
                &case.operator,
                &valid
            )
            .await
            .unwrap(),
            OperatorHistory::Rejected(_)
        ));

        case.rpc
            .mine_blocks(u64::from(case.config.finality_depth.get() - 1))
            .await
            .unwrap();
        assert_eq!(
            check_operator_history(
                &case.rpc,
                &case.citrea,
                &case.config,
                &case.operator,
                &valid
            )
            .await
            .unwrap(),
            OperatorHistory::Clean
        );
    }

    /// An unfinalized kickoff in the current open round (before `EndRound`) does not block setup:
    /// the watchtower's kickoff watcher catches it once it finalizes. Once it finalizes, a
    /// malicious kickoff is rejected.
    #[tokio::test]
    async fn unfinalized_kickoff_on_open_round_is_clean_until_finalized() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let citrea = MockCitreaClient::from_config(&config).await.unwrap();
        let paramset = config.protocol_paramset();

        let sk = SecretKey::from_slice(&[23; 32]).unwrap();
        let actor = Actor::new(sk, paramset.network);
        let coll_addr = create_taproot_address(&[], Some(actor.xonly_pk), paramset.network).0;
        let coll_outpoint = rpc
            .send_to_address(&coll_addr, paramset.collateral_funding_amount)
            .await
            .unwrap();
        rpc.mine_blocks(u64::from(config.finality_depth.get()))
            .await
            .unwrap();

        let operator = OperatorBuildData::presigning(actor.xonly_pk, coll_outpoint);
        let r0 = RoundIdx::new(0);
        let round_0 = sign_round_tx(&actor, &operator, paramset, TransactionType::Round(r0));
        let dummy_kickoff = sign_dummy_kickoff_tx(
            &actor,
            &operator,
            &config,
            KickoffId::new(r0, KickoffSlot::Regular(0)),
        );
        mine_raw_txs(&rpc, &[&round_0, &dummy_kickoff]).await;

        let valid = ValidKickoffs::default();
        assert_eq!(
            check_operator_history(&rpc, &citrea, &config, &operator, &valid)
                .await
                .unwrap(),
            OperatorHistory::Clean,
            "an unfinalized kickoff in an open round must not block setup"
        );

        rpc.mine_blocks(u64::from(config.finality_depth.get() - 1))
            .await
            .unwrap();
        let OperatorHistory::Rejected(reason) =
            check_operator_history(&rpc, &citrea, &config, &operator, &valid)
                .await
                .unwrap()
        else {
            panic!("once finalized, a malicious kickoff in an open round must be rejected");
        };
        assert!(
            reason.contains(&format!("sent kickoff {}", dummy_kickoff.compute_txid())),
            "{reason}"
        );
    }
}
