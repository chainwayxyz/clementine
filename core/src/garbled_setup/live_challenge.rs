//! Which freezes still hold an operator at a round's ReadyToReimburse.
//!
//! `Slash` needs two inputs at once (`crate::protocol::tx::slash`): the collateral, and the freeze
//! output of the round's `FreezeRound`, spent through the presigned 2-of-2 operator+watchtower
//! leaf. In
//! ReadyToReimburse that is possible after the short `ready_to_reimburse_slash_timelock`; in Round
//! and EndRound only after `round_slash_timelock`, which is longer than any challenge the operator
//! can settle. Keeping the collateral out of a round's ReadyToReimburse output while a freeze of
//! that round is live is what keeps the collateral unreachable, so this answer decides whether the
//! operator may move its collateral on.
//!
//! The answer comes from Bitcoin rather than from the challenge state machines, so that anything
//! holding a `Database` and an RPC can ask it, including a duty handler running some time after the
//! state machine that queued it.

use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;

use crate::config::protocol::ProtocolParamset;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::protocol::ids::{RoundIdx, TransactionType};
use crate::protocol::tx::freeze_round::FreezeRoundOutput;
use crate::protocol::{build_tx, ChallengePathBuildContext};
use clementine_extended_rpc::ExtendedBitcoinRpc;

/// How far the local Bitcoin node may trail the public chain before it is not trusted.
const MAX_LOCAL_BITCOIN_RPC_TIP_LAG: u32 = 3;

/// The finalized height to judge settlement against, cross-checked against mempool.space.
///
/// A caller with no state manager context must not trust the local node's tip on its own. This
/// guard reads existence from the local node, so a node that lags or is eclipsed reports a
/// FreezeRound that exists on the public chain as never created, which reads as settled. The
/// cross-check makes that case an error instead, and every caller treats an error as live.
///
pub async fn cross_checked_finalized_height(
    rpc: &ExtendedBitcoinRpc,
    config: &BridgeConfig,
) -> Result<u32, BridgeError> {
    let finality_depth = config.finality_depth;
    let chain_tip = rpc
        .cross_checked_chain_height(MAX_LOCAL_BITCOIN_RPC_TIP_LAG)
        .await?;

    finality_depth
        .latest_finalized_height(chain_tip)
        .ok_or_else(|| {
            BridgeError::from(eyre::eyre!(
                "Bitcoin chain tip {chain_tip} has not reached finality depth {finality_depth}"
            ))
        })
}

/// Whether `operator_xonly_pk` has a confirmed `FreezeRound` of `round` whose freeze output has
/// no confirmed spend at or below `finalized_height`.
///
/// Ignores mempool `FreezeRound`s (covered by race C9 in `docs/timelocks.md`) and requires freeze
/// settlement to be finalized. Callers must treat errors as live and retry.
pub async fn operator_has_live_round_freeze(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    operator_xonly_pk: XOnlyPublicKey,
    round: RoundIdx,
    finalized_height: u32,
) -> Result<bool, BridgeError> {
    let mut freezes = Vec::new();
    for state in db
        .get_operator_garbled_setup_states(None, operator_xonly_pk)
        .await?
    {
        let mut ctx =
            ChallengePathBuildContext::new(paramset, state.to_challenge_path_build_data());
        let freeze_round = build_tx(&mut ctx, TransactionType::FreezeRound(round))?;
        freezes.push((
            *state.source_outpoint(),
            freeze_round.transaction().input[0].previous_output,
            freeze_round.txid(),
            *freeze_round
                .get_spendable_output(FreezeRoundOutput::Freeze)?
                .get_prev_outpoint(),
        ));
    }

    let outpoints = freezes
        .iter()
        .flat_map(|&(_, freeze_source, _, freeze)| [freeze_source, freeze])
        .collect::<Vec<_>>();
    let spenders = rpc.confirmed_spender_refs(&outpoints, None).await?;
    for (source_outpoint, freeze_source, freeze_round_txid, freeze) in freezes {
        // The FreezeRound of this round is live once it is the confirmed active-chain spender of
        // the freeze source.
        if spenders.get(&freeze_source).map(|spend| spend.txid) != Some(freeze_round_txid) {
            continue;
        }
        if spenders
            .get(&freeze)
            .is_some_and(|spend| spend.height <= finalized_height)
        {
            continue;
        }
        tracing::info!(
            %operator_xonly_pk,
            %source_outpoint,
            %freeze,
            %round,
            "Operator has a live freeze"
        );
        return Ok(true);
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use bitcoin::Amount;
    use bitcoincore_rpc::RpcApi as _;
    use clementine_extended_rpc::Spender;

    use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};

    /// The spenders the guard reads, over a real chain.
    ///
    /// A freeze counts as settled only for a spend confirmed at or below the finalized height, so
    /// a mempool spend must come back without a height, and an outpoint nobody spent, or nobody
    /// created, must not come back at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn spenders_tell_mempool_from_confirmed() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let never_created = bitcoin::OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()),
            vout: 0,
        };
        let address = rpc.get_new_wallet_address().await.unwrap();
        let outpoint = rpc
            .send_to_address(&address, Amount::from_sat(100_000))
            .await
            .unwrap();
        rpc.mine_blocks(1).await.unwrap();
        assert!(
            rpc.spenders_including_mempool(&[never_created, outpoint])
                .await
                .unwrap()
                .is_empty(),
            "an unspent or never created outpoint has no spender"
        );

        // Spend it, but leave the spend in the mempool.
        let spend_address = rpc.get_new_wallet_address().await.unwrap();
        let spend = bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: spend_address.script_pubkey(),
            }],
        };
        let signed = rpc
            .sign_raw_transaction_with_wallet(&spend, None, None)
            .await
            .unwrap();
        assert!(
            signed.complete,
            "wallet must sign the spend: {:?}",
            signed.errors
        );
        let spend_txid = rpc
            .send_raw_transaction(&signed.transaction().unwrap())
            .await
            .unwrap();
        assert!(
            matches!(
                rpc.spenders_including_mempool(&[outpoint]).await.unwrap().get(&outpoint),
                Some(Spender::Mempool(txid)) if *txid == spend_txid
            ),
            "a mempool spend has no height"
        );

        rpc.mine_blocks(1).await.unwrap();
        let height = rpc.get_current_chain_height().await.unwrap();
        assert!(
            matches!(
                rpc.spenders_including_mempool(&[outpoint]).await.unwrap().get(&outpoint),
                Some(Spender::Confirmed(spend)) if spend.txid == spend_txid && spend.height == height
            ),
            "a confirmed spend carries its height"
        );
    }

    /// A FreezeRound that confirmed, was reorged out and then lost to a conflicting spend is not
    /// the freeze source's spender anymore, so it does not read as created.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_spender_only_in_a_stale_block_is_not_reported() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let address = rpc.get_new_wallet_address().await.unwrap();
        let created = rpc
            .send_to_address(&address, Amount::from_sat(100_000))
            .await
            .unwrap();
        let spent = rpc
            .get_raw_transaction(&created.txid, None)
            .await
            .unwrap()
            .input[0]
            .previous_output;
        let block = rpc.mine_blocks(1).await.unwrap()[0];

        rpc.invalidate_block(&block).await.unwrap();
        let replacement = rpc
            .bump_fee(&created.txid, None)
            .await
            .unwrap()
            .txid
            .expect("bumpfee returns the replacement txid");
        rpc.mine_blocks(1).await.unwrap();
        assert_eq!(
            rpc.spenders_including_mempool(&[spent])
                .await
                .unwrap()
                .get(&spent)
                .map(Spender::txid),
            Some(replacement),
            "only the replacement spends the outpoint on the active chain"
        );
    }

    /// A persisted setup from an older `bridge_version` must not make the live-freeze guard fail
    /// after an upgrade: it must still build the old setup's `CircuitGenerated` and `FreezeRound`
    /// using the setup's recorded `bridge_version`, report no live freeze when none is broadcast,
    /// and detect a live freeze if one is broadcast.
    #[tokio::test(flavor = "multi_thread")]
    async fn older_bridge_version_setup_is_checked_without_error() {
        use super::operator_has_live_round_freeze;
        use crate::config::SecurityCouncil;
        use crate::database::Database;
        use crate::garbled_setup::circuit_generated::{complete_circuit_generated, sign_source};
        use crate::garbled_setup::protocol::{GarbledSetupIdentity, GarbledSetupParticipantRole};
        use crate::garbled_setup::test_helpers::{
            actor, test_setup_entropy, watchtower_winternitz_pk,
        };
        use crate::protocol::ids::{RoundIdx, TransactionType};
        use crate::protocol::{build_tx, ChallengePathBuildContext};

        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();
        let paramset = config.protocol_paramset();

        let operator = actor(31);
        let watchtower = actor(32);
        let old_version = paramset
            .bridge_version
            .checked_sub(1)
            .expect("bridge_version > 0");
        let old_identity = GarbledSetupIdentity::new(
            old_version,
            operator.xonly_pk,
            watchtower.xonly_pk,
            bitcoin::OutPoint::default(),
            SecurityCouncil::new(vec![operator.xonly_pk], 1).unwrap(),
        );
        let source_txout = old_identity.source_script_txout(paramset.challenge_source_utxo_value);
        let source_addr =
            bitcoin::Address::from_script(&source_txout.script_pubkey, paramset.network).unwrap();
        let source_outpoint = rpc
            .send_to_address(&source_addr, source_txout.value)
            .await
            .unwrap();
        rpc.mine_blocks(1).await.unwrap();

        let old_setup = old_identity.with_source(source_outpoint);
        db.upsert_garbled_setup_state_intro(
            None,
            &old_setup.identity,
            &old_setup.source_utxo(paramset),
            GarbledSetupParticipantRole::Operator.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();
        let winternitz_pk = watchtower_winternitz_pk(&watchtower, &old_setup);
        db.update_garbled_setup_state_setup_keys(
            None,
            source_outpoint,
            &winternitz_pk,
            &watchtower.xonly_pk,
        )
        .await
        .unwrap();
        db.update_garbled_setup_state_burn_seed(None, source_outpoint, [9u8; 32])
            .await
            .unwrap();
        db.update_garbled_setup_state_disprove_hashes(None, source_outpoint, &[[7u8; 20]])
            .await
            .unwrap();
        let circuit_generated = complete_circuit_generated(
            paramset,
            &old_setup,
            &winternitz_pk,
            sign_source(paramset, &old_setup, &winternitz_pk, &operator).unwrap(),
            sign_source(paramset, &old_setup, &winternitz_pk, &watchtower).unwrap(),
        )
        .unwrap();
        db.mark_garbled_setup_state_completed_tx(None, &old_setup, &circuit_generated)
            .await
            .unwrap();

        let round = RoundIdx::new(0);
        let tip = rpc.get_current_chain_height().await.unwrap();
        let finalized_height = config
            .finality_depth
            .latest_finalized_height(tip)
            .unwrap_or(0);
        assert!(
            !operator_has_live_round_freeze(
                &db,
                &rpc,
                paramset,
                operator.xonly_pk,
                round,
                finalized_height,
            )
            .await
            .expect("older bridge_version setup must not error"),
            "no FreezeRound has been broadcast yet"
        );

        // Mine old-version CircuitGenerated and FreezeRound(0) and verify it reads as live.
        let mine_tx = |tx: bitcoin::Transaction| {
            let rpc = rpc.clone();
            async move {
                let addr = rpc.get_new_wallet_address().await.unwrap();
                let hex = bitcoin::consensus::encode::serialize_hex(&tx);
                let _: serde_json::Value = rpc
                    .call(
                        "generateblock",
                        &[
                            serde_json::json!(addr.to_string()),
                            serde_json::json!([hex]),
                        ],
                    )
                    .await
                    .unwrap();
            }
        };
        mine_tx(circuit_generated).await;
        let persisted = db
            .get_operator_garbled_setup_states(None, operator.xonly_pk)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mut ctx =
            ChallengePathBuildContext::new(paramset, persisted.to_challenge_path_build_data());
        let mut freeze_round = build_tx(&mut ctx, TransactionType::FreezeRound(round)).unwrap();
        let freeze_source = freeze_round.transaction().input[0].previous_output;
        let anchor_output = freeze_round
            .get_spendable_output(crate::protocol::tx::freeze_round::FreezeRoundOutput::Anchor)
            .unwrap();
        let anchor_outpoint = *anchor_output.get_prev_outpoint();
        let anchor_prevout = bitcoincore_rpc::json::SignRawTransactionInput {
            txid: anchor_outpoint.txid,
            vout: anchor_outpoint.vout,
            script_pub_key: anchor_output.get_prevout().script_pubkey.clone(),
            redeem_script: None,
            amount: Some(anchor_output.get_prevout().value),
        };
        watchtower.sign_schnorr(&mut freeze_round, None).unwrap();
        let freeze_round_tx = freeze_round
            .ensure_fully_signed()
            .unwrap()
            .into_transaction();

        // Put FreezeRound into the mempool via a 1p1c V3 CPFP child on its P2A anchor.
        let fee_addr = rpc.get_new_wallet_address().await.unwrap();
        let fee_outpoint = rpc
            .send_to_address(&fee_addr, Amount::from_sat(100_000))
            .await
            .unwrap();
        rpc.mine_blocks(1).await.unwrap();
        let cpfp_dest = rpc.get_new_wallet_address().await.unwrap();
        let cpfp_child = bitcoin::Transaction {
            version: crate::constants::V3,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                bitcoin::TxIn {
                    previous_output: anchor_outpoint,
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: bitcoin::Witness::new(),
                },
                bitcoin::TxIn {
                    previous_output: fee_outpoint,
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: bitcoin::Witness::new(),
                },
            ],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: cpfp_dest.script_pubkey(),
            }],
        };
        let signed_child = rpc
            .sign_raw_transaction_with_wallet(&cpfp_child, Some(&[anchor_prevout]), None)
            .await
            .unwrap()
            .transaction()
            .unwrap();
        let pkg = rpc
            .submit_package(&[&freeze_round_tx, &signed_child], Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(
            matches!(
                rpc.spenders_including_mempool(&[freeze_source])
                    .await
                    .unwrap()
                    .get(&freeze_source),
                Some(Spender::Mempool(txid)) if *txid == freeze_round_tx.compute_txid()
            ),
            "FreezeRound must be in the mempool before confirmation: {pkg:?}"
        );
        let tip = rpc.get_current_chain_height().await.unwrap();
        let finalized_height = config
            .finality_depth
            .latest_finalized_height(tip)
            .unwrap_or(0);
        assert!(
            !operator_has_live_round_freeze(
                &db,
                &rpc,
                paramset,
                operator.xonly_pk,
                round,
                finalized_height,
            )
            .await
            .expect("mempool-only freeze check must succeed"),
            "a mempool-only FreezeRound must not block ReadyToReimburse"
        );

        rpc.mine_blocks(1).await.unwrap();

        let tip = rpc.get_current_chain_height().await.unwrap();
        let finalized_height = config
            .finality_depth
            .latest_finalized_height(tip)
            .unwrap_or(0);
        assert!(
            operator_has_live_round_freeze(
                &db,
                &rpc,
                paramset,
                operator.xonly_pk,
                round,
                finalized_height,
            )
            .await
            .expect("live old-version freeze check must succeed"),
            "a confirmed FreezeRound from an older bridge_version setup must still block ReadyToReimburse"
        );
    }
}
