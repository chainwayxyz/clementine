//! # Clementine related functions to do common operations

use crate::citrea::{CitreaClient, CitreaClientT};
use crate::config::BridgeConfig;
#[cfg(all(test, feature = "integration-tests"))]
use crate::config::WatchtowerKickoffClaimProofOverrideForTesting;
use crate::database::Database;
use crate::proto::clementine_operator_client::ClementineOperatorClient;
use crate::proto::{Empty, OptimisticWithdrawParams, WithdrawParams, WithdrawParamsWithSig};
#[cfg(feature = "integration-tests")]
use crate::proto::{
    FeeType, KickoffId, KickoffSlotKind, RawSignedTx, SendTxRequest, TransactionRequest,
};
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::kickoff::KickoffOutput;
use crate::protocol::tx::move_to_vault::{self, MoveToVaultOutput};
#[cfg(feature = "integration-tests")]
use crate::states::garbled_challenge::GarbledChallengeStateMachine;
#[cfg(feature = "integration-tests")]
use crate::states::machine::StateMachine;
use crate::test::common::citrea::CitreaE2EData;
#[cfg(feature = "integration-tests")]
use crate::test::common::mine_once_after_in_mempool;
use crate::test::common::mining::TestRpcExtensions as _;
#[cfg(feature = "integration-tests")]
use crate::test::common::tx_utils::get_tx_from_signed_txs_with_type;
use crate::test::common::tx_utils::{
    ensure_tx_onchain_while_synced, get_txid_where_utxo_is_spent_while_synced,
};
use crate::test::sign::sign_withdrawal_verification_signature;
#[cfg(feature = "integration-tests")]
use crate::tx_sender::TxSenderClient;
use crate::utils::TxMetadata;
use crate::withdrawal::{OperatorWithdrawalMessage, OptimisticPayoutMessage};
use bitcoin::hashes::Hash as _;
use bitcoin::Transaction;
use bitcoin::{taproot, OutPoint, TxOut, Txid, XOnlyPublicKey};
#[cfg(feature = "integration-tests")]
use bitcoincore_rpc::RpcApi;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
#[cfg(feature = "integration-tests")]
use clementine_primitives::SECP;
use eyre::Context;
use std::str::FromStr;
use std::time::Duration;
#[cfg(feature = "integration-tests")]
use tx_sender_types::FeePayingType;

use super::test_actors::TestActors;
use super::tx_utils::ensure_outpoint_spent_while_synced;
use super::E2E_TEST_TIMEOUT;

const QUEUED_KICKOFF_POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Clone, Copy)]
enum QueuedKickoffLookup {
    Payout(Txid),
    Deposit(OutPoint),
}

/// Creates operator 0's canonical round and extended-round transactions.
#[cfg(feature = "integration-tests")]
async fn create_round_with_extended_round<C: CitreaClientT>(
    config: &BridgeConfig,
    actors: &TestActors<C>,
    deposit_outpoint: OutPoint,
    round: crate::protocol::ids::RoundIdx,
) -> eyre::Result<(Transaction, Transaction)> {
    let (_, operator_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let slot_index = crate::protocol::signed_extended_kickoff_indices(
        config.protocol_paramset(),
        deposit_outpoint,
        operator_xonly_pk,
        round,
    )
    .first()
    .copied()
    .ok_or_else(|| eyre::eyre!("deposit must sign at least one extended kickoff"))?;

    let signed_txs = actors
        .get_operator_client_by_index(0)
        .internal_create_signed_txs(TransactionRequest {
            deposit_outpoint: Some(deposit_outpoint.into()),
            kickoff_id: Some(KickoffId {
                round_idx: round
                    .into_u32()
                    .wrap_err("test round index does not fit u32")?,
                operator_xonly_pk: operator_xonly_pk.serialize().to_vec(),
                slot_index: slot_index as u32,
                slot_kind: KickoffSlotKind::Extended as i32,
            }),
        })
        .await?
        .into_inner();
    let round_tx = get_tx_from_signed_txs_with_type(&signed_txs, TransactionType::Round(round))
        .wrap_err("signed transaction response is missing the round tx")?;
    let extended_round_tx =
        get_tx_from_signed_txs_with_type(&signed_txs, TransactionType::ExtendedRound(round))
            .wrap_err("signed transaction response is missing the extended-round tx")?;
    Ok((round_tx, extended_round_tx))
}

/// Queues all transactions through the aggregator, then mines until all confirm.
#[cfg(feature = "integration-tests")]
pub async fn send_transactions_while_synced<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
    transactions: &[(&str, &Transaction)],
) -> eyre::Result<()> {
    let mut aggregator = actors.get_aggregator();
    let mut pending = Vec::with_capacity(transactions.len());
    for &(name, tx) in transactions {
        aggregator
            .internal_send_tx(SendTxRequest {
                raw_tx: Some(RawSignedTx {
                    raw_tx: bitcoin::consensus::serialize(tx),
                }),
                fee_type: FeeType::Cpfp as i32,
            })
            .await
            .wrap_err_with(|| format!("failed to queue the {name} tx"))?;
        pending.push((name, tx.compute_txid()));
    }

    for (name, txid) in pending {
        ensure_tx_onchain_while_synced(rpc, txid, actors, e2e)
            .await
            .wrap_err_with(|| format!("{name} tx did not confirm"))?;
        tracing::info!(%txid, name, "queued tx confirmed");
    }
    Ok(())
}

/// Builds an externally signed round-chain transaction of operator 0.
pub async fn create_signed_operator_round_tx<C: CitreaClientT>(
    config: &BridgeConfig,
    actors: &TestActors<C>,
    tx_type: TransactionType,
) -> eyre::Result<Transaction> {
    use crate::actor::Actor;
    use crate::protocol::{build_tx, RoundBuildContext};

    let operator_data = actors.get_operator_data(0).await?;
    let mut round_context = RoundBuildContext::new(
        config.protocol_paramset(),
        operator_data.presigning_build_data(),
    );
    let mut tx = build_tx(&mut round_context, tx_type)?;
    let operator = actors
        .get_operator_by_index(0)
        .ok_or_else(|| eyre::eyre!("operator 0 is missing"))?;
    let actor = Actor::new(operator.secret_key, config.protocol_paramset().network);
    actor.sign_schnorr(&mut tx, None)?;
    Ok(tx.ensure_fully_signed()?.into_transaction())
}

/// Builds an externally signed transaction that burns the selected kickoff connectors.
pub async fn create_signed_kickoff_connector_burn<C: CitreaClientT>(
    config: &BridgeConfig,
    actors: &TestActors<C>,
    round: crate::protocol::ids::RoundIdx,
    connectors: Vec<crate::protocol::ids::KickoffConnector>,
) -> eyre::Result<Transaction> {
    create_signed_operator_round_tx(
        config,
        actors,
        TransactionType::BurnUnusedKickoffConnectors(round, connectors),
    )
    .await
}

/// Makes operator 0 rush its collateral into the next round right after `kickoff_tx`, like a
/// malicious operator that skips its live-challenge guard.
///
/// Burns every other connector of `round`, then queues EndRound, ReadyToReimburse, and the next
/// Round, each sent as soon as its timelock allows. Returns the next Round transaction.
#[cfg(feature = "integration-tests")]
pub async fn rush_to_next_round<C: CitreaClientT>(
    config: &BridgeConfig,
    actors: &TestActors<C>,
    round: crate::protocol::ids::RoundIdx,
    kickoff_tx: &Transaction,
) -> eyre::Result<Transaction> {
    use crate::protocol::ids::KickoffConnector;
    use crate::protocol::tx::round::RoundOutput;

    let num_kickoffs = config.protocol_paramset().num_kickoffs_per_round;
    let round_spec = crate::protocol::tx::round::spec(num_kickoffs);
    let kickoff_vout = kickoff_tx.input[0].previous_output.vout as usize;
    // An unspent connector lets a watchtower slash the EndRound collateral with UnspentKickoff.
    let unused_connectors = (0..num_kickoffs)
        .filter(|&idx| round_spec.output_index(&RoundOutput::Kickoff(idx)) != Some(kickoff_vout))
        .map(KickoffConnector::Regular)
        .chain((0..num_kickoffs).map(KickoffConnector::Reimburse))
        .chain([KickoffConnector::ExtendedRoundGenerator])
        .collect();

    let next_round_tx =
        create_signed_operator_round_tx(config, actors, TransactionType::Round(round.next_round()))
            .await?;
    let txs = [
        create_signed_kickoff_connector_burn(config, actors, round, unused_connectors).await?,
        create_signed_operator_round_tx(config, actors, TransactionType::EndRound(round)).await?,
        create_signed_operator_round_tx(config, actors, TransactionType::ReadyToReimburse(round))
            .await?,
        next_round_tx.clone(),
    ];
    let mut aggregator = actors.get_aggregator();
    for tx in &txs {
        aggregator
            .internal_send_tx(SendTxRequest {
                raw_tx: Some(RawSignedTx {
                    raw_tx: bitcoin::consensus::serialize(tx),
                }),
                fee_type: FeeType::Cpfp as i32,
            })
            .await?;
    }
    Ok(next_round_tx)
}

/// Starts a round and burns every regular kickoff connector, so the operator opens the round's
/// extended round on its next kickoff request. Returns the txid of that extended round.
#[cfg(feature = "integration-tests")]
pub async fn start_round_and_burn_regular_kickoffs<C: CitreaClientT>(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
    deposit_outpoint: OutPoint,
    round: crate::protocol::ids::RoundIdx,
) -> eyre::Result<Txid> {
    use crate::protocol::ids::KickoffConnector;

    if !config
        .operator_config()?
        .opens_extended_round(config.protocol_paramset())
    {
        return Err(eyre::eyre!(
            "END_ROUND_AFTER_NUM_KICKOFFS must exceed the regular kickoffs per round"
        ));
    }

    let (round_tx, extended_round_tx) =
        create_round_with_extended_round(config, actors, deposit_outpoint, round).await?;
    let regular_connectors = (0..config.protocol_paramset().num_kickoffs_per_round)
        .map(KickoffConnector::Regular)
        .collect::<Vec<_>>();
    if regular_connectors.is_empty() {
        return Err(eyre::eyre!(
            "extended-round test requires at least one regular kickoff connector"
        ));
    }
    let burn_tx =
        create_signed_kickoff_connector_burn(config, actors, round, regular_connectors).await?;

    send_transactions_while_synced(
        rpc,
        actors,
        e2e,
        &[("round", &round_tx), ("regular kickoff burn", &burn_tx)],
    )
    .await?;
    // The operator must see the burn finalized before the next kickoff request, otherwise it
    // assigns that request a burned regular connector.
    let finality_depth = config.finality_depth.get();
    rpc.mine_blocks_while_synced(u64::from(finality_depth) + 2, actors, e2e)
        .await?;
    Ok(extended_round_tx.compute_txid())
}

/// Queues a kickoff request for `deposit_outpoint` on the given operator, the way the operator
/// itself would after detecting a payout.
///
/// This only injects the request. It is not evidence that a payout was finalized on Citrea, and it
/// skips the payout detection the operator normally performs first.
pub async fn inject_operator_kickoff_request<C: CitreaClientT>(
    actors: &TestActors<C>,
    operator_index: usize,
    deposit_outpoint: OutPoint,
) -> eyre::Result<()> {
    let (db, operator_xonly_pk) = actors
        .get_operator_db_and_xonly_pk_by_index(operator_index)
        .await;
    let paramset = actors
        .get_operator_by_index(operator_index)
        .ok_or_else(|| eyre::eyre!("operator index {operator_index} is not configured"))?
        .config
        .protocol_paramset();

    let mut dbtx = db.begin_transaction().await?;
    let (_, deposit_data) = db
        .get_deposit_data(Some(&mut dbtx), deposit_outpoint)
        .await?
        .ok_or_else(|| eyre::eyre!("deposit data not found for {deposit_outpoint}"))?;
    let move_to_vault_txid = deposit_data.calc_move_txid(paramset)?;
    crate::events::dispatch(
        &mut dbtx,
        crate::events::SystemEvent::NewKickoffRequest {
            operator_xonly_pk,
            move_to_vault_txid,
            deposit_data,
        },
    )
    .await?;
    dbtx.commit().await?;

    Ok(())
}

pub async fn get_queued_kickoff_txid_for_payout_txid(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    payout_txid: Txid,
) -> eyre::Result<Option<Txid>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT payout.withdrawal_outpoint, deposit.deposit_outpoint
         FROM operator_withdrawals payout
         JOIN deposits deposit
           ON deposit.move_to_vault_txid = payout.tracked_move_txid
         WHERE payout.payout_detected",
    )
    .fetch_all(&db.get_pool())
    .await?;

    let mut candidates = Vec::with_capacity(rows.len());
    for (withdrawal_outpoint, deposit_outpoint) in rows {
        candidates.push((OutPoint::from_str(&withdrawal_outpoint)?, deposit_outpoint));
    }
    let outpoints = candidates
        .iter()
        .map(|(outpoint, _)| *outpoint)
        .collect::<Vec<_>>();
    let spenders = rpc.confirmed_spender_refs(&outpoints, None).await?;
    let Some((_, deposit_outpoint)) = candidates.into_iter().find(|(outpoint, _)| {
        spenders
            .get(outpoint)
            .is_some_and(|spend| spend.txid == payout_txid)
    }) else {
        return Ok(None);
    };

    get_queued_kickoff_txid_for_deposit_outpoint(db, OutPoint::from_str(&deposit_outpoint)?).await
}

pub async fn get_queued_kickoff_txid_for_deposit_outpoint(
    db: &Database,
    deposit_outpoint: OutPoint,
) -> eyre::Result<Option<Txid>> {
    let rows = sqlx::query_as::<_, (Vec<u8>, Option<String>)>(
        "SELECT txid, tx_metadata
         FROM tx_sender_try_to_send_txs
         WHERE tx_metadata IS NOT NULL
         ORDER BY id DESC",
    )
    .fetch_all(&db.get_pool())
    .await?;

    for (txid, tx_metadata) in rows {
        let Some(tx_metadata) = tx_metadata else {
            continue;
        };
        let metadata: Option<TxMetadata> = serde_json::from_str(&tx_metadata)
            .wrap_err_with(|| format!("Failed to decode tx metadata {tx_metadata}"))?;
        let Some(metadata) = metadata else {
            continue;
        };
        let deposit_outpoint_str = deposit_outpoint.to_string();
        if metadata.tags.get("deposit").map(String::as_str) == Some(deposit_outpoint_str.as_str())
            && metadata.tx_type.starts_with("Kickoff(")
        {
            return Ok(Some(Txid::from_slice(&txid)?));
        }
    }

    Ok(None)
}

pub async fn wait_for_kickoff_txid_onchain_for_payout_txid(
    db: &Database,
    payout_txid: Txid,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<impl CitreaClientT>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<Txid, BridgeError> {
    wait_for_kickoff_txid_onchain_for_payout_txid_with_timeout(
        db,
        payout_txid,
        rpc,
        actors,
        e2e,
        E2E_TEST_TIMEOUT,
        QUEUED_KICKOFF_POLL_INTERVAL,
    )
    .await
}

pub async fn wait_for_kickoff_txid_onchain_for_payout_txid_with_timeout<C: CitreaClientT>(
    db: &Database,
    payout_txid: Txid,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Txid, BridgeError> {
    wait_for_kickoff_txid_onchain(
        db,
        QueuedKickoffLookup::Payout(payout_txid),
        rpc,
        actors,
        e2e,
        timeout,
        poll_interval,
    )
    .await
}

pub async fn wait_for_kickoff_txid_onchain_for_deposit_outpoint(
    db: &Database,
    deposit_outpoint: OutPoint,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<impl CitreaClientT>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<Txid, BridgeError> {
    wait_for_kickoff_txid_onchain_for_deposit_outpoint_with_timeout(
        db,
        deposit_outpoint,
        rpc,
        actors,
        e2e,
        E2E_TEST_TIMEOUT,
        QUEUED_KICKOFF_POLL_INTERVAL,
    )
    .await
}

pub async fn wait_for_kickoff_txid_onchain_for_deposit_outpoint_with_timeout<C: CitreaClientT>(
    db: &Database,
    deposit_outpoint: OutPoint,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Txid, BridgeError> {
    wait_for_kickoff_txid_onchain(
        db,
        QueuedKickoffLookup::Deposit(deposit_outpoint),
        rpc,
        actors,
        e2e,
        timeout,
        poll_interval,
    )
    .await
}

async fn wait_for_kickoff_txid_onchain<C: CitreaClientT>(
    db: &Database,
    lookup: QueuedKickoffLookup,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<Txid, BridgeError> {
    let started = std::time::Instant::now();
    loop {
        let txid = match lookup {
            QueuedKickoffLookup::Payout(payout_txid) => {
                get_queued_kickoff_txid_for_payout_txid(db, rpc, payout_txid).await?
            }
            QueuedKickoffLookup::Deposit(deposit_outpoint) => {
                get_queued_kickoff_txid_for_deposit_outpoint(db, deposit_outpoint).await?
            }
        };
        if let Some(txid) = txid {
            ensure_tx_onchain_while_synced(rpc, txid, actors, e2e).await?;
            return Ok(txid);
        }
        if started.elapsed() > timeout {
            return Err(eyre::eyre!("Timed out waiting for kickoff txid to land onchain").into());
        }
        rpc.mine_blocks_while_synced(1, actors, e2e).await?;
        tokio::time::sleep(poll_interval).await;
    }
}

/// Requests the operator to end its current round, once the state manager can act on the request.
///
/// The round state machine drops an end-round request while it has not seen any kickoff connector
/// of the current round spent in a *finalized* block, and the RPC reports success either way. So
/// callers must let the state manager finish processing the kickoffs they just mined, otherwise
/// the request is discarded and the round silently stays open.
pub async fn end_round_after_kickoffs_are_finalized<C: CitreaClientT>(
    mut operator: ClementineOperatorClient<tonic::transport::Channel>,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<(), BridgeError> {
    let finality_depth = actors.aggregator.config.finality_depth.get();
    // `mine_blocks_while_synced` waits for every actor to catch up before it mines each block, so
    // mining past the finality depth is what proves the state manager saw the kickoff spends.
    rpc.mine_blocks_while_synced(u64::from(finality_depth) + 2, actors, e2e)
        .await?;

    operator
        .internal_end_round(Empty {})
        .await
        .wrap_err("Failed to request the operator to end its round")?;

    Ok(())
}

/// Sends a payout tx with given operator for the given withdrawal, starts a kickoff then returns
/// the reimburse connector of the kickoff.
/// operator_xonly_pk and operator_db should match the operator client ClementineOperatorClient
#[allow(clippy::too_many_arguments)]
pub async fn payout_and_start_kickoff(
    mut operator: ClementineOperatorClient<tonic::transport::Channel>,
    operator_xonly_pk: XOnlyPublicKey,
    operator_db: &Database,
    withdrawal_id: u32,
    withdrawal_utxo: &OutPoint,
    payout_txout: &TxOut,
    sig: &taproot::Signature,
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
) -> OutPoint {
    let withdrawal_params = WithdrawParams {
        withdrawal_id,
        input_signature: sig.serialize().to_vec(),
        input_outpoint: Some((*withdrawal_utxo).into()),
        output_script_pubkey: payout_txout.script_pubkey.to_bytes(),
        output_amount: payout_txout.value.to_sat(),
    };
    let verification_signature = sign_withdrawal_verification_signature::<OperatorWithdrawalMessage>(
        &e2e.config,
        withdrawal_params.clone(),
    );

    let verification_signature_str = verification_signature.to_string();

    let withdrawal_response = operator
        .withdraw(WithdrawParamsWithSig {
            withdrawal: Some(withdrawal_params),
            verification_signature: Some(verification_signature_str),
        })
        .await
        .expect("withdrawal must be available through the finalized Citrea checkpoint");
    tracing::info!("Withdrawal response: {:?}", withdrawal_response);

    let payout_txid =
        get_txid_where_utxo_is_spent_while_synced(e2e.rpc, *withdrawal_utxo, actors, Some(e2e))
            .await
            .unwrap();

    e2e.rpc
        .mine_blocks_while_synced(DEFAULT_FINALITY_DEPTH, actors, Some(e2e))
        .await
        .unwrap();

    // wait until payout is handled
    tracing::info!("Waiting until payout is handled");
    let kickoff_txid = wait_for_kickoff_txid_onchain_for_payout_txid(
        operator_db,
        payout_txid,
        e2e.rpc,
        actors,
        Some(e2e),
    )
    .await
    .unwrap();

    tracing::info!(
        "Payout txid: {:?}, kickoff txid: {:?}",
        payout_txid,
        kickoff_txid
    );

    let reimburse_connector = OutPoint {
        txid: kickoff_txid,
        vout: crate::protocol::tx::kickoff::spec()
            .output_index(&KickoffOutput::Reimburse)
            .expect("kickoff reimburse output must exist") as u32,
    };

    tracing::info!("Kickoff confirmed, operator: {:?}", operator_xonly_pk);

    reimburse_connector
}

/// Reimburse a withdrawal with an optimistic payout
/// First it sends an optimistic payout tx request to aggregator, then it ensures the btc in vault is spent.
#[allow(clippy::too_many_arguments)]
pub async fn reimburse_with_optimistic_payout(
    actors: &TestActors<CitreaClient>,
    withdrawal_id: u32,
    withdrawal_utxo: &OutPoint,
    payout_txout: &TxOut,
    sig: &taproot::Signature,
    e2e: &CitreaE2EData<'_>,
    move_txid: Txid,
) -> eyre::Result<()> {
    let mut aggregator = actors.get_aggregator();

    let withdrawal_params = WithdrawParams {
        withdrawal_id,
        input_signature: sig.serialize().to_vec(),
        input_outpoint: Some(withdrawal_utxo.to_owned().into()),
        output_script_pubkey: payout_txout.script_pubkey.to_bytes(),
        output_amount: payout_txout.value.to_sat(),
    };

    let verification_signature = sign_withdrawal_verification_signature::<OptimisticPayoutMessage>(
        &e2e.config,
        withdrawal_params.clone(),
    );

    let verification_signature_str = verification_signature.to_string();

    aggregator
        .optimistic_payout(OptimisticWithdrawParams {
            withdrawal: Some(withdrawal_params),
            verification_signature: Some(verification_signature_str),
        })
        .await?;

    // ensure the btc in vault is spent
    ensure_outpoint_spent_while_synced(
        e2e.rpc,
        OutPoint {
            txid: move_txid,
            vout: move_to_vault::spec()
                .output_index(&MoveToVaultOutput::DepositInMove)
                .expect("move to vault deposit output must exist") as u32,
        },
        actors,
        Some(e2e),
    )
    .await?;

    Ok(())
}

#[cfg(feature = "integration-tests")]
#[derive(sqlx::FromRow)]
struct GarbledSetupEvaluatorDataSize {
    evaluator_data_bytes: Option<i32>,
}

#[cfg(feature = "integration-tests")]
pub async fn print_garbled_challenge_sizes<C: CitreaClientT>(
    actors: &TestActors<C>,
    rpc: &ExtendedBitcoinRpc,
    challenged_pair: (usize, usize),
) -> eyre::Result<()> {
    let operator = actors
        .get_operator_by_index(challenged_pair.0)
        .ok_or_else(|| eyre::eyre!("operator {} not found", challenged_pair.0))?;
    let watchtower = actors
        .get_watchtower_by_index(challenged_pair.1)
        .ok_or_else(|| eyre::eyre!("watchtower {} not found", challenged_pair.1))?;
    let bridge_version = watchtower.config.protocol_paramset().bridge_version;
    let operator_xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
    let watchtower_xonly_pk = watchtower.secret_key.x_only_public_key(&SECP).0;

    let operator_db = Database::new(&operator.config).await?;
    let watchtower_db = Database::new(&watchtower.config).await?;
    let setup_state = match watchtower_db
        .get_garbled_setup_state_for_identity(
            None,
            bridge_version,
            &watchtower.config.security_council,
            operator_xonly_pk,
            watchtower_xonly_pk,
        )
        .await?
    {
        Some(state) => state,
        None => operator_db
            .get_garbled_setup_state_for_identity(
                None,
                bridge_version,
                &operator.config.security_council,
                operator_xonly_pk,
                watchtower_xonly_pk,
            )
            .await?
            .ok_or_else(|| eyre::eyre!("garbled setup state not found"))?,
    };
    let source_outpoint = *setup_state.source_outpoint();
    let txids = match load_garbled_challenge_txids(&watchtower_db, source_outpoint).await? {
        Some(txids) => txids,
        None => load_garbled_challenge_txids(&operator_db, source_outpoint)
            .await?
            .ok_or_else(|| {
                eyre::eyre!("garbled challenge state not found for source {source_outpoint}")
            })?,
    };

    for (name, txid) in txids {
        match rpc.get_raw_transaction(&txid, None).await {
            Ok(tx) => tracing::info!(
                tx_name = name,
                txid = %txid,
                vbytes = tx.weight().to_vbytes_ceil(),
                weight_wu = tx.weight().to_wu(),
                "garbled challenge tx size"
            ),
            Err(err) => tracing::warn!(
                tx_name = name,
                txid = %txid,
                error = ?err,
                "could not load garbled challenge tx from chain"
            ),
        }
    }

    print_garbling_setup_data_sizes("operator", &operator_db, source_outpoint).await?;
    print_garbling_setup_data_sizes("watchtower", &watchtower_db, source_outpoint).await?;
    Ok(())
}

/// Every persisted garbled-challenge machine of one node, rebuilt from its snapshot.
///
/// Typed on purpose: reading the snapshot through the real struct makes a field rename a compile
/// error here instead of a runtime failure deep inside an E2E test.
#[cfg(feature = "integration-tests")]
pub(crate) async fn load_garbled_challenge_machines(
    db: &Database,
) -> eyre::Result<Vec<(String, StateMachine<GarbledChallengeStateMachine>)>> {
    db.load_state_machines(None, "garbled_challenge")
        .await?
        .into_iter()
        .map(|record| {
            let machine = StateMachine::from_snapshot(&record.state_json, record.scanned_through)?;
            Ok((record.machine_key, machine))
        })
        .collect()
}

#[cfg(feature = "integration-tests")]
async fn load_garbled_challenge_txids(
    db: &Database,
    source_outpoint: OutPoint,
) -> eyre::Result<Option<Vec<(&'static str, Txid)>>> {
    let machine_key = source_outpoint.to_string();
    let Some((_, machine)) = load_garbled_challenge_machines(db)
        .await?
        .into_iter()
        .find(|(key, _)| *key == machine_key)
    else {
        return Ok(None);
    };

    let txs = &machine.txs;

    Ok(Some(vec![
        ("CircuitGenerated", txs.circuit_generated.txid()),
        ("PostChallenge", txs.post_challenge.txid()),
        ("Assert", txs.assert.txid()),
        ("AssertTimeout", txs.assert_timeout.txid()),
        ("Disprove", txs.disprove.txid()),
    ]))
}

#[cfg(feature = "integration-tests")]
async fn print_garbling_setup_data_sizes(
    db_name: &str,
    db: &Database,
    source_outpoint: OutPoint,
) -> eyre::Result<()> {
    let setup_state_row_bytes = sqlx::query_scalar::<_, i32>(
        "SELECT pg_column_size(p) AS row_bytes
         FROM garbled_setup_states p
         WHERE source_outpoint = $1;",
    )
    .bind(bitcoin::consensus::encode::serialize(&source_outpoint))
    .fetch_optional(&db.get_pool())
    .await?;

    match setup_state_row_bytes {
        Some(row_bytes) => tracing::info!(
            db = db_name,
            row_bytes,
            "garbled setup state stored row byte size"
        ),
        None => tracing::warn!(db = db_name, "no garbled setup state row found"),
    }

    let presignature_row_bytes = sqlx::query_scalar::<_, i32>(
        "SELECT pg_column_size(p) AS row_bytes
         FROM garbled_setup_assert_presignatures p
         WHERE source_outpoint = $1;",
    )
    .bind(bitcoin::consensus::encode::serialize(&source_outpoint))
    .fetch_optional(&db.get_pool())
    .await?;

    match presignature_row_bytes {
        Some(row_bytes) => tracing::info!(
            db = db_name,
            row_bytes,
            "garbled setup Assert presignature stored row byte size"
        ),
        None => tracing::warn!(
            db = db_name,
            "no garbled setup Assert presignature row found"
        ),
    }

    let evaluator_data = sqlx::query_as::<_, GarbledSetupEvaluatorDataSize>(
        "SELECT
            octet_length(evaluator_data) AS evaluator_data_bytes
         FROM garbled_setup_states
         WHERE source_outpoint = $1;",
    )
    .bind(bitcoin::consensus::encode::serialize(&source_outpoint))
    .fetch_optional(&db.get_pool())
    .await?;

    let evaluator_data_bytes = evaluator_data
        .as_ref()
        .map(|row| i64::from(row.evaluator_data_bytes.unwrap_or_default()))
        .unwrap_or_default();
    tracing::info!(
        db = db_name,
        evaluator_data_bytes,
        "garbled setup evaluator data stored byte size"
    );
    let setup_state_row_bytes = setup_state_row_bytes.map(i64::from).unwrap_or_default();
    let presignature_row_bytes = presignature_row_bytes.map(i64::from).unwrap_or_default();
    tracing::info!(
        db = db_name,
        setup_state_row_bytes,
        presignature_row_bytes,
        evaluator_data_bytes,
        total_row_bytes = setup_state_row_bytes + presignature_row_bytes,
        "garbled setup stored row byte total"
    );
    Ok(())
}

#[cfg(feature = "integration-tests")]
pub struct ChallengeTestSetup {
    pub actors: TestActors<CitreaClient>,
    pub move_txid: Txid,
    pub kickoff_txid: Txid,
    pub kickoff_tx: Transaction,
    pub freeze_round_txid: Txid,
    pub freeze_round_tx: Transaction,
}

/// Common setup for the garbled challenge tests. Does a deposit, registers a withdrawal and starts
/// a kickoff from operator 0, a malicious one if `malicious_kickoff` is set. Then stores that
/// kickoff as the challenge target of watchtower `challenge_operator_index` for its garbled setup
/// with operator `challenge_operator_index`, and sends that watchtower's FreezeRound of round 0.
#[cfg(feature = "integration-tests")]
pub async fn disprove_tests_common_setup_with_challenge_operator(
    e2e: &CitreaE2EData<'_>,
    malicious_kickoff: bool,
    watchtower_claim_override: Option<WatchtowerKickoffClaimProofOverrideForTesting>,
    challenge_operator_index: usize,
) -> ChallengeTestSetup {
    use crate::protocol::deposit::KickoffData;
    use crate::protocol::tx::circuit_generated;
    use crate::test::common::citrea::get_new_withdrawal_utxo_and_register_to_citrea;
    use crate::test::common::create_actors;

    use super::run_citrea_e2e_deposits;
    let mut config = e2e.config.clone();
    let actors = create_actors(&config).await;

    let use_truthful_kickoff_claim = watchtower_claim_override
        .is_some_and(|override_| override_.uses_truthful_kickoff_claim_for_testing());
    let deposit_count = if use_truthful_kickoff_claim { 2 } else { 1 };
    let (mut deposit_infos, mut move_txids, mut deposit_blockhashes, signer_xonly_pks) =
        run_citrea_e2e_deposits(&mut config, deposit_count, &actors, e2e)
            .await
            .unwrap();
    let truthful_deposit = if use_truthful_kickoff_claim {
        Some((
            deposit_infos.remove(0),
            move_txids.remove(0),
            deposit_blockhashes.remove(0),
            signer_xonly_pks.clone(),
        ))
    } else {
        None
    };
    let deposit_info = deposit_infos.remove(0);
    let move_txid = move_txids.remove(0);

    let (op0_db, op0_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let operator0 = actors.get_operator_client_by_index(0);

    let kickoff_txid = if malicious_kickoff {
        // Operators load deposit data and signatures lazily when a real withdrawal arrives.
        // This test bypasses withdrawal discovery, so load them before injecting the payout.
        actors
            .ensure_operator_deposit_signatures(0, move_txid)
            .await
            .unwrap();

        inject_operator_kickoff_request(&actors, 0, deposit_info.deposit_outpoint)
            .await
            .unwrap();
        let kickoff_txid = wait_for_kickoff_txid_onchain_for_deposit_outpoint(
            &op0_db,
            deposit_info.deposit_outpoint,
            e2e.rpc,
            &actors,
            Some(e2e),
        )
        .await
        .unwrap();

        if let Some((truthful_deposit_info, truthful_move_txid, _, _)) = truthful_deposit {
            let withdrawal =
                get_new_withdrawal_utxo_and_register_to_citrea(&[truthful_move_txid], e2e, &actors)
                    .await
                    .into_iter()
                    .next()
                    .expect("at least one withdrawal generated");

            let truthful_kickoff = payout_and_start_kickoff(
                operator0.clone(),
                op0_xonly_pk,
                &op0_db,
                0,
                &withdrawal.withdrawal_outpoint,
                &withdrawal.operator.output,
                &withdrawal.operator.signature,
                e2e,
                &actors,
            )
            .await;
            tracing::info!(
                truthful_kickoff_txid = %truthful_kickoff.txid,
                truthful_deposit_outpoint = %truthful_deposit_info.deposit_outpoint,
                "truthful kickoff sent for wrong-watchtower-txid scenario"
            );
        } else {
            end_round_after_kickoffs_are_finalized(operator0.clone(), e2e.rpc, &actors, Some(e2e))
                .await
                .unwrap();
        }
        kickoff_txid
    } else {
        let withdrawal = get_new_withdrawal_utxo_and_register_to_citrea(&[move_txid], e2e, &actors)
            .await
            .into_iter()
            .next()
            .expect("at least one withdrawal generated");

        payout_and_start_kickoff(
            operator0.clone(),
            op0_xonly_pk,
            &op0_db,
            0,
            &withdrawal.withdrawal_outpoint,
            &withdrawal.operator.output,
            &withdrawal.operator.signature,
            e2e,
            &actors,
        )
        .await
        .txid
    };

    tracing::info!("Kickoff started with txid: {kickoff_txid}");

    let kickoff_tx = e2e.rpc.get_tx_of_txid(&kickoff_txid).await.unwrap();
    let kickoff_blockhash = e2e
        .rpc
        .get_raw_transaction_info(&kickoff_txid, None)
        .await
        .unwrap()
        .blockhash
        .expect("kickoff must be mined");
    let kickoff_block_height = e2e
        .rpc
        .get_block_info(&kickoff_blockhash)
        .await
        .unwrap()
        .height as u32;

    let challenge_watchtower_index = challenge_operator_index;
    let watchtower = actors
        .get_watchtower_by_index(challenge_watchtower_index)
        .unwrap_or_else(|| panic!("watchtower {challenge_watchtower_index} must exist"));
    let operator = actors
        .get_operator_by_index(challenge_operator_index)
        .unwrap_or_else(|| panic!("operator {challenge_operator_index} must exist"));
    let watchtower_xonly_pk = watchtower.secret_key.x_only_public_key(&SECP).0;
    let challenge_operator_xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
    let bridge_version = config.protocol_paramset().bridge_version;
    let watchtower_db = Database::new(&watchtower.config).await.unwrap();

    let setup_pair = watchtower_db
        .get_garbled_setup_state_for_identity(
            None,
            bridge_version,
            &watchtower.config.security_council,
            challenge_operator_xonly_pk,
            watchtower_xonly_pk,
        )
        .await
        .unwrap()
        .expect("generated garbled setup pair must exist in watchtower DB");
    let source_outpoint = *setup_pair.source_outpoint();
    let circuit_generated_tx = setup_pair
        .completed_circuit_generated_tx()
        .expect("generated setup pair must have completed CircuitGenerated tx");
    mine_once_after_in_mempool(
        e2e.rpc,
        circuit_generated_tx.compute_txid(),
        Some("CircuitGenerated tx"),
        Some(300),
    )
    .await
    .unwrap();

    tracing::info!(
        "CircuitGenerated sent with txid {}",
        circuit_generated_tx.compute_txid()
    );

    // get kickoff utxo index
    let slot_index = kickoff_tx.input[0].previous_output.vout - 1;
    let base_tx_req = TransactionRequest {
        kickoff_id: Some(
            KickoffData::new(
                challenge_operator_xonly_pk,
                crate::protocol::ids::KickoffId::new(
                    crate::protocol::ids::RoundIdx::new(0),
                    crate::protocol::ids::KickoffSlot::Regular(slot_index as usize),
                ),
            )
            .into(),
        ),
        deposit_outpoint: Some(deposit_info.deposit_outpoint.into()),
    };

    watchtower_db
        .insert_garbled_challenge_target(None, source_outpoint, &kickoff_tx, kickoff_block_height)
        .await
        .unwrap();

    let mut watchtower_client = actors.get_watchtower_client_by_index(challenge_watchtower_index);
    let all_txs = watchtower_client
        .internal_create_signed_txs(base_tx_req.clone())
        .await
        .unwrap()
        .into_inner();
    let freeze_round_type = TransactionType::FreezeRound(crate::protocol::ids::RoundIdx::new(0));
    let freeze_round_tx =
        get_tx_from_signed_txs_with_type(&all_txs, freeze_round_type.clone()).unwrap();
    let freeze_round_txid = freeze_round_tx.compute_txid();

    let tx_sender = TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(
        watchtower_db.get_pool(),
    ));
    let mut db_commit = watchtower_db.begin_transaction().await.unwrap();
    tx_sender
        .insert_try_to_send(
            &mut db_commit,
            Some(
                TxMetadata::new(freeze_round_type)
                    .with_tag("operator", challenge_operator_xonly_pk),
            ),
            &freeze_round_tx,
            FeePayingType::CPFP,
            None,
            &[],
        )
        .await
        .unwrap();
    db_commit.commit().await.unwrap();

    mine_once_after_in_mempool(
        e2e.rpc,
        freeze_round_txid,
        Some("FreezeRound tx"),
        Some(300),
    )
    .await
    .unwrap();

    tracing::info!("FreezeRound sent with txid {}", freeze_round_txid);

    let challenge_connector = OutPoint {
        txid: circuit_generated_tx.compute_txid(),
        vout: circuit_generated::spec()
            .output_index(&circuit_generated::CircuitGeneratedOutput::ChallengeConnector)
            .expect("challenge connector output must exist") as u32,
    };
    ensure_outpoint_spent_while_synced(e2e.rpc, challenge_connector, &actors, Some(e2e))
        .await
        .unwrap();

    ChallengeTestSetup {
        actors,
        move_txid,
        kickoff_txid,
        kickoff_tx,
        freeze_round_txid,
        freeze_round_tx,
    }
}
