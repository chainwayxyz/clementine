//! # Common Utilities for Tests
//!
//! This module provides all the common utilities needed in unit and integration
//! tests, including:
//!
//! - Setting up databases, servers
//! - Creating test configurations
//! - Making common operations like deposits
//! - Communicating with Citrea

use crate::actor::Actor;
use crate::citrea::{CitreaClient, CitreaClientT};
use crate::config::BridgeConfig;
use crate::config::SecurityCouncil;
use crate::constants::V3;
use crate::proto::setup_pair_result;
use crate::proto::{
    entity_status_with_id, Deposit, Empty, EntityType, FeeType, RawSignedTx, SendTxRequest,
    SetupResponse,
};
use crate::protocol::deposit::{canonicalize_signers, BaseDepositData, DepositInfo, DepositType};
use crate::protocol::deposit::{
    DepositData, DepositSpendTree, DepositTreeLeaf, ReplacementDepositData,
};
use crate::protocol::ids::TransactionType;
use crate::protocol::sighash::TapTweakData;
use crate::protocol::tx::move_to_vault::{self, MoveToVaultOutput};
use crate::protocol::tx::replacement_deposit::ReplacementDepositInput;
use crate::protocol::TxHandler;
use crate::protocol::{anchor_output, DEFAULT_SEQUENCE};
use crate::protocol::{build_tx, ReplacementDepositBuildContext};
use crate::test::common::mining::TestRpcExtensions as _;
use bitcoin::secp256k1::{rand, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::XOnlyPublicKey;
use bitcoin::{
    taproot, Amount, BlockHash, OutPoint, ScriptBuf, TapSighash, TapSighashType, Transaction, TxIn,
    Txid, Witness,
};
use bitcoincore_rpc::RpcApi;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use clementine_errors::BridgeError;
use clementine_extended_rpc::{ExtendedBitcoinRpc, RetryConfig};
use clementine_primitives::EVMAddress;
use clementine_primitives::SECP;
use eyre::{eyre, Context};
pub use setup_utils::*;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use test_actors::TestActors;
use tokio_retry::Retry;
use tonic::Request;
use tx_builder::script::{ScriptLeaf, SpendableScript};
use tx_builder::scripts::Multisig;
use tx_builder::witness::WitnessInput;

pub mod citrea;
pub mod clementine_utils;
pub mod mining;
mod setup_utils;
pub mod test_actors;
pub mod tx_utils;

const CITREA_E2E_PRE_RUN_ATTEMPTS: usize = 10;

tokio::task_local! {
    static CITREA_E2E_TEST_STARTED: Arc<AtomicBool>;
}

/// Maximum duration for a long-running operation within an E2E test.
pub const E2E_TEST_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Derives the test security council that is initialized on the mock/Citrea contracts.
pub fn test_security_council(config: &BridgeConfig) -> SecurityCouncil {
    SecurityCouncil::new(
        config
            .test_params
            .sec_council_secret_keys
            .iter()
            .map(|secret_key| secret_key.public_key(&SECP).x_only_public_key().0)
            .collect(),
        1,
    )
    .expect("test security council keys are configured")
}

/// The x-only key of the secret key whose 32 bytes are all `byte`, which must not be 0.
pub fn test_xonly_pk(byte: u8) -> XOnlyPublicKey {
    SecretKey::from_slice(&[byte; 32])
        .expect("a nonzero repeated byte is a valid secret key")
        .x_only_public_key(&SECP)
        .0
}

/// Retries a Citrea E2E test when framework preparation fails before test execution.
pub async fn run_citrea_e2e_with_retry<F, Fut>(mut run: F) -> citrea_e2e::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = citrea_e2e::Result<()>>,
{
    for attempt in 1..=CITREA_E2E_PRE_RUN_ATTEMPTS {
        let test_started = Arc::new(AtomicBool::new(false));
        let result = CITREA_E2E_TEST_STARTED
            .scope(test_started.clone(), run())
            .await;
        match result {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt < CITREA_E2E_PRE_RUN_ATTEMPTS
                    && !test_started.load(Ordering::Relaxed) =>
            {
                tracing::warn!(
                    attempt,
                    max_attempts = CITREA_E2E_PRE_RUN_ATTEMPTS,
                    error = %err,
                    "Retrying Citrea E2E test after framework preparation failure"
                );
                tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
            }
            Err(err) => return Err(err),
        }
    }

    unreachable!("terminal retry attempts return their error")
}

/// Marks that Citrea E2E framework preparation has completed and test execution has begun.
pub fn mark_citrea_e2e_test_started() {
    CITREA_E2E_TEST_STARTED.with(|started| started.store(true, Ordering::Relaxed));
}

/// Generate a random XOnlyPublicKey
pub fn generate_random_xonly_pk() -> XOnlyPublicKey {
    let (xonly_pk, _parity) = SECP
        .generate_keypair(&mut rand::thread_rng())
        .1
        .x_only_public_key();

    xonly_pk
}

/// Polls a closure until it returns true, or the timeout is reached. Exits
/// early if the closure throws an error.
///
/// Default timeout is 60 seconds, default poll interval is 500 milliseconds.
///
/// # Parameters
///
/// - `func`: The closure to poll.
/// - `timeout`: The timeout duration.
/// - `poll_interval`: The poll interval.
///
/// # Returns
///
/// - `Ok(())`: If the condition is met.
/// - `Err(eyre::eyre!("Timeout reached"))`: If the timeout is reached.
/// - `Err(e)`: If the closure returns an error.
pub async fn poll_until_condition(
    mut func: impl AsyncFnMut() -> Result<bool, eyre::Error>,
    timeout: Option<Duration>,
    poll_interval: Option<Duration>,
) -> Result<(), BridgeError> {
    poll_get(
        async move || {
            if func().await? {
                Ok(Some(()))
            } else {
                Ok(None)
            }
        },
        timeout,
        poll_interval,
    )
    .await
}

/// Polls a closure until it returns a value, or the timeout is reached. Exits
/// early if the closure throws an error.
///
/// Default timeout is 60 seconds, default poll interval is 500 milliseconds.
///
/// # Parameters
///
/// - `func`: The closure to poll.
/// - `timeout`: The timeout duration.
/// - `poll_interval`: The poll interval.
pub async fn poll_get<T>(
    mut func: impl AsyncFnMut() -> Result<Option<T>, eyre::Error>,
    timeout: Option<Duration>,
    poll_interval: Option<Duration>,
) -> Result<T, BridgeError> {
    let timeout = timeout.unwrap_or(Duration::from_secs(90));
    let poll_interval = poll_interval.unwrap_or(Duration::from_millis(500));

    let start = std::time::Instant::now();

    loop {
        if start.elapsed() > timeout {
            return Err(eyre::eyre!(
                "Timeout of {:?} seconds reached. Poll interval was {:?} seconds",
                timeout.as_secs_f32(),
                poll_interval.as_secs_f32()
            )
            .into());
        }

        if let Some(result) = func().await? {
            return Ok(result);
        }

        tokio::time::sleep(poll_interval).await;
    }
}

/// Sync state of the Citrea LCP and the running node tasks relative to the Bitcoin chain.
enum NodeSyncState {
    Synced,
    /// Only the LCP is behind; it has scanned up to `last_scanned`.
    LcpBehind {
        last_scanned: u64,
    },
    ActorsBehind,
}

/// Checks whether Citrea LCP and running node tasks have reached the required Bitcoin height.
async fn node_sync_state<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
) -> eyre::Result<NodeSyncState> {
    let current_chain_height = rpc.get_current_chain_height().await?;
    let current_finalized_chain_height = actors
        .aggregator
        .config
        .finality_depth
        .latest_finalized_height(current_chain_height)
        .unwrap_or(0);

    let mut aggregator = actors.get_aggregator();
    let entity_statuses = aggregator
        .get_entity_statuses(Request::new(Empty {}))
        .await?
        .into_inner();
    let tx_sender_threshold = current_chain_height;

    // Each check returns as soon as it fails, and the two that read the already-fetched status go
    // before the one that queries a database, so a poll that is behind on a height costs no query.
    for entity in &entity_statuses.entity_statuses {
        let entity_id = entity
            .entity_id
            .as_ref()
            .ok_or_else(|| eyre::eyre!("Entity status had no entity id: {:?}", entity))?;
        let entity_type = EntityType::try_from(entity_id.kind).map_err(|_| {
            eyre::eyre!(
                "Entity status had unknown entity type {}: {:?}",
                entity_id.kind,
                entity
            )
        })?;
        // A stopped actor reports no status, and it catches up with the chain when it starts again.
        if actors.is_stopped(entity_type, &entity_id.id) {
            continue;
        }

        let Some(entity_status_with_id::StatusResult::Status(status)) = &entity.status_result
        else {
            return Err(eyre::eyre!(
                "Couldn't retrieve sync status from entity {:?}, status result: {:?}",
                entity.entity_id,
                entity.status_result
            ));
        };

        if matches!(entity_type, EntityType::Operator | EntityType::Watchtower)
            && status.state_manager_scanned_height.unwrap_or(0) < current_finalized_chain_height
        {
            return Ok(NodeSyncState::ActorsBehind);
        }

        if matches!(
            entity_type,
            EntityType::Operator | EntityType::Watchtower | EntityType::Aggregator
        ) && status.tx_sender_synced_height.unwrap_or(0) < tx_sender_threshold
        {
            return Ok(NodeSyncState::ActorsBehind);
        }

        // The state manager height now advances before the duties it queued have run, so waiting on
        // the height alone would let a test act before the transactions exist.
        //
        // Only duties awaiting their first attempt are worth waiting for. A duty that already
        // failed is on its backoff and may never succeed, and some tests deliberately produce one,
        // so waiting for the whole queue to empty would block forever.
        if matches!(entity_type, EntityType::Operator | EntityType::Watchtower) {
            let db = actors
                .duty_entity_db(entity_type, &entity_id.id)
                .ok_or_else(|| {
                    eyre::eyre!(
                        "no test actor for duty entity {:?}: {}",
                        entity_type,
                        entity_id.id
                    )
                })?;
            if db.duty_backlog().await?.unattempted > 0 {
                return Ok(NodeSyncState::ActorsBehind);
            }
        }
    }

    // relax lcp sync requirement to speed up tests, if causes flakiness reduce or remove it.
    const RELAX_LCP_SYNC_REQUIREMENT: u64 = 3;
    // Some mock tests intentionally disable the LCP. Skip its readiness check so synced mining
    // still waits for actor tasks without re-enabling the LCP under test.
    if !actors.citrea_client().is_lcp_unavailable().await {
        let last_scanned = actors.citrea_client().get_last_scanned_l1_height().await?;
        if last_scanned
            < u64::from(current_finalized_chain_height).saturating_sub(RELAX_LCP_SYNC_REQUIREMENT)
        {
            return Ok(NodeSyncState::LcpBehind { last_scanned });
        }
    }

    Ok(NodeSyncState::Synced)
}

const SYNC_MINE_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// Citrea's LCP retries a failed L1 block only after it sees a new finalized L1 block. If it
/// makes no progress for this long, it is stuck until the next block is mined.
const LCP_STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Waits until in-flight challenge proving is done (or stuck waiting) and every actor is synced.
///
/// Returns early when only the LCP is behind and it has stalled for [`LCP_STALL_TIMEOUT`], so
/// the caller's next block wakes it instead of both waiting on each other forever.
pub async fn wait_until_ready_to_mine<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
) -> eyre::Result<()> {
    let mut lcp_stall: Option<(u64, std::time::Instant)> = None;
    loop {
        wait_for_challenge_proving_duties(actors).await?;
        match node_sync_state(rpc, actors).await? {
            NodeSyncState::Synced => return Ok(()),
            NodeSyncState::LcpBehind { last_scanned } => match lcp_stall {
                Some((height, since)) if height == last_scanned => {
                    if since.elapsed() >= LCP_STALL_TIMEOUT {
                        tracing::warn!(
                            "Citrea LCP stalled at L1 height {last_scanned} for {:?}, mining to trigger its retry",
                            LCP_STALL_TIMEOUT
                        );
                        return Ok(());
                    }
                }
                _ => lcp_stall = Some((last_scanned, std::time::Instant::now())),
            },
            NodeSyncState::ActorsBehind => {}
        }
        tokio::time::sleep(SYNC_MINE_POLL_INTERVAL).await;
    }
}

const CHALLENGE_PROVING_MINE_WAIT_ATTEMPTS: i32 = 4;

/// Mining while PostChallenge or Assert is in flight feeds those proofs more work.
///
/// Wait unless the duty has already failed at least four times **and** is waiting
/// (`next_attempt_at > now`). Early prover network errors still pause mining through retries; duties
/// that keep failing forever do not deadlock the mine loop.
async fn wait_for_challenge_proving_duties<C: CitreaClientT>(
    actors: &TestActors<C>,
) -> eyre::Result<()> {
    let mut logged_waiting = std::collections::HashSet::new();
    let mut logged_error_counts = std::collections::HashSet::new();
    loop {
        let mut queued = Vec::new();
        for (entity_type, entity_id, db) in actors.duty_actor_dbs() {
            for record in db.queued_duties().await? {
                if record.duty.is_challenge_proving()
                    && !(record.attempts >= CHALLENGE_PROVING_MINE_WAIT_ATTEMPTS && record.waiting)
                {
                    queued.push((entity_type, entity_id.clone(), record));
                }
            }
        }
        if queued.is_empty() {
            return Ok(());
        }

        for (entity_type, entity_id, record) in queued {
            if record.attempts > 0 {
                if (record.attempts) % 10 == 0
                    && logged_error_counts.insert((record.id, record.attempts))
                {
                    tracing::warn!(
                        ?entity_type,
                        entity_id,
                        duty_id = record.id,
                        attempts = record.attempts,
                        duty = %record.duty,
                        "waiting for duty {} that errored {} times",
                        record.duty,
                        record.attempts
                    );
                }
            } else if logged_waiting.insert(record.id) {
                tracing::warn!(
                    ?entity_type,
                    entity_id,
                    duty_id = record.id,
                    duty = %record.duty,
                    "waiting for duty {} to finish",
                    record.duty
                );
            }
        }
        tokio::time::sleep(SYNC_MINE_POLL_INTERVAL).await;
    }
}

/// Wait for a transaction to be in the mempool and than mines a block to make
/// sure that it is included in the next block.
///
/// # Parameters
///
/// - `rpc`: The RPC client to use.
/// - `txid`: The txid to wait for.
/// - `tx_name`: The name of the transaction to wait for.
/// - `timeout`: The timeout in seconds.
pub async fn mine_once_after_in_mempool(
    rpc: &ExtendedBitcoinRpc,
    txid: Txid,
    tx_name: Option<&str>,
    timeout: Option<u64>,
) -> Result<usize, BridgeError> {
    let timeout = timeout.unwrap_or(90);
    let start = std::time::Instant::now();
    let tx_name = tx_name.unwrap_or("Unnamed tx");
    tracing::info!("Mine once after in mempool: {} txid: {:?}", tx_name, txid);

    loop {
        if start.elapsed() > std::time::Duration::from_secs(timeout) {
            return Err(
                eyre::eyre!("{} didn't hit mempool within {} seconds", tx_name, timeout).into(),
            );
        }

        // if already mined, break
        if rpc
            .get_raw_transaction_info(&txid, None)
            .await
            .is_ok_and(|tx| tx.blockhash.is_some())
        {
            break;
        };

        tracing::info!(
            "{} is not in mempool, mempool size: {}",
            tx_name,
            rpc.mempool_size().await?
        );

        // mine if there are some txs in mempool
        if rpc.mempool_size().await? > 0 {
            rpc.mine_blocks(1).await?;
        }

        tracing::info!("Waiting for {} transaction to hit mempool...", tx_name);
        tracing::info!(
            "Rpc info about tx {}: {:?}",
            tx_name,
            rpc.get_raw_transaction_info(&txid, None).await
        );
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    }

    let tx: bitcoincore_rpc::json::GetRawTransactionResult = rpc
        .get_raw_transaction_info(&txid, None)
        .await
        .map_err(|e| eyre::eyre!("Failed to get raw transaction {}: {}", tx_name, e))?;

    if tx.blockhash.is_none() {
        return Err(eyre::eyre!("{} did not get mined", tx_name).into());
    }

    let tx_block_height = rpc
        .get_block_info(&tx.blockhash.unwrap())
        .await
        .wrap_err("Failed to get block info")?;

    Ok(tx_block_height.height)
}

fn setup_response_error(response: &SetupResponse) -> Option<String> {
    let errors = response
        .entity_errors
        .iter()
        .map(|entity| entity.error.as_str())
        .chain(
            response
                .pair_results
                .iter()
                .filter_map(|pair| match &pair.result {
                    Some(setup_pair_result::Result::Error(error)) => Some(error.as_str()),
                    _ => None,
                }),
        )
        .collect::<Vec<_>>();

    (!errors.is_empty()).then(|| errors.join("; "))
}

pub async fn setup_aggregator_response_with_source_confirmation_retry<C: CitreaClientT>(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
) -> Result<SetupResponse, BridgeError> {
    // Matches ExponentialBackoff::from_millis(2).factor(500).take(3): 1s, 2s, 4s.
    let strategy = RetryConfig::new(1_000, Duration::from_secs(4), 3, 2, false).get_strategy();
    Retry::start(strategy, || {
        let mut aggregator = actors.get_aggregator();
        async move {
            let setup_result = async {
                let response = aggregator
                    .setup(Request::new(Empty {}))
                    .await
                    .map_err(BridgeError::from)?
                    .into_inner();
                if let Some(error) = setup_response_error(&response) {
                    return Err(BridgeError::from(eyre::eyre!(
                        "Can't setup aggregator: {error}"
                    )));
                }
                Ok(response)
            }
            .await;

            let paramset = config.protocol_paramset();
            if setup_result.is_err() && matches!(paramset.network, bitcoin::Network::Regtest) {
                rpc.mine_blocks(config.finality_depth.get().into()).await?;
            }

            setup_result
        }
    })
    .await
}

pub async fn setup_aggregator_with_source_confirmation_retry<C: CitreaClientT>(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
    let mut signers = setup_aggregator_response_with_source_confirmation_retry(config, rpc, actors)
        .await?
        .signer_xonly_pks
        .iter()
        .map(|pk| XOnlyPublicKey::from_slice(pk))
        .collect::<Result<Vec<_>, _>>()
        .wrap_err("Failed to parse setup response signer keys")?;
    canonicalize_signers(&mut signers)?;
    Ok(signers)
}

fn test_deposit_data<C: CitreaClientT>(
    config: &BridgeConfig,
    _actors: &TestActors<C>,
    signer_xonly_pks: Vec<XOnlyPublicKey>,
    deposit_info: DepositInfo,
) -> Result<DepositData, BridgeError> {
    DepositData::new(
        config.protocol_paramset().bridge_version,
        deposit_info,
        signer_xonly_pks,
        test_security_council(config),
    )
}

pub async fn run_multiple_deposits<C: CitreaClientT>(
    config: &mut BridgeConfig,
    rpc: ExtendedBitcoinRpc,
    count: usize,
    actors: &TestActors<C>,
) -> Result<
    (
        Vec<DepositInfo>,
        Vec<Txid>,
        Vec<BlockHash>,
        Vec<XOnlyPublicKey>,
    ),
    BridgeError,
> {
    let signer_xonly_pks =
        setup_aggregator_with_source_confirmation_retry(config, &rpc, actors).await?;
    run_multiple_deposits_with_signers(config, rpc, count, actors, signer_xonly_pks).await
}

/// Prepares Citrea e2e contract state, runs garbled setup, activates actors, then deposits.
pub async fn run_citrea_e2e_deposits(
    config: &mut BridgeConfig,
    count: usize,
    actors: &TestActors<CitreaClient>,
    e2e: &crate::test::common::citrea::CitreaE2EData<'_>,
) -> Result<
    (
        Vec<DepositInfo>,
        Vec<Txid>,
        Vec<BlockHash>,
        Vec<XOnlyPublicKey>,
    ),
    BridgeError,
> {
    let signer_xonly_pks = actors.setup_citrea_e2e_garbled_setup(config, e2e).await?;
    run_multiple_deposits_with_signers(config, e2e.rpc.clone(), count, actors, signer_xonly_pks)
        .await
}

async fn run_multiple_deposits_with_signers<C: CitreaClientT>(
    config: &mut BridgeConfig,
    rpc: ExtendedBitcoinRpc,
    count: usize,
    actors: &TestActors<C>,
    signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<
    (
        Vec<DepositInfo>,
        Vec<Txid>,
        Vec<BlockHash>,
        Vec<XOnlyPublicKey>,
    ),
    BridgeError,
> {
    let evm_address = EVMAddress([1u8; 20]);
    let actor = Actor::new(config.secret_key, config.protocol_paramset().network);
    let mut aggregator = actors.get_aggregator();

    let (deposit_address, _) = get_deposit_address(config, evm_address, signer_xonly_pks.clone())?;
    let mut move_txids = Vec::new();
    let mut deposit_blockhashes = Vec::new();
    let mut deposit_infos = Vec::new();

    for _ in 0..count {
        let deposit_outpoint: OutPoint = rpc
            .send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
            .await?;
        rpc.mine_blocks_while_synced(DEFAULT_FINALITY_DEPTH + 1, actors, None)
            .await?;

        let deposit_info = DepositInfo {
            deposit_outpoint,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: actor.address.as_unchecked().to_owned(),
            }),
        };

        deposit_infos.push(deposit_info.clone());
        let deposit_data = test_deposit_data(
            config,
            actors,
            signer_xonly_pks.clone(),
            deposit_info.clone(),
        )?;
        C::set_test_contract_state_from_deposit_data(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            config.citrea_request_timeout,
            &deposit_data,
            actors.get_operators_xonly_pks(),
        )
        .await?;

        let deposit: Deposit = deposit_info.into();

        let move_txid = aggregator
            .new_deposit(deposit)
            .await
            .wrap_err("Error while making a deposit")?
            .into_inner()
            .try_into()?;

        if !rpc.is_tx_on_chain(&move_txid).await? {
            mine_once_after_in_mempool(&rpc, move_txid, Some("Move tx"), Some(180)).await?;
        }

        let deposit_blockhash = rpc.get_blockhash_of_tx(&deposit_outpoint.txid).await?;
        deposit_blockhashes.push(deposit_blockhash);
        move_txids.push(move_txid);
    }

    Ok((
        deposit_infos,
        move_txids,
        deposit_blockhashes,
        signer_xonly_pks,
    ))
}

/// Creates a user deposit transaction and makes a new deposit call to
/// Clementine via aggregator.
///
/// # Parameters
///
/// - `config` [`BridgeConfig`]: The bridge configuration.
/// - `rpc` [`ExtendedBitcoinRpc`]: The RPC client to use.
/// - `evm_address` [`EVMAddress`]: Optional EVM address to use for the
///   deposit. If not provided, a default address is used.
/// - `actors` [`TestActors`]: Optional actors to use for the deposit. If not
///   provided, a new actors will be created.
/// - `deposit_outpoint` [`OutPoint`]: Optional deposit outpoint to use for the
///   deposit. If not provided, a new deposit outpoint will be created.
///
/// # Returns
///
/// A big tuple, containing:
///
/// - Server clients:
///    - [`TestActors`]: A helper struct holding all the signers, operators, and the aggregator.
/// - [`DepositInfo`]: Information about the deposit.
/// - [`Txid`]: TXID of the move transaction.
/// - [`BlockHash`]: Block hash of the block where the user deposit was mined.
/// - [`Vec<XOnlyPublicKey>`]: X-only public keys of the signers used in the deposit.
pub async fn run_single_deposit<C: CitreaClientT>(
    config: &mut BridgeConfig,
    rpc: ExtendedBitcoinRpc,
    evm_address: Option<EVMAddress>,
    actors: &TestActors<C>,
    deposit_outpoint: Option<OutPoint>, // if a deposit outpoint is provided, it will be used instead of creating a new one
) -> Result<(DepositInfo, Txid, BlockHash, Vec<XOnlyPublicKey>), BridgeError> {
    let setup_start = std::time::Instant::now();
    let signer_xonly_pks =
        setup_aggregator_with_source_confirmation_retry(config, &rpc, actors).await?;
    let setup_elapsed = setup_start.elapsed();
    tracing::info!("Setup completed in: {:?}", setup_elapsed);

    run_single_deposit_with_signers(
        config,
        rpc,
        evm_address,
        actors,
        deposit_outpoint,
        signer_xonly_pks,
    )
    .await
}

/// Same as [`run_single_deposit`], but uses the signers of a setup that already ran.
pub async fn run_single_deposit_with_signers<C: CitreaClientT>(
    config: &mut BridgeConfig,
    rpc: ExtendedBitcoinRpc,
    evm_address: Option<EVMAddress>,
    actors: &TestActors<C>,
    deposit_outpoint: Option<OutPoint>,
    signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<(DepositInfo, Txid, BlockHash, Vec<XOnlyPublicKey>), BridgeError> {
    let evm_address = evm_address.unwrap_or(EVMAddress([1u8; 20]));
    let actor = Actor::new(config.secret_key, config.protocol_paramset().network);

    let deposit_outpoint = match deposit_outpoint {
        Some(outpoint) => outpoint,
        None => {
            let (deposit_address, _) =
                get_deposit_address(config, evm_address, signer_xonly_pks.clone())?;
            let outpoint = rpc
                .send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
                .await?;
            match config.protocol_paramset().network {
                bitcoin::Network::Regtest => {
                    mine_once_after_in_mempool(&rpc, outpoint.txid, Some("Deposit outpoint"), None)
                        .await?;
                }
                bitcoin::Network::Testnet4 => loop {
                    tracing::info!("Deposit outpoint: {:?}", outpoint);
                    if rpc.is_tx_on_chain(&outpoint.txid).await? {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                },
                _ => {
                    return Err(eyre::eyre!(
                        "Unsupported network: {:?}",
                        config.protocol_paramset().network
                    )
                    .into())
                }
            }
            outpoint
        }
    };

    let deposit_blockhash = rpc.get_blockhash_of_tx(&deposit_outpoint.txid).await?;

    let deposit_info = DepositInfo {
        deposit_outpoint,
        deposit_type: DepositType::BaseDeposit(BaseDepositData {
            evm_address,
            recovery_taproot_address: actor.address.as_unchecked().to_owned(),
        }),
    };

    let deposit_data = test_deposit_data(
        config,
        actors,
        signer_xonly_pks.clone(),
        deposit_info.clone(),
    )?;
    C::set_test_contract_state_from_deposit_data(
        config.citrea_rpc_url.clone(),
        config.citrea_light_client_prover_url.clone(),
        config.citrea_chain_id,
        config.citrea_request_timeout,
        &deposit_data,
        actors.get_operators_xonly_pks(),
    )
    .await?;

    let deposit: Deposit = deposit_info.clone().into();

    let mut aggregator = actors.get_aggregator();

    let move_txid = aggregator
        .new_deposit(deposit)
        .await
        .wrap_err("Error while making a deposit")?
        .into_inner()
        .try_into()?;
    {
        match config.protocol_paramset().network {
            bitcoin::Network::Regtest => {
                if !rpc.is_tx_on_chain(&move_txid).await? {
                    // check if deposit outpoint is spent
                    let deposit_outpoint_spent = rpc.is_utxo_spent(&deposit_outpoint).await?;
                    if deposit_outpoint_spent {
                        return Err(eyre::eyre!(
                            "Deposit outpoint is spent but move tx is not in chain. In test_bridge_contract_change
                            this means move tx does not match the one in saved state"
                            )
                            .into());
                    }
                    rpc.mine_blocks_while_synced(1, actors, None).await?;
                    mine_once_after_in_mempool(&rpc, move_txid, Some("Move tx"), Some(180)).await?;
                }
            }
            bitcoin::Network::Testnet4 => {
                tracing::info!("Move txid: {:?}", move_txid);
                loop {
                    if rpc.is_tx_on_chain(&move_txid).await? {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                }
            }
            _ => {
                return Err(eyre::eyre!(
                    "Unsupported network: {:?}",
                    config.protocol_paramset().network
                )
                .into())
            }
        }
    }

    if matches!(
        config.protocol_paramset().network,
        bitcoin::Network::Regtest
    ) {
        rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()), actors, None)
            .await?;
    }

    Ok((deposit_info, move_txid, deposit_blockhash, signer_xonly_pks))
}

/// Registers a mock Citrea move tx and mines enough blocks for on-demand checkpoint resolution.
pub async fn register_mock_citrea_deposit_move_txid(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<citrea::MockCitreaClient>,
    move_txid: Txid,
) -> Result<(), BridgeError> {
    let mut citrea_client = citrea::MockCitreaClient::from_config(config).await?;
    let current_block_height = rpc
        .get_block_count()
        .await
        .wrap_err("Failed to get current block count for mock Citrea deposit registration")?;
    citrea_client
        .insert_deposit_move_txid(current_block_height + 1, move_txid)
        .await;
    rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()), actors, None)
        .await?;
    Ok(())
}

/// Runs a single replacement deposit transaction. It will replace the old movetx using the
/// security-council path, so it needs the old signer set that created the previous movetx vault.
///
/// # Parameters
///
/// - `config` [`BridgeConfig`]: The bridge configuration.
/// - `rpc` [`ExtendedBitcoinRpc`]: The RPC client to use.
/// - `old_move_txid` [`Txid`]: The TXID of the old move transaction.
/// - `current_actors` [`TestActors`]: The actors to use for the replacement deposit.
/// - `old_signer_xonly_pks` [`Vec<XOnlyPublicKey>`]: The old signer set that created the previous movetx vault.
///
/// # Returns
///
/// A big tuple, containing:
///
/// - Server clients:
///    - [`TestActors`]: A helper struct holding all the signers, operators, and the aggregator.
/// - [`DepositInfo`]: Information about the deposit.
/// - [`Txid`]: TXID of the move transaction.
/// - [`BlockHash`]: Block hash of the block where the user deposit was mined.
pub async fn run_single_replacement_deposit<C: CitreaClientT>(
    config: &mut BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    old_move_txid: Txid,
    actors: &TestActors<C>,
    old_signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<(DepositInfo, Txid, BlockHash), BridgeError> {
    let replacement_deposit_txid =
        send_replacement_deposit_tx(config, rpc, old_move_txid, actors, old_signer_xonly_pks)
            .await?;

    run_replacement_deposit_for_outpoint(
        rpc,
        OutPoint {
            txid: replacement_deposit_txid,
            vout: 0,
        },
        old_move_txid,
        actors,
    )
    .await
}

/// Signs the replacement deposit at `deposit_outpoint`, which replaces `old_move_txid`, and
/// mines its move tx.
///
/// Returns the deposit info, the move txid, and the block hash of the replacement deposit.
pub async fn run_replacement_deposit_for_outpoint<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    deposit_outpoint: OutPoint,
    old_move_txid: Txid,
    actors: &TestActors<C>,
) -> Result<(DepositInfo, Txid, BlockHash), BridgeError> {
    let setup_start = std::time::Instant::now();
    let mut aggregator = actors.get_aggregator();
    tracing::info!(
        "Current chain height before aggregator setup: {:?}",
        rpc.get_current_chain_height().await?
    );
    aggregator
        .setup(Request::new(Empty {}))
        .await
        .wrap_err("Failed to setup aggregator")?;

    let setup_elapsed = setup_start.elapsed();
    tracing::info!("Setup completed in: {:?}", setup_elapsed);

    let deposit_blockhash = rpc.get_blockhash_of_tx(&deposit_outpoint.txid).await?;

    let deposit_info = DepositInfo {
        deposit_outpoint,
        deposit_type: DepositType::ReplacementDeposit(ReplacementDepositData { old_move_txid }),
    };

    let deposit: Deposit = deposit_info.clone().into();

    let move_txid = aggregator
        .new_deposit(deposit)
        .await
        .wrap_err("Error while making a replacement deposit")?
        .into_inner()
        .try_into()?;

    if !rpc.is_tx_on_chain(&move_txid).await? {
        mine_once_after_in_mempool(rpc, move_txid, Some("Move tx"), Some(180)).await?;
    }

    Ok((deposit_info, move_txid, deposit_blockhash))
}

/// Signs a replacement deposit transaction using the security council
fn sign_replacement_deposit_tx_with_sec_council(
    replacement_deposit: &TxHandler,
    config: &BridgeConfig,
    old_signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<Transaction, BridgeError> {
    let sighash =
        replacement_deposit.tap_sighash_for_input(ReplacementDepositInput::ReplacementOutpoint)?;
    let mut tx = replacement_deposit.transaction().clone();
    tx.input[0].witness = sec_council_move_spend_witness(
        config,
        old_signer_xonly_pks,
        sighash,
        TapSighashType::SinglePlusAnyoneCanPay,
    )?;
    Ok(tx)
}

/// Witness that spends a move-to-vault output of `old_signer_xonly_pks` through the
/// security-council leaf, signed by the first threshold test council keys.
fn sec_council_move_spend_witness(
    config: &BridgeConfig,
    old_signer_xonly_pks: Vec<XOnlyPublicKey>,
    sighash: TapSighash,
    sighash_type: TapSighashType,
) -> Result<Witness, BridgeError> {
    let security_council = test_security_council(config);
    let multisig = ScriptLeaf::from(Multisig::new(
        security_council.pks().to_vec(),
        security_council.threshold(),
    )?);
    let multisig_script = multisig.to_script_buf();

    // sign using first threshold security council members, for rest do not sign
    let signatures = config
        .test_params
        .sec_council_secret_keys
        .iter()
        .enumerate()
        .map(|(idx, sk)| {
            if idx < security_council.threshold() as usize {
                let actor = Actor::new(*sk, config.protocol_paramset().network);
                let sig = actor
                    .sign_with_tweak_data(sighash, TapTweakData::ScriptPath, None)
                    .unwrap();
                Some(taproot::Signature {
                    signature: sig,
                    sighash_type,
                })
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    let mut witness = multisig.encode_witness(&WitnessInput::Signatures(signatures))?;

    let spend_tree = crate::protocol::deposit::DepositSpendTree::from_move_to_vault_output(
        old_signer_xonly_pks,
        security_council,
    )?;
    let (_, spend_info) = spend_tree.taproot_address(config.protocol_paramset().network)?;
    let spend_control_block = spend_info
        .control_block(&(
            spend_tree
                .leaf_script(DepositTreeLeaf::SecurityCouncilMultisig)
                .ok_or_else(|| eyre!("Failed to find security council leaf"))?
                .to_script_buf(),
            LeafVersion::TapScript,
        ))
        .ok_or_else(|| eyre!("Failed to find control block for script"))?;
    witness.push(multisig_script.clone());
    witness.push(spend_control_block.serialize());
    Ok(witness)
}

/// Splits the vault of `old_move_txid` into one replacement deposit output per synthetic move
/// txid, signed by the security council and sent through the aggregator's tx-sender.
///
/// Clementine builds only single-output replacement deposits, so this builds the split
/// transaction directly. Each output is worth the current `bridge_amount`, and together they
/// must spend the whole `old_bridge_amount` vault.
pub async fn send_replacement_deposit_split_tx<C: CitreaClientT>(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    old_move_txid: Txid,
    old_bridge_amount: Amount,
    synthetic_move_txids: &[Txid],
    actors: &TestActors<C>,
    old_signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<Txid, BridgeError> {
    let bridge_amount = config.protocol_paramset().bridge_amount;
    let part_count = u64::try_from(synthetic_move_txids.len()).wrap_err("Too many split parts")?;
    if bridge_amount * part_count != old_bridge_amount {
        return Err(eyre!(
            "{part_count} parts of {bridge_amount} do not spend the whole {old_bridge_amount} vault"
        )
        .into());
    }

    let security_council = test_security_council(config);
    let new_signer_xonly_pks = actors.get_signer_xonly_pks();
    let mut output = synthetic_move_txids
        .iter()
        .map(|synthetic_move_txid| {
            Ok(DepositSpendTree::from_replacement_deposit(
                new_signer_xonly_pks.clone(),
                *synthetic_move_txid,
                security_council.clone(),
            )?
            .unspent_txout(bridge_amount)
            .txout()
            .clone())
        })
        .collect::<Result<Vec<_>, BridgeError>>()?;
    output.push(anchor_output(Amount::ZERO));

    let mut split_tx = Transaction {
        version: V3,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: old_move_txid,
                vout: move_to_vault::spec()
                    .output_index(&MoveToVaultOutput::DepositInMove)
                    .expect("move to vault deposit output must exist") as u32,
            },
            script_sig: ScriptBuf::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Witness::new(),
        }],
        output,
    };

    let old_vault_output = DepositSpendTree::from_move_to_vault_output(
        old_signer_xonly_pks.clone(),
        security_council.clone(),
    )?
    .unspent_txout(old_bridge_amount)
    .txout()
    .clone();
    let sec_council_leaf = Multisig::new(
        security_council.pks().to_vec(),
        security_council.threshold(),
    )?
    .to_script_buf();
    let sighash = SighashCache::new(&split_tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[old_vault_output]),
            TapLeafHash::from_script(&sec_council_leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .wrap_err("Failed to compute replacement deposit split sighash")?;
    split_tx.input[0].witness = sec_council_move_spend_witness(
        config,
        old_signer_xonly_pks,
        sighash,
        TapSighashType::Default,
    )?;

    let split_txid = split_tx.compute_txid();
    actors
        .get_aggregator()
        .internal_send_tx(SendTxRequest {
            raw_tx: Some(RawSignedTx {
                raw_tx: bitcoin::consensus::serialize(&split_tx),
            }),
            fee_type: FeeType::Cpfp as i32,
        })
        .await
        .wrap_err("failed to queue replacement deposit split with the aggregator tx-sender")?;
    mine_once_after_in_mempool(
        rpc,
        split_txid,
        Some("Replacement deposit split"),
        Some(180),
    )
    .await?;
    tracing::info!("Replacement deposit split sent, txid: {split_txid}");

    Ok(split_txid)
}

async fn send_replacement_deposit_tx<C: CitreaClientT>(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    old_move_txid: Txid,
    actors: &TestActors<C>,
    old_signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> Result<Txid, BridgeError> {
    let replacement_data = crate::protocol::ReplacementDepositBuildData {
        old_signer_xonly_pks: old_signer_xonly_pks.clone(),
        input_outpoint: OutPoint {
            txid: old_move_txid,
            vout: move_to_vault::spec()
                .output_index(&MoveToVaultOutput::DepositInMove)
                .expect("move to vault deposit output must exist") as u32,
        },
        old_security_council: test_security_council(config),
    };
    let deposit_info = DepositInfo {
        deposit_outpoint: OutPoint {
            txid: old_move_txid,
            vout: move_to_vault::spec()
                .output_index(&MoveToVaultOutput::DepositInMove)
                .expect("move to vault deposit output must exist") as u32,
        },
        deposit_type: DepositType::ReplacementDeposit(ReplacementDepositData { old_move_txid }),
    };
    let deposit_data = test_deposit_data(
        config,
        actors,
        actors
            .get_signers_secret_keys()
            .into_iter()
            .map(|sk| sk.x_only_public_key(&SECP).0)
            .collect(),
        deposit_info,
    )?;
    C::set_test_contract_state_from_deposit_data(
        config.citrea_rpc_url.clone(),
        config.citrea_light_client_prover_url.clone(),
        config.citrea_chain_id,
        config.citrea_request_timeout,
        &deposit_data,
        actors.get_operators_xonly_pks(),
    )
    .await?;
    let mut replacement_ctx = ReplacementDepositBuildContext::new(
        config.protocol_paramset(),
        deposit_data,
        replacement_data,
    );
    let replacement_txhandler = build_tx(&mut replacement_ctx, TransactionType::ReplacementDeposit)
        .wrap_err("Replacement deposit txhandler not created")?;

    let signed_replacement_deposit_tx = sign_replacement_deposit_tx_with_sec_council(
        &replacement_txhandler,
        config,
        old_signer_xonly_pks,
    )?;

    let replacement_deposit_txid = signed_replacement_deposit_tx.compute_txid();
    actors
        .get_aggregator()
        .internal_send_tx(SendTxRequest {
            raw_tx: Some(RawSignedTx {
                raw_tx: bitcoin::consensus::serialize(&signed_replacement_deposit_tx),
            }),
            fee_type: FeeType::Cpfp as i32,
        })
        .await
        .wrap_err("failed to queue replacement deposit with the aggregator tx-sender")?;

    mine_once_after_in_mempool(
        rpc,
        replacement_deposit_txid,
        Some("Replacement deposit"),
        Some(180),
    )
    .await?;
    tracing::info!(
        "Replacement deposit sent, txid: {}",
        replacement_deposit_txid
    );

    Ok(replacement_deposit_txid)
}

/// Binds a loopback listener without a port-allocation race.
pub async fn bind_test_listener() -> eyre::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .wrap_err("Failed to bind a listener for a test server")
}

/// The test aggregator's secret key, distinct from every other test actor's.
pub fn test_aggregator_secret_key() -> SecretKey {
    SecretKey::from_slice(&[0x88; 32]).expect("known valid input")
}

mod tests {
    #[cfg(feature = "integration-tests")]
    #[tokio::test]
    async fn test_regtest_create_and_connect() {
        use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};
        use bitcoincore_rpc::RpcApi;
        use clementine_extended_rpc::ExtendedBitcoinRpc;

        let mut config = create_test_config_with_thread_name().await;

        let regtest = create_regtest_rpc(&mut config).await;

        let macro_rpc = regtest.rpc();
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();

        macro_rpc.mine_blocks(1).await.unwrap();
        let height = macro_rpc.get_block_count().await.unwrap();
        let new_rpc_height = rpc.get_block_count().await.unwrap();
        assert_eq!(height, new_rpc_height);

        rpc.mine_blocks(1).await.unwrap();
        let new_rpc_height = rpc.get_block_count().await.unwrap();
        let height = macro_rpc.get_block_count().await.unwrap();
        assert_eq!(height, new_rpc_height);
    }
}
