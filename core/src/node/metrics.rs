//! This module includes helper functions to get the blockchain synchronization status of the entity.
//! The entity tracks on-chain transactions for many purposes (TxSender,
//! FinalizedBlockFetcher, HCP) and takes action (header chain proving, payout,
//! disprove, L2 state sync, etc.)
//! SyncStatus tracks the latest processed block heights for each of these tasks.
//!
use std::{future::Future, time::Duration};

use bitcoin::Amount;
use bitcoincore_rpc::RpcApi;
use eyre::Context;
use metrics::Gauge;

use crate::{
    database::Database,
    proto::{EntityStatus, TaskErrors},
    utils::timed_request_base,
};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use metrics_derive::Metrics;

const SYNC_STATUS_SUB_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Metrics)]
#[metrics(dynamic = true)]
/// The sync status metrics for an entity. Each actor publishes its own status under the scope
/// `sync_status`. The aggregator publishes every entity's status under the entity ID plus
/// `_sync_status`, for example `Operator(abcdef123...)_sync_status` or
/// `Signer(abcdef123...)_sync_status`, where the XOnlyPublicKey's first 10
/// characters are displayed, cf. [`crate::aggregator::OperatorId`] and
/// [`crate::aggregator::SignerId`].
pub struct EntitySyncStatusMetrics {
    #[metric(describe = "The current balance of the wallet of the entity in Bitcoin (BTC)")]
    pub wallet_balance_btc: Gauge,
    #[metric(
        describe = "The block height of the chain as seen by Bitcoin Core RPC for the entity"
    )]
    pub rpc_tip_height: Gauge,
    #[metric(describe = "The block height of the latest header chain proof for the entity")]
    pub hcp_last_proven_height: Gauge,
    #[metric(describe = "The block height processed by the Transaction Sender for the entity")]
    pub tx_sender_synced_height: Gauge,
    #[metric(
        describe = "The lowest height every one of the entity's state machines has scanned through"
    )]
    pub state_manager_scanned_height: Gauge,

    #[metric(describe = "The current Bitcoin fee rate in sat/vB for the entity")]
    pub bitcoin_fee_rate_sat_vb: Gauge,
    #[metric(describe = "The current Citrea L2 block height for the entity")]
    pub citrea_l2_block_height: Gauge,
    #[metric(
        describe = "The number of confirmed, unreserved exact-value payout UTXOs reported by an operator"
    )]
    pub payout_wallet_available_utxos: Gauge,
    #[metric(describe = "The number of payout UTXOs reserved by an operator")]
    pub payout_wallet_reserved_utxos: Gauge,

    #[metric(describe = "The number of error responses from the entity status endpoint")]
    pub entity_status_error_count: metrics::Counter,

    #[metric(describe = "The number of background-task errors of the entity since it started")]
    pub task_error_occurrences: Gauge,
}

impl EntitySyncStatusMetrics {
    /// Publishes the present status fields. A missing value is left unchanged rather than
    /// becoming zero.
    pub fn record(&self, status: &EntityStatus) {
        if let Some(sats) = status.wallet_balance_sats {
            self.wallet_balance_btc.set(Amount::from_sat(sats).to_btc());
        }
        if let Some(height) = status.rpc_tip_height {
            self.rpc_tip_height.set(height as f64);
        }
        if let Some(height) = status.hcp_last_proven_height {
            self.hcp_last_proven_height.set(height as f64);
        }
        if let Some(height) = status.tx_sender_synced_height {
            self.tx_sender_synced_height.set(height as f64);
        }
        if let Some(height) = status.state_manager_scanned_height {
            self.state_manager_scanned_height.set(height as f64);
        }
        let occurrences: u32 = status.task_errors.iter().map(|task| task.error_count).sum();
        self.task_error_occurrences.set(occurrences as f64);
        if let Some(fee_rate) = status.btc_fee_rate_sat_vb {
            self.bitcoin_fee_rate_sat_vb.set(fee_rate as f64);
        }
        if let Some(height) = status.citrea_l2_block_height {
            self.citrea_l2_block_height.set(height as f64);
        }
        if let Some(count) = status.payout_wallet_available_utxos {
            self.payout_wallet_available_utxos.set(count as f64);
        }
        if let Some(count) = status.payout_wallet_reserved_utxos {
            self.payout_wallet_reserved_utxos.set(count as f64);
        }
    }
}

/// A struct containing the current sync status of the entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatus {
    pub wallet_balance: Option<Amount>,
    pub rpc_tip_height: Option<u32>,
    pub hcp_last_proven_height: Option<u32>,
    pub tx_sender_synced_height: Option<u32>,
    pub state_manager_scanned_height: Option<u32>,
    pub bitcoin_fee_rate_sat_vb: Option<u64>,
    pub citrea_l2_block_height: Option<u32>,
}

impl SyncStatus {
    /// The status fields every entity reports the same way. A missing value stays missing rather
    /// than becoming zero. Entity-specific fields, such as the operator's payout-wallet counts,
    /// are left as `None` for the caller to fill in.
    pub fn into_entity_status(self, task_errors: Vec<TaskErrors>) -> EntityStatus {
        EntityStatus {
            wallet_balance_sats: self.wallet_balance.map(Amount::to_sat),
            tx_sender_synced_height: self.tx_sender_synced_height,
            hcp_last_proven_height: self.hcp_last_proven_height,
            rpc_tip_height: self.rpc_tip_height,
            task_errors,
            state_manager_scanned_height: self.state_manager_scanned_height,
            btc_fee_rate_sat_vb: self.bitcoin_fee_rate_sat_vb,
            citrea_l2_block_height: self.citrea_l2_block_height,
            payout_wallet_available_utxos: None,
            payout_wallet_reserved_utxos: None,
        }
    }
}

/// Get the current balance of the wallet.
pub async fn get_wallet_balance(rpc: &ExtendedBitcoinRpc) -> Result<Amount, BridgeError> {
    let balance = rpc
        .get_balance(None, None)
        .await
        .wrap_err("Failed to get wallet balance")?;

    Ok(balance)
}

/// Get the current height of the chain as seen by Bitcoin Core RPC.
pub async fn get_rpc_tip_height(rpc: &ExtendedBitcoinRpc) -> Result<u32, BridgeError> {
    let height = rpc.get_current_chain_height().await?;
    Ok(height)
}

/// Get the last proven block height of the HCP or None if no block has been proven.
pub async fn get_hcp_last_proven_height(db: &Database) -> Result<Option<u32>, BridgeError> {
    let latest_proven_block_height = db
        .get_latest_proven_block_info(None)
        .await?
        .map(|(_, _, height)| height as u32);
    Ok(latest_proven_block_height)
}

/// Get the current Bitcoin fee rate in sat/vB.
pub async fn get_bitcoin_fee_rate(
    rpc: &ExtendedBitcoinRpc,
    config: &crate::config::BridgeConfig,
) -> Result<u64, BridgeError> {
    let fee_rate = rpc
        .get_fee_rate_kvb(
            config.protocol_paramset.network,
            config.tx_sender_limits.mempool_fee_rate_multiplier,
            config.tx_sender_limits.mempool_fee_rate_offset_sat_kvb,
            config.tx_sender_limits.fee_rate_hard_cap,
        )
        .await
        .wrap_err("Failed to get fee rate")?;

    // Convert from FeeRate to sat/vB
    Ok(fee_rate.to_sat_per_vb_ceil())
}

/// One status sub-request under [`SYNC_STATUS_SUB_REQUEST_TIMEOUT`].
/// A timeout or error is logged and returned as `None`.
pub(crate) async fn timed_optional<A>(
    request_name: &str,
    fut: impl Future<Output = Result<A, BridgeError>>,
) -> Option<A> {
    match timed_request_base(SYNC_STATUS_SUB_REQUEST_TIMEOUT, request_name, fut).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(e)) => {
            tracing::error!("[SyncStatus] {request_name} failed: {e:?}");
            None
        }
        Err(_) => {
            tracing::error!("[SyncStatus] {request_name} timed out");
            None
        }
    }
}

/// Get the sync status of this node, including both L1 and L2 data. A failed or timed-out
/// sub-request leaves only its own field `None`.
pub async fn get_sync_status<C>(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    config: &crate::config::BridgeConfig,
    citrea_client: &C,
) -> SyncStatus
where
    C: crate::citrea::CitreaClientT,
{
    // These sub-requests are independent and each carries its own timeout, so they run
    // concurrently. Awaited in sequence the worst case was seven times
    // SYNC_STATUS_SUB_REQUEST_TIMEOUT, well past the caller's
    // ENTITY_STATUS_POLL_TIMEOUT, which turned one slow node into a failed status response
    // instead of a response with one missing field.
    let tx_sender_db = clementine_tx_sender::TxSenderDb::from_pool(db.get_pool());
    let (
        wallet_balance,
        rpc_tip_height,
        scanned_height,
        hcp_last_proven_height,
        tx_sender_synced_height,
        bitcoin_fee_rate_sat_vb,
        citrea_l2_block_height,
    ) = tokio::join!(
        timed_optional("get_wallet_balance", get_wallet_balance(rpc)),
        timed_optional("get_rpc_tip_height", get_rpc_tip_height(rpc)),
        timed_optional(
            "min_state_machine_scanned_height",
            db.min_state_machine_scanned_height(None),
        ),
        timed_optional("get_hcp_last_proven_height", get_hcp_last_proven_height(db)),
        timed_optional(
            "get_tx_sender_synced_height",
            tx_sender_db.get_synced_height()
        ),
        timed_optional("get_bitcoin_fee_rate", get_bitcoin_fee_rate(rpc, config)),
        timed_optional(
            "get_citrea_l2_block_height",
            citrea_client.get_current_l2_block_height(),
        ),
    );

    let state_manager_scanned_height = match scanned_height {
        // An entity with no state machine has nothing to scan, so it is current with
        // whatever the chain has finalized rather than behind it. Reporting nothing here
        // would read as "never synced" to everything that watches this height.
        Some(None) => rpc_tip_height
            .and_then(|tip_height| config.finality_depth.latest_finalized_height(tip_height)),
        Some(height) => height,
        None => None,
    };

    SyncStatus {
        wallet_balance,
        rpc_tip_height,
        hcp_last_proven_height: hcp_last_proven_height.flatten(),
        tx_sender_synced_height: tx_sender_synced_height.flatten(),
        state_manager_scanned_height,
        bitcoin_fee_rate_sat_vb,
        citrea_l2_block_height,
    }
}

#[cfg(test)]
mod tests {
    use bitcoincore_rpc::RpcApi;

    use crate::{
        proto::{Empty, EntityType},
        test::common::{
            citrea::MockCitreaClient, create_actors, create_regtest_rpc,
            create_test_config_with_thread_name, test_actors::entity_client,
        },
    };
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use std::time::Duration;

    #[tokio::test]
    async fn test_get_sync_status_should_not_fail() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let actors = create_actors::<MockCitreaClient>(&config).await;

        let signer_config = &actors.get_signer_by_index(0).unwrap().config;
        let (node_url, wallet_name) = signer_config
            .bitcoin_rpc
            .url
            .rsplit_once("/wallet/")
            .expect("test signer should use a wallet RPC endpoint");
        let node_rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: node_url.to_owned(),
                ..signer_config.bitcoin_rpc.clone()
            },
            signer_config.finality_depth,
            None,
        )
        .await
        .unwrap();
        node_rpc.unload_wallet(Some(wallet_name)).await.unwrap();

        // try to get status which includes balance
        let signer = actors.get_signer_by_index(0).unwrap();
        let res = entity_client(signer.addr, &signer.config)
            .unwrap()
            .get_current_status(Empty {})
            .await;

        // expect result to be Ok(_)
        assert!(res.is_ok(), "Expected Ok(_) but got {res:?}");

        // expect the balance to be None because the wallet was unloaded
        assert_eq!(res.unwrap().into_inner().wallet_balance_sats, None);
    }

    #[tokio::test]
    async fn test_get_sync_status() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let actors = create_actors::<MockCitreaClient>(&config).await;
        let mut aggregator = actors.get_aggregator();
        // wait for entities to sync a bit, this might cause flakiness, if so increase sleep time or make it serial
        tokio::time::sleep(Duration::from_secs(40)).await;
        let entity_statuses = aggregator
            .get_entity_statuses(tonic::Request::new(Empty {}))
            .await
            .unwrap()
            .into_inner();
        // it should have statuses for all entities.
        assert_eq!(
            entity_statuses.entity_statuses.len(),
            config.test_params.all_operators_secret_keys.len()
                + config.test_params.all_signers_secret_keys.len()
                + config.test_params.all_watchtower_secret_keys.len()
                + 1
        );

        for entity in entity_statuses.entity_statuses {
            let entity_type = entity
                .entity_id
                .as_ref()
                .and_then(|id| EntityType::try_from(id.kind).ok())
                .expect("entity type should be set");
            let status = entity.status_result.unwrap();
            match status {
                crate::proto::entity_status_with_id::StatusResult::Status(status) => {
                    tracing::info!("Status: {:#?}", status);
                    {
                        if matches!(
                            entity_type,
                            EntityType::Operator | EntityType::Watchtower | EntityType::Aggregator
                        ) {
                            assert!(
                                status
                                    .tx_sender_synced_height
                                    .expect("tx_sender_synced_height is None")
                                    > 0
                            );
                        }
                        if matches!(entity_type, EntityType::Operator | EntityType::Watchtower) {
                            assert!(
                                status
                                    .state_manager_scanned_height
                                    .expect("state_manager_scanned_height is None")
                                    > 0
                            );
                        }
                        assert!(status.rpc_tip_height.expect("rpc_tip_height is None") > 0);
                        assert!(status.wallet_balance_sats.is_some());
                        assert!(
                            status
                                .btc_fee_rate_sat_vb
                                .expect("btc_fee_rate_sat_vb is None")
                                > 0
                        );
                        assert!(status.citrea_l2_block_height.is_some());
                    }
                }
                crate::proto::entity_status_with_id::StatusResult::Err(error) => {
                    let error_msg = &error.error;
                    panic!("Couldn't get entity status: {error_msg}");
                }
            }
        }
    }
}
