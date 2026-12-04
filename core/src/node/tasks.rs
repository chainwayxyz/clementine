//! Background tasks that several actors start the same way.

use std::future::ready;

use crate::citrea::state::{RefreshCitreaCheckpoint, CITREA_CHECKPOINT_REFRESH_INTERVAL};
use crate::citrea::CitreaClientT;
use crate::config::{BridgeConfig, TX_SENDER_POLL_DELAY};
use crate::database::Database;
use crate::finalized_block_fetcher::FINALIZED_BLOCK_CURSOR_POLL_DELAY;
use crate::header_chain::task::HcpProverTask;
use crate::header_chain::HeaderChainProver;
use crate::identity::registered_keys::{
    RefreshRegisteredKeys, RegisteredKeys, REGISTERED_KEYS_REFRESH_INTERVAL,
};
use crate::node::entity_metric_publisher::{
    EntityMetricPublisher, ENTITY_METRIC_PUBLISHER_INTERVAL,
};
use crate::node::entity_service::EntityNode;
use crate::states::duty_runner::{DutyRunnerTask, DUTY_RUNNER_POLL_DELAY};
use crate::states::task::{MessageConsumerTask, STATE_MANAGER_POLL_DELAY};
use crate::states::{DutyHandler, StateManager};
use crate::task::{BackgroundTasks, Task, TaskVariant};
use crate::tx_sender::task::TxSenderTaskInternal;
use crate::tx_sender::{TxSender, TxSenderClient};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use tonic::async_trait;

#[async_trait]
impl Task for TxSenderTaskInternal {
    const VARIANT: TaskVariant = TaskVariant::TxSender;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        TxSenderTaskInternal::run_once(self).await
    }
}

/// Keeps the keys registered on Citrea up to date. Every actor starts this first.
pub(crate) async fn start_registered_keys_refresh<C: CitreaClientT>(
    tasks: &mut BackgroundTasks,
    registered_keys: &RegisteredKeys,
    citrea_client: &C,
) -> Result<(), BridgeError> {
    let refresh = RefreshRegisteredKeys::new(registered_keys.clone(), citrea_client.clone());
    tasks
        .spawn(REGISTERED_KEYS_REFRESH_INTERVAL, move || {
            ready(Ok(refresh.clone()))
        })
        .await
}

/// Periodically verifies and persists the latest Citrea L2 checkpoint so every actor keeps a warm
/// verified checkpoint for when the LCP is unavailable or behind.
pub(crate) async fn start_citrea_checkpoint_refresh<C: CitreaClientT>(
    tasks: &mut BackgroundTasks,
    citrea_client: &C,
    rpc: &ExtendedBitcoinRpc,
    config: &BridgeConfig,
    db: &Database,
) -> Result<(), BridgeError> {
    let refresh =
        RefreshCitreaCheckpoint::new(citrea_client.clone(), rpc.clone(), config, db.clone());
    tasks
        .spawn(CITREA_CHECKPOINT_REFRESH_INTERVAL, move || {
            ready(Ok(refresh.clone()))
        })
        .await
}

/// Starts the tx sender, which sends and fee-bumps the transactions the actor queues. It uses the
/// actor's `rpc` client.
pub(crate) async fn start_tx_sender(
    tasks: &mut BackgroundTasks,
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
) -> Result<(), BridgeError> {
    let config = config.tx_sender_config();
    let rpc = rpc.clone();
    tasks
        .spawn(TX_SENDER_POLL_DELAY, move || {
            let config = config.clone();
            let rpc = rpc.clone();
            async move {
                Ok(TxSenderTaskInternal::new(
                    TxSender::with_rpc(config, rpc).await?,
                ))
            }
        })
        .await
}

/// Starts the state manager, the duty runner and the header-chain prover of an actor that
/// follows the chain.
pub(crate) async fn start_chain_tasks<H: DutyHandler>(
    tasks: &mut BackgroundTasks,
    handler: H,
    config: &BridgeConfig,
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    tx_sender: &TxSenderClient,
    header_chain_prover: &HeaderChainProver,
) -> Result<(), BridgeError> {
    let state_manager = (
        db.clone(),
        rpc.clone(),
        config.clone(),
        tasks.errors().clone(),
    );
    tasks
        .spawn(STATE_MANAGER_POLL_DELAY, move || {
            let (db, rpc, config, errors) = state_manager.clone();
            async move {
                let state_manager = StateManager::new(db, rpc, config, errors).await?;
                Ok(MessageConsumerTask::new(state_manager))
            }
        })
        .await?;

    let duty_runner = DutyRunnerTask::new(
        handler,
        db.clone(),
        tx_sender.clone(),
        tasks.errors().clone(),
    );
    tasks
        .spawn(DUTY_RUNNER_POLL_DELAY, move || {
            ready(Ok(duty_runner.clone()))
        })
        .await?;

    let hcp_prover = (db.clone(), rpc.clone(), header_chain_prover.clone());
    let paramset = config.protocol_paramset();
    let finality_depth = config.finality_depth;
    tasks
        .spawn(FINALIZED_BLOCK_CURSOR_POLL_DELAY, move || {
            let (db, rpc, prover) = hcp_prover.clone();
            HcpProverTask::new(db, rpc, paramset, finality_depth, prover)
        })
        .await
}

/// Starts the publisher that records the actor's status as local metrics. The aggregator runs
/// its own publisher, which records the status of every entity.
pub(crate) async fn start_metric_publisher<A: EntityNode + Clone>(
    tasks: &mut BackgroundTasks,
    actor: A,
) -> Result<(), BridgeError> {
    tasks
        .spawn(ENTITY_METRIC_PUBLISHER_INTERVAL, move || {
            ready(Ok(EntityMetricPublisher::new(actor.clone())))
        })
        .await
}
