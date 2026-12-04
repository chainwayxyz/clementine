use crate::actor::Actor;
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::header_chain::HeaderChainProver;
use crate::identity::registered_keys::RegisteredKeys;
use crate::node::entity_service::EntityNode;
use crate::node::metrics::get_sync_status;
use crate::node::services::NodeServices;
use crate::node::tasks::{
    start_chain_tasks, start_citrea_checkpoint_refresh, start_metric_publisher,
    start_registered_keys_refresh, start_tx_sender,
};
use crate::proto::EntityStatus;
use crate::protocol::deposit::OperatorData;
use crate::task::errors::RecentTaskErrors;
use crate::task::BackgroundTasks;
use crate::tx_sender::TxSenderClient;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use std::sync::Arc;
use tonic::async_trait;

#[derive(Debug, Clone)]
pub struct Watchtower<C: CitreaClientT> {
    pub(crate) rpc: ExtendedBitcoinRpc,
    pub(crate) signer: Actor,
    pub(crate) db: Database,
    pub(crate) config: BridgeConfig,
    pub tx_sender: TxSenderClient,
    pub header_chain_prover: HeaderChainProver,
    pub citrea_client: C,
    pub(crate) registered_keys: RegisteredKeys,
    pub(crate) watchtower_setup_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) task_errors: RecentTaskErrors,
}

impl<C> Watchtower<C>
where
    C: CitreaClientT,
{
    pub async fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        config.watchtower_config()?;
        let signer = Actor::new(config.secret_key, config.protocol_paramset().network);
        let NodeServices {
            config,
            rpc,
            db,
            citrea_client,
            registered_keys,
        } = NodeServices::<C>::connect(config).await?;
        let tx_sender =
            TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(db.get_pool()));
        let header_chain_prover = HeaderChainProver::new(&config, rpc.clone(), db.clone()).await?;
        let setup_concurrency_limit =
            crate::garbled_setup::params::garbled_setup_concurrency_limit();
        Ok(Self {
            rpc,
            signer,
            db,
            config,
            tx_sender,
            header_chain_prover,
            citrea_client,
            registered_keys,
            watchtower_setup_semaphore: Arc::new(tokio::sync::Semaphore::new(
                setup_concurrency_limit,
            )),
            task_errors: RecentTaskErrors::default(),
        })
    }

    /// Starts the watchtower's background tasks, which run until the returned set is dropped.
    pub(crate) async fn start_background_tasks(&self) -> Result<BackgroundTasks, BridgeError> {
        let mut tasks = BackgroundTasks::new(self.task_errors.clone());
        start_registered_keys_refresh(&mut tasks, &self.registered_keys, &self.citrea_client)
            .await?;
        start_citrea_checkpoint_refresh(
            &mut tasks,
            &self.citrea_client,
            &self.rpc,
            &self.config,
            &self.db,
        )
        .await?;
        start_tx_sender(&mut tasks, &self.config, &self.rpc).await?;
        start_chain_tasks(
            &mut tasks,
            self.clone(),
            &self.config,
            &self.db,
            &self.rpc,
            &self.tx_sender,
            &self.header_chain_prover,
        )
        .await?;
        self.track_setup_operators().await?;
        start_metric_publisher(&mut tasks, self.clone()).await?;
        Ok(tasks)
    }

    /// The operators this watchtower has a completed garbled setup with, which are the ones it
    /// can challenge and therefore the ones it follows.
    pub(crate) async fn setup_operators(&self) -> Result<Vec<OperatorData>, BridgeError> {
        self.db
            .get_garbled_setup_operators(None, self.config.protocol_paramset().bridge_version)
            .await
    }

    /// Starts a kickoff watcher for every operator this watchtower has a completed setup with.
    ///
    /// A setup starts the same watcher when it stores its completed `CircuitGenerated`. This
    /// recovers it at startup; dispatching is idempotent.
    pub async fn track_setup_operators(&self) -> Result<(), BridgeError> {
        let operators = self.setup_operators().await?;
        if operators.is_empty() {
            return Ok(());
        }

        let mut dbtx = self.db.begin_transaction().await?;
        for operator in operators {
            crate::events::dispatch(
                &mut dbtx,
                crate::events::SystemEvent::NewKickoffWatcher {
                    operator_data: operator,
                    reset: false,
                },
            )
            .await?;
        }
        dbtx.commit().await?;
        Ok(())
    }
}

#[async_trait]
impl<C> EntityNode for Watchtower<C>
where
    C: CitreaClientT,
{
    fn config(&self) -> &BridgeConfig {
        &self.config
    }

    fn bitcoin_rpc(&self) -> &ExtendedBitcoinRpc {
        &self.rpc
    }

    fn tx_sender(&self) -> Option<&crate::tx_sender::TxSenderClient> {
        Some(&self.tx_sender)
    }

    async fn current_status(&self) -> EntityStatus {
        get_sync_status(&self.db, &self.rpc, &self.config, &self.citrea_client)
            .await
            .into_entity_status(self.task_errors.snapshot())
    }
}
