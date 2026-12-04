mod db;
mod encryption;
mod entities;
pub(crate) mod garbled_setup;
mod service;

pub use service::serve;
pub mod tasks;

use crate::node::services::NodeServices;
use crate::node::tasks::{
    start_citrea_checkpoint_refresh, start_registered_keys_refresh, start_tx_sender,
};
use entities::Entities;
use std::sync::Arc;

use crate::aggregator::garbled_setup::AggregatorGarbledSetupPairRunner;
use crate::aggregator::tasks::deposit_worker::{
    AggregatorDepositWorker, AGGREGATOR_DEPOSIT_WORKER_POLL_DELAY,
};
use crate::aggregator::tasks::metric_publisher::{
    AggregatorMetricPublisher, AGGREGATOR_METRIC_PUBLISHER_POLL_DELAY,
};
use crate::citrea::CitreaClientT;
use crate::constants::ENTITY_COMP_DATA_POLL_TIMEOUT;
use crate::garbled_setup::params::garbled_setup_concurrency_limit;
use crate::garbled_setup::session::orchestration::{
    run_pair_work_with_limits, GarbledSetupPairWork,
};
use crate::garbled_setup::{GarbledSetupPairRunResult, GarbledSetupPairSuccess};
use crate::identity::registered_keys::RegisteredKeys;
use crate::node::compatibility::CompatibilityParams;
use crate::node::entity_service::EntityNode;
use crate::node::metrics::get_sync_status;
use crate::proto::entity_data_with_id::DataResult;
use crate::proto::{self, CompatibilityParamsRpc, EntityStatus, EntityType};
use crate::proto::{EntityDataWithId, EntityId as RPCEntityId};
use crate::protocol::deposit::DepositData;
use crate::task::errors::RecentTaskErrors;
use crate::task::BackgroundTasks;
use crate::tx_sender::TxSenderClient;
use crate::{
    config::BridgeConfig,
    database::Database,
    proto::{
        clementine_operator_client::ClementineOperatorClient,
        clementine_signer_client::ClementineSignerClient,
    },
};
use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;
use tokio::sync::Mutex;
use tonic::async_trait;

/// Aggregator struct.
/// This struct coordinates setup, direct signer signatures, and operator/watchtower communication.
#[derive(Debug, Clone)]
pub struct Aggregator<C: CitreaClientT> {
    pub(crate) rpc: ExtendedBitcoinRpc,
    pub(crate) db: Database,
    pub(crate) config: BridgeConfig,
    pub(crate) tx_sender: TxSenderClient,
    pub(crate) citrea_client: C,
    pub(crate) registered_keys: RegisteredKeys,
    entities: Entities,
    /// Mutex to ensure only one setup runs at a time
    setup_mutex: Arc<Mutex<()>>,
    task_errors: RecentTaskErrors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityId {
    Signer(SignerId),
    Watchtower(WatchtowerId),
    Operator(OperatorId),
    Aggregator,
}

/// Wrapper struct that renders the signer id in the logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignerId(pub XOnlyPublicKey);

/// Wrapper struct that renders the watchtower id in the logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WatchtowerId(pub XOnlyPublicKey);

/// Wrapper struct that renders the operator id in the logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperatorId(pub XOnlyPublicKey);

#[derive(Debug, Clone)]
pub struct SetupReadiness {
    pub index: usize,
    pub xonly_pk: XOnlyPublicKey,
    pub error: Option<String>,
}

impl From<EntityId> for RPCEntityId {
    fn from(id: EntityId) -> Self {
        let (kind, id) = match id {
            EntityId::Signer(SignerId(key)) => (EntityType::Signer, key.to_string()),
            EntityId::Watchtower(WatchtowerId(key)) => (EntityType::Watchtower, key.to_string()),
            EntityId::Operator(OperatorId(key)) => (EntityType::Operator, key.to_string()),
            EntityId::Aggregator => (EntityType::Aggregator, "Aggregator".to_string()),
        };
        Self {
            kind: kind as i32,
            id,
        }
    }
}

impl std::fmt::Display for EntityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EntityId::Aggregator => write!(f, "Aggregator"),
            EntityId::Signer(id) => write!(f, "{id}"),
            EntityId::Watchtower(id) => write!(f, "{id}"),
            EntityId::Operator(id) => write!(f, "{id}"),
        }
    }
}

impl std::fmt::Display for SignerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signer({})", &self.0.to_string()[..10])
    }
}

impl std::fmt::Display for WatchtowerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Watchtower({})", &self.0.to_string()[..10])
    }
}

impl std::fmt::Display for OperatorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Operator({})", &self.0.to_string()[..10])
    }
}

/// Wrapper struct that matches signer clients with their ids.
#[derive(Debug, Clone)]
pub struct ParticipatingSigners(
    pub Vec<(ClementineSignerClient<tonic::transport::Channel>, SignerId)>,
);

impl ParticipatingSigners {
    pub fn new(
        mut signers: Vec<(ClementineSignerClient<tonic::transport::Channel>, SignerId)>,
    ) -> Self {
        // Bridge requires signer x-only keys in strictly ascending script order.
        signers.sort_unstable_by_key(|(_, id)| id.0);
        Self(signers)
    }

    pub fn clients(&self) -> Vec<ClementineSignerClient<tonic::transport::Channel>> {
        self.0.iter().map(|(client, _)| client.clone()).collect()
    }

    pub fn ids(&self) -> Vec<SignerId> {
        self.0.iter().map(|(_, id)| *id).collect()
    }

    /// Returns each signer's id with its client, in signer order.
    pub fn iter(
        &self,
    ) -> impl Iterator<Item = (SignerId, ClementineSignerClient<tonic::transport::Channel>)> + '_
    {
        self.0.iter().map(|(client, id)| (*id, client.clone()))
    }
}

/// Wrapper struct that matches operator clients with their ids.
#[derive(Debug, Clone)]
pub struct ParticipatingOperators(
    pub  Vec<(
        ClementineOperatorClient<tonic::transport::Channel>,
        OperatorId,
    )>,
);

impl ParticipatingOperators {
    pub fn new(
        operators: Vec<(
            ClementineOperatorClient<tonic::transport::Channel>,
            OperatorId,
        )>,
    ) -> Self {
        Self(operators)
    }
}

impl<C> Aggregator<C>
where
    C: CitreaClientT,
{
    pub async fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let aggregator_config = config.aggregator_config()?.clone();
        let NodeServices {
            config,
            rpc,
            db,
            citrea_client,
            registered_keys,
        } = NodeServices::<C>::connect(config).await?;
        let entities = Entities::connect(&config, &aggregator_config)?;

        let tx_sender =
            TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(db.get_pool()));

        tracing::info!(
            "Aggregator created with {} signers, {} watchtowers and {} operators",
            entities.signers.len(),
            entities.watchtowers.len(),
            entities.operators.len(),
        );

        Ok(Aggregator {
            rpc,
            db,
            config,
            tx_sender,
            citrea_client,
            registered_keys,
            entities,
            setup_mutex: Arc::new(Mutex::new(())),
            task_errors: RecentTaskErrors::default(),
        })
    }

    /// Starts the aggregator's background tasks, which run until the returned set is dropped.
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
        let aggregator = self.clone();
        tasks
            .spawn(AGGREGATOR_DEPOSIT_WORKER_POLL_DELAY, move || {
                std::future::ready(Ok(AggregatorDepositWorker::new(aggregator.clone())))
            })
            .await?;
        let aggregator = self.clone();
        tasks
            .spawn(AGGREGATOR_METRIC_PUBLISHER_POLL_DELAY, move || {
                std::future::ready(Ok(AggregatorMetricPublisher::new(aggregator.clone())))
            })
            .await?;
        Ok(tasks)
    }

    pub(crate) fn append_setup_readiness_error(readiness: &mut SetupReadiness, error: String) {
        readiness.error = Some(match readiness.error.take() {
            Some(existing) => format!("{existing}; {error}"),
            None => error,
        });
    }

    /// Returns configured signer clients whose keys are active in the Bridge contract, in contract order.
    pub async fn get_active_participating_signers(
        &self,
    ) -> Result<ParticipatingSigners, BridgeError> {
        let active_signer_xonly_pks = self.citrea_client.get_signers().await?;

        let mut participating_signers = Vec::with_capacity(active_signer_xonly_pks.len());
        for signer_xonly_pk in active_signer_xonly_pks {
            let Some(client) = self.entities.signers.client_by_key(&signer_xonly_pk) else {
                return Err(eyre::eyre!(
                    "active Bridge signer {signer_xonly_pk} does not have a configured endpoint"
                )
                .into());
            };
            participating_signers.push((client.clone(), SignerId(signer_xonly_pk)));
        }

        Ok(ParticipatingSigners::new(participating_signers))
    }

    /// Returns configured signer clients that are participating in the deposit, in deposit order.
    pub fn get_participating_signers(
        &self,
        deposit_data: &DepositData,
    ) -> Result<ParticipatingSigners, BridgeError> {
        let mut participating_signers = Vec::new();
        for signer_pk in deposit_data.get_signer_xonly_pks() {
            let Some(client) = self.entities.signers.client_by_key(&signer_pk) else {
                tracing::error!(
                    "Signer public key not found. Deposit data signer keys: {:?}, self signer keys: {:?}",
                    deposit_data.get_signer_xonly_pks(),
                    self.entities.signers.keys().collect::<Vec<_>>()
                );
                return Err(BridgeError::SignerNotFound(signer_pk));
            };
            participating_signers.push((client.clone(), SignerId(signer_pk)));
        }

        Ok(ParticipatingSigners::new(participating_signers))
    }

    /// Returns configured signer clients for a deposit and the deposit signers without a
    /// configured endpoint.
    pub fn get_available_participating_signers(
        &self,
        deposit_data: &DepositData,
    ) -> (ParticipatingSigners, Vec<SignerId>) {
        let mut available = Vec::new();
        let mut unavailable = Vec::new();
        for signer_pk in deposit_data.get_signer_xonly_pks() {
            match self.entities.signers.client_by_key(&signer_pk) {
                Some(client) => available.push((client.clone(), SignerId(signer_pk))),
                None => unavailable.push(SignerId(signer_pk)),
            }
        }
        (ParticipatingSigners::new(available), unavailable)
    }

    /// Returns configured operator clients that match the requested x-only keys, in requested order,
    /// plus requested keys without a configured endpoint.
    pub fn get_available_participating_operators(
        &self,
        operators: &[XOnlyPublicKey],
    ) -> (ParticipatingOperators, Vec<XOnlyPublicKey>) {
        let mut participating_operators = Vec::new();
        let mut missing_operators = Vec::new();
        for operator_pk in operators.iter().copied() {
            match self.entities.operators.client_by_key(&operator_pk) {
                Some(client) => {
                    participating_operators.push((client.clone(), OperatorId(operator_pk)))
                }
                None => missing_operators.push(operator_pk),
            }
        }

        (
            ParticipatingOperators::new(participating_operators),
            missing_operators,
        )
    }

    /// The status of every operator, signer and watchtower, then this aggregator's own. An
    /// entity that cannot be reached or answers with an error gets an error entry; the other
    /// entries are unaffected.
    pub(crate) async fn entity_statuses_including_self(
        &self,
    ) -> Vec<(EntityId, Result<EntityStatus, String>)> {
        tracing::debug!("Getting entities status");
        let (mut statuses, own_status) =
            tokio::join!(self.entities.statuses(), self.current_status());
        statuses.push((EntityId::Aggregator, Ok(own_status)));
        statuses
    }

    /// The public addresses of every operator, signer and watchtower, then this aggregator's own.
    /// An entity that cannot be reached or answers with an error gets an error entry; the other
    /// entries are unaffected.
    pub(crate) async fn entity_addresses_including_self(
        &self,
    ) -> Vec<(EntityId, Result<proto::EntityAddresses, String>)> {
        let (mut addresses, own_addresses) =
            tokio::join!(self.entities.addresses(), self.addresses());
        addresses.push((
            EntityId::Aggregator,
            own_addresses.map_err(|e| e.to_string()),
        ));
        addresses
    }

    pub async fn get_compatibility_data_from_entities(
        &self,
    ) -> Result<Vec<EntityDataWithId>, BridgeError> {
        let own_params: Result<CompatibilityParamsRpc, eyre::Report> =
            CompatibilityParams::from_config(&self.config).try_into();
        let own_entry = (EntityId::Aggregator, own_params.map_err(|e| e.to_string()));
        Ok(self
            .entities
            .compatibility_params()
            .await
            .into_iter()
            .chain([own_entry])
            .map(|(entity_id, result)| EntityDataWithId {
                entity_id: Some(entity_id.into()),
                data_result: Some(match result {
                    Ok(params) => DataResult::Data(params),
                    Err(error) => DataResult::Error(error),
                }),
            })
            .collect())
    }

    /// Checks that an operator is reachable and compatible with this aggregator.
    pub async fn check_compatibility_with_participating_operator(
        &self,
        operator_id: OperatorId,
    ) -> Result<(), BridgeError> {
        let params = self
            .entities
            .operators
            .compatibility_params_of(&operator_id.0, ENTITY_COMP_DATA_POLL_TIMEOUT)
            .await
            .map_err(|e| {
                eyre::eyre!("Error while retrieving {operator_id} compatibility params: {e:#}")
            })?;
        CompatibilityParams::from_config(&self.config)
            .is_compatible(&params)
            .map_err(|e| eyre::eyre!("Clementine not compatible with {operator_id}: {e}"))?;
        Ok(())
    }

    /// Claims the right to run a setup, or returns `None` if one is already running.
    ///
    /// The caller must hold the guard for the whole setup. A setup fans out to every entity and is expensive (and also unnecessary if there are no errors, a setup has to be completed only once), so a second caller is refused.
    pub(crate) fn try_claim_setup(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.setup_mutex.clone().try_lock_owned().ok()
    }

    /// Runs the garbled setup for every operator/watchtower pair.
    ///
    /// The caller must hold the setup claim from [`Self::try_claim_setup`].
    pub(crate) async fn run_garbled_setup_for_all_pairs(
        &self,
        operator_xonly_pks: &[(usize, XOnlyPublicKey)],
        watchtower_xonly_pks: &[(usize, XOnlyPublicKey)],
    ) -> Result<Vec<GarbledSetupPairRunResult>, BridgeError> {
        let mut pairs = Vec::new();
        for (operator_index, operator_xonly_pk) in operator_xonly_pks.iter().copied() {
            for (watchtower_index, watchtower_xonly_pk) in watchtower_xonly_pks.iter().copied() {
                pairs.push(GarbledSetupPairWork {
                    operator_index,
                    watchtower_index,
                    operator_xonly_pk,
                    watchtower_xonly_pk,
                });
            }
        }

        let aggregator = self.clone();
        let pair_results = run_pair_work_with_limits(
            pairs,
            self.entities.operators.len(),
            self.entities.watchtowers.len(),
            garbled_setup_concurrency_limit(),
            move |pair| {
                let aggregator = aggregator.clone();
                async move {
                    aggregator
                        .run_garbled_setup_pair(pair)
                        .await
                        .map_err(|err| format!("{err:#}"))
                }
            },
        )
        .await;

        for result in &pair_results {
            if let Err(err) = &result.result {
                tracing::error!(
                    operator_xonly_pk = %result.operator_xonly_pk,
                    watchtower_xonly_pk = %result.watchtower_xonly_pk,
                    error = %err,
                    "garbled setup pair failed"
                );
            }
        }

        self.sync_garbled_setups_to_citrea().await?;

        Ok(pair_results)
    }

    /// Proves every completed setup of the current bridge version and security council to
    /// ClementineActors.
    ///
    /// A failed pair does not stop the others. The first error is returned at the end.
    pub(crate) async fn sync_garbled_setups_to_citrea(&self) -> Result<(), BridgeError> {
        let paramset = self.config.protocol_paramset();
        let records = self
            .db
            .get_aggregator_garbled_setup_circuit_txs(None, paramset.bridge_version)
            .await?;
        if records.is_empty() {
            return Ok(());
        }
        let security_council = self.citrea_client.get_security_council().await?;
        // Citrea's `pending` nonce ignores its mempool, so the loop numbers its sends itself. A
        // failed send leaves its nonce to the next proof, so no nonce gap remains.
        let mut nonce = self.citrea_client.next_nonce().await?;
        let mut first_error = None;
        for record in records
            .into_iter()
            .filter(|record| record.context.identity.security_council == security_council)
        {
            let source_utxo = record.context.source_utxo(paramset);
            tracing::debug!(
                txid = %record.txid,
                operator = %record.context.operator_xonly_pk,
                watchtower = %record.context.watchtower_xonly_pk,
                "syncing aggregator garbled setup proof to ClementineActors"
            );
            let result = self
                .citrea_client
                .prove_garbled_setup(
                    &record.completed_tx,
                    record.context.operator_xonly_pk,
                    record.context.watchtower_xonly_pk,
                    &source_utxo.txout,
                    Some(nonce),
                )
                .await
                .wrap_err_with(|| {
                    format!(
                        "failed to prove garbled setup for operator {} and watchtower {}",
                        record.context.operator_xonly_pk, record.context.watchtower_xonly_pk
                    )
                });
            match result {
                Ok(true) => nonce += 1,
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(
                        txid = %record.txid,
                        error = ?error,
                        "Garbled setup proof sync failed; continuing with the other pairs"
                    );
                    first_error.get_or_insert(BridgeError::from(error));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn run_garbled_setup_pair(
        &self,
        pair: GarbledSetupPairWork,
    ) -> Result<GarbledSetupPairSuccess, BridgeError> {
        AggregatorGarbledSetupPairRunner::new(self, pair)
            .run()
            .await
    }
}

#[async_trait]
impl<C> EntityNode for Aggregator<C>
where
    C: CitreaClientT,
{
    fn config(&self) -> &BridgeConfig {
        &self.config
    }

    fn bitcoin_rpc(&self) -> &ExtendedBitcoinRpc {
        &self.rpc
    }

    fn tx_sender(&self) -> Option<&TxSenderClient> {
        Some(&self.tx_sender)
    }

    /// The aggregator's own status.
    async fn current_status(&self) -> proto::EntityStatus {
        get_sync_status(&self.db, &self.rpc, &self.config, &self.citrea_client)
            .await
            .into_entity_status(self.task_errors.snapshot())
    }
}
