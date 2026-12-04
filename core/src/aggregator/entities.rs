//! The aggregator's entities: the gRPC clients and the pinned key of every configured
//! operator, signer and watchtower.

use std::future::Future;
use std::time::Duration;

use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;
use eyre::Context;
use futures::future::join_all;
use tonic::transport::Channel;

use super::{EntityId, OperatorId, SetupReadiness, SignerId, WatchtowerId};
use crate::config::{AggregatorConfig, BridgeConfig, EntityEndpoint, GrpcLimits};
use crate::constants::{ENTITY_COMP_DATA_POLL_TIMEOUT, ENTITY_STATUS_POLL_TIMEOUT};
use crate::node::compatibility::CompatibilityParams;
use crate::proto::clementine_entity_client::ClementineEntityClient;
use crate::proto::clementine_operator_client::ClementineOperatorClient;
use crate::proto::clementine_signer_client::ClementineSignerClient;
use crate::proto::clementine_watchtower_client::ClementineWatchtowerClient;
use crate::proto::{CompatibilityParamsRpc, Empty, EntityAddresses, EntityStatus};
use crate::rpc::{self, TrustedServer};
use crate::utils::timed_request;

type CommonClient = ClementineEntityClient<Channel>;

async fn compatibility_params_rpc(
    mut client: CommonClient,
    timeout: Duration,
) -> Result<CompatibilityParamsRpc, BridgeError> {
    timed_request(timeout, "Compatibility params request", async {
        Ok(client
            .get_compatibility_params(Empty {})
            .await?
            .into_inner())
    })
    .await
}

async fn compatibility_params(
    client: CommonClient,
    timeout: Duration,
) -> Result<CompatibilityParams, BridgeError> {
    Ok(compatibility_params_rpc(client, timeout)
        .await?
        .try_into()
        .wrap_err("compatibility params conversion failed")?)
}

/// One configured entity. Its role client and its client of the common RPCs share one connection.
#[derive(Debug, Clone)]
struct Entity<Client> {
    xonly_pk: XOnlyPublicKey,
    role_client: Client,
    common_client: CommonClient,
}

/// The role of the entities in an [`EntitySet`].
#[derive(Debug, Clone, Copy)]
enum EntityRole {
    Operator,
    Signer,
    Watchtower,
}

impl EntityRole {
    /// The id of the entity of this role with the key `xonly_pk`.
    fn to_id(self, xonly_pk: XOnlyPublicKey) -> EntityId {
        match self {
            Self::Operator => EntityId::Operator(OperatorId(xonly_pk)),
            Self::Signer => EntityId::Signer(SignerId(xonly_pk)),
            Self::Watchtower => EntityId::Watchtower(WatchtowerId(xonly_pk)),
        }
    }

    /// The role's name in logs and errors.
    fn name(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Signer => "signer",
            Self::Watchtower => "watchtower",
        }
    }
}

/// The configured entities of one role.
#[derive(Debug, Clone)]
pub(crate) struct EntitySet<Client> {
    role: EntityRole,
    /// In config order.
    entities: Vec<Entity<Client>>,
}

impl<Client> EntitySet<Client> {
    /// Creates the clients of each endpoint, which accept only the endpoint's pinned key.
    fn connect(
        endpoints: &[EntityEndpoint],
        connect: impl Fn(Channel, &GrpcLimits) -> Client,
        role: EntityRole,
        config: &BridgeConfig,
    ) -> Result<Self, BridgeError> {
        let entities = endpoints
            .iter()
            .map(|endpoint| {
                let (role_client, common_client) = rpc::get_client(
                    &endpoint.url,
                    |channel, grpc| {
                        (
                            connect(channel.clone(), grpc),
                            rpc::entity_client(channel, grpc),
                        )
                    },
                    &config.secret_key,
                    &config.grpc,
                    TrustedServer::Key(endpoint.xonly_pk),
                )?;
                Ok(Entity {
                    xonly_pk: endpoint.xonly_pk,
                    role_client,
                    common_client,
                })
            })
            .collect::<Result<_, BridgeError>>()?;
        Ok(Self { role, entities })
    }

    /// The number of configured entities.
    pub(crate) fn len(&self) -> usize {
        self.entities.len()
    }

    /// The client at `index` in config order.
    pub(crate) fn client(&self, index: usize) -> &Client {
        &self.entities[index].role_client
    }

    fn entity(&self, xonly_pk: &XOnlyPublicKey) -> Option<&Entity<Client>> {
        self.entities
            .iter()
            .find(|entity| &entity.xonly_pk == xonly_pk)
    }

    /// The client of the entity pinned to `xonly_pk`.
    pub(crate) fn client_by_key(&self, xonly_pk: &XOnlyPublicKey) -> Option<&Client> {
        self.entity(xonly_pk).map(|entity| &entity.role_client)
    }

    /// The pinned keys in config order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = XOnlyPublicKey> + '_ {
        self.entities.iter().map(|entity| entity.xonly_pk)
    }

    /// The compatibility params of the entity pinned to `xonly_pk`, if it answers within
    /// `timeout`.
    pub(crate) async fn compatibility_params_of(
        &self,
        xonly_pk: &XOnlyPublicKey,
        timeout: Duration,
    ) -> Result<CompatibilityParams, BridgeError> {
        let entity = self.entity(xonly_pk).ok_or_else(|| {
            eyre::eyre!("{} {xonly_pk} has no configured endpoint", self.role.name())
        })?;
        compatibility_params(entity.common_client.clone(), timeout).await
    }

    /// Runs `call` concurrently on every common client. Returns each entity's key and
    /// the call's output, in config order.
    async fn query<T, Fut>(
        &self,
        call: impl Fn(XOnlyPublicKey, CommonClient) -> Fut,
    ) -> Vec<(XOnlyPublicKey, T)>
    where
        Fut: Future<Output = T>,
    {
        let call = &call;
        join_all(self.entities.iter().map(|entity| async move {
            (
                entity.xonly_pk,
                call(entity.xonly_pk, entity.common_client.clone()).await,
            )
        }))
        .await
    }

    /// Like [`Self::query`] for an RPC, with each entry named by its entity id.
    async fn query_rpc<T, Fut>(
        &self,
        call: impl Fn(XOnlyPublicKey, CommonClient) -> Fut,
    ) -> Vec<(EntityId, Result<T, String>)>
    where
        Fut: Future<Output = Result<T, BridgeError>>,
    {
        self.query(call)
            .await
            .into_iter()
            .map(|(key, result)| (self.role.to_id(key), result.map_err(|e| e.to_string())))
            .collect()
    }

    /// Every entity's status in config order.
    async fn statuses(&self) -> Vec<(EntityId, Result<EntityStatus, String>)> {
        self.query_rpc(|_, mut client| async move {
            timed_request(ENTITY_STATUS_POLL_TIMEOUT, "Status request", async {
                Ok(client.get_current_status(Empty {}).await?.into_inner())
            })
            .await
        })
        .await
    }

    /// Every entity's public addresses in config order.
    async fn addresses(&self) -> Vec<(EntityId, Result<EntityAddresses, String>)> {
        self.query_rpc(|_, mut client| async move {
            timed_request(ENTITY_STATUS_POLL_TIMEOUT, "Addresses request", async {
                Ok(client.get_addresses(Empty {}).await?.into_inner())
            })
            .await
        })
        .await
    }

    /// Collects setup readiness for the entity set without failing the whole setup pass.
    /// Each entity is queried for its compatibility params, which also checks that it is
    /// reachable. Offline and incompatible errors are recorded on that entity's
    /// [`SetupReadiness`] entry.
    pub(crate) async fn setup_readiness(
        &self,
        own_params: &CompatibilityParams,
    ) -> Vec<SetupReadiness> {
        let name = self.role.name();
        self.query(|_, client| compatibility_params(client, ENTITY_COMP_DATA_POLL_TIMEOUT))
            .await
            .into_iter()
            .enumerate()
            .map(|(index, (xonly_pk, params))| {
                let error = match params {
                    Err(e) => Some(format!("{name} compatibility params retrieval failed: {e}")),
                    Ok(params) => own_params
                        .is_compatible(&params)
                        .err()
                        .map(|e| format!("{name} is incompatible: {e}")),
                };
                SetupReadiness {
                    index,
                    xonly_pk,
                    error,
                }
            })
            .collect()
    }
}

/// Every operator, signer and watchtower the aggregator is configured with.
#[derive(Debug, Clone)]
pub(crate) struct Entities {
    pub(crate) operators: EntitySet<ClementineOperatorClient<Channel>>,
    pub(crate) signers: EntitySet<ClementineSignerClient<Channel>>,
    pub(crate) watchtowers: EntitySet<ClementineWatchtowerClient<Channel>>,
}

impl Entities {
    /// Creates clients for the configured endpoints. Each entity is reached only at its pinned
    /// key.
    pub(crate) fn connect(
        config: &BridgeConfig,
        aggregator_config: &AggregatorConfig,
    ) -> Result<Self, BridgeError> {
        Ok(Self {
            operators: EntitySet::connect(
                &aggregator_config.operator_endpoints,
                rpc::operator_client,
                EntityRole::Operator,
                config,
            )?,
            signers: EntitySet::connect(
                &aggregator_config.signer_endpoints,
                rpc::signer_client,
                EntityRole::Signer,
                config,
            )?,
            watchtowers: EntitySet::connect(
                &aggregator_config.watchtower_endpoints,
                rpc::watchtower_client,
                EntityRole::Watchtower,
                config,
            )?,
        })
    }

    /// The status of every entity, or why it is missing.
    pub(crate) async fn statuses(&self) -> Vec<(EntityId, Result<EntityStatus, String>)> {
        let (operators, signers, watchtowers) = tokio::join!(
            self.operators.statuses(),
            self.signers.statuses(),
            self.watchtowers.statuses(),
        );
        [operators, signers, watchtowers]
            .into_iter()
            .flatten()
            .collect()
    }

    /// The public addresses of every entity, or why they are missing.
    pub(crate) async fn addresses(&self) -> Vec<(EntityId, Result<EntityAddresses, String>)> {
        let (operators, signers, watchtowers) = tokio::join!(
            self.operators.addresses(),
            self.signers.addresses(),
            self.watchtowers.addresses(),
        );
        [operators, signers, watchtowers]
            .into_iter()
            .flatten()
            .collect()
    }

    /// The compatibility params of every entity, or why they are missing.
    pub(crate) async fn compatibility_params(
        &self,
    ) -> Vec<(EntityId, Result<CompatibilityParamsRpc, String>)> {
        let (operators, signers, watchtowers) = tokio::join!(
            self.operators
                .query_rpc(|_, client| compatibility_params_rpc(
                    client,
                    ENTITY_COMP_DATA_POLL_TIMEOUT
                )),
            self.signers.query_rpc(|_, client| compatibility_params_rpc(
                client,
                ENTITY_COMP_DATA_POLL_TIMEOUT
            )),
            self.watchtowers
                .query_rpc(|_, client| compatibility_params_rpc(
                    client,
                    ENTITY_COMP_DATA_POLL_TIMEOUT
                )),
        );
        [operators, signers, watchtowers]
            .into_iter()
            .flatten()
            .collect()
    }
}
