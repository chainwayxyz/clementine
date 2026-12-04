//! Utility struct to control the actors in the test
use crate::citrea::{CitreaClient, CitreaClientT, TestClementineActorSet};
use crate::config::{
    protocol::ProtocolParamset, ActorSettings, AggregatorConfig, BridgeConfig, EntityEndpoint,
    OperatorConfig, SignerConfig, WatchtowerConfig,
};
use crate::database::Database;
use crate::proto::clementine_aggregator_client::ClementineAggregatorClient;
use crate::proto::clementine_entity_client::ClementineEntityClient;
use crate::proto::clementine_operator_client::ClementineOperatorClient;
use crate::proto::clementine_signer_client::ClementineSignerClient;
use crate::proto::clementine_watchtower_client::ClementineWatchtowerClient;
use crate::proto::EntityType;
use crate::protocol::deposit::OperatorData;
use crate::rpc::{get_client, TrustedServer};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::SECP;
use eyre::Context;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::num::NonZeroUsize;

use bitcoin::{Amount, OutPoint, Txid, XOnlyPublicKey};
use bitcoincore_rpc::RpcApi;
use citrea_e2e::{config::SequencerConfig, node::Node};
use clementine_errors::BridgeError;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Channel;

use super::citrea::{
    ensure_citrea_e2e_address_funded, ensure_citrea_e2e_secret_key_funded,
    publish_pending_l2_transactions,
};
use super::{
    bind_test_listener, initialize_database, setup_aggregator_with_source_confirmation_retry,
    test_aggregator_secret_key, test_citrea_secret_key, test_emergency_stop_encryption_public_key,
    test_security_council,
};

const TEST_ACTOR_WALLET_FUNDING: Amount = Amount::from_sat(5_000_000_000);
const POSTGRES_IDENTIFIER_MAX_BYTES: usize = 63;

fn assert_test_actor_db_name(actor: &str, base_db_name: &str, db_name: &str) {
    assert!(
        db_name.len() <= POSTGRES_IDENTIFIER_MAX_BYTES,
        "test actor database name is too long for {actor}: `{db_name}` is {} bytes, max is {} bytes. Shorten base db_name `{base_db_name}`.",
        db_name.len(),
        POSTGRES_IDENTIFIER_MAX_BYTES
    );
}

/// Binds `addr`, waiting up to 20 seconds for the server that used it to release it.
async fn rebind_actor_listener(addr: SocketAddr) -> eyre::Result<TcpListener> {
    for _ in 0..400 {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => {
                return Err(eyre::Report::new(e).wrap_err(format!("Failed to rebind {addr}")));
            }
        }
    }

    Err(eyre::eyre!("{addr} was not released within 20 seconds"))
}

/// Configures an actor's address.
fn configure_transport(
    config: &mut BridgeConfig,
    listener: &TcpListener,
) -> eyre::Result<SocketAddr> {
    let addr = listener
        .local_addr()
        .wrap_err("Failed to read the address of a test actor listener")?;

    config.host = addr.ip().to_string();
    config.port = addr.port();

    Ok(addr)
}

/// Registers these actors in the test contracts, replacing any actors registered before.
pub(crate) async fn set_test_actor_set<C: CitreaClientT>(
    config: &BridgeConfig,
    signers: Vec<XOnlyPublicKey>,
    candidate_operators: Vec<XOnlyPublicKey>,
    operator_collaterals: Vec<(XOnlyPublicKey, OutPoint)>,
    candidate_watchtowers: Vec<XOnlyPublicKey>,
) -> eyre::Result<()> {
    C::set_test_clementine_actor_set(
        config.citrea_rpc_url.clone(),
        config.citrea_light_client_prover_url.clone(),
        config.citrea_chain_id,
        config.citrea_request_timeout,
        TestClementineActorSet {
            bridge_version: config.protocol_paramset().bridge_version,
            security_council: test_security_council(config),
            signers,
            candidate_operators,
            operator_collaterals,
            candidate_watchtowers,
        },
    )
    .await?;
    Ok(())
}

fn actor_endpoint(addr: SocketAddr) -> String {
    format!("https://{addr}")
}

/// The endpoint of the actor at `addr`, pinned to the key of `secret_key`.
fn pinned_endpoint(addr: SocketAddr, secret_key: &bitcoin::secp256k1::SecretKey) -> EntityEndpoint {
    EntityEndpoint {
        xonly_pk: secret_key.x_only_public_key(&SECP).0,
        url: actor_endpoint(addr),
    }
}

/// Connects to the actor at `addr` as its owner.
fn owner_client<CLIENT>(
    addr: SocketAddr,
    connect: impl FnOnce(Channel) -> CLIENT,
    config: &BridgeConfig,
) -> eyre::Result<CLIENT> {
    let own_key = config.secret_key.x_only_public_key(&SECP).0;
    Ok(get_client(
        &actor_endpoint(addr),
        |channel, _| connect(channel),
        &config.secret_key,
        &config.grpc,
        TrustedServer::Key(own_key),
    )?)
}

/// Connects to the entity service of the actor at `addr` as its owner.
pub fn entity_client(
    addr: SocketAddr,
    config: &BridgeConfig,
) -> eyre::Result<ClementineEntityClient<Channel>> {
    owner_client(addr, ClementineEntityClient::new, config)
}

fn node_rpc_url(base_rpc_url: &str) -> String {
    let base_rpc_url = base_rpc_url.trim_end_matches('/');
    base_rpc_url.rsplit_once("/wallet/").map_or_else(
        || base_rpc_url.to_owned(),
        |(node_url, _)| node_url.to_owned(),
    )
}

fn wallet_rpc_url(base_rpc_url: &str, wallet_name: &str) -> String {
    format!("{}/wallet/{wallet_name}", node_rpc_url(base_rpc_url))
}

fn faucet_wallet_rpc_url(base_rpc_url: &str) -> String {
    let base_rpc_url = base_rpc_url.trim_end_matches('/');
    if base_rpc_url.contains("/wallet/") {
        base_rpc_url.to_owned()
    } else {
        wallet_rpc_url(base_rpc_url, "admin")
    }
}

async fn connect_bitcoin_rpc(
    url: String,
    config: &BridgeConfig,
) -> eyre::Result<ExtendedBitcoinRpc> {
    Ok(ExtendedBitcoinRpc::connect(
        &clementine_config::BitcoinRpcConfig {
            url,
            ..config.bitcoin_rpc.clone()
        },
        config.finality_depth,
        None,
    )
    .await?)
}

async fn ensure_wallet_loaded(
    node_rpc: &ExtendedBitcoinRpc,
    wallet_name: &str,
) -> eyre::Result<()> {
    let wallet_exists = node_rpc
        .list_wallet_dir()
        .await
        .wrap_err("Failed to list Bitcoin wallet directory")?
        .iter()
        .any(|name| name == wallet_name);

    if !wallet_exists {
        node_rpc
            .create_wallet(wallet_name, None, None, None, None)
            .await
            .wrap_err_with(|| format!("Failed to create Bitcoin wallet {wallet_name}"))?;
        return Ok(());
    }

    let wallet_loaded = node_rpc
        .list_wallets()
        .await
        .wrap_err("Failed to list loaded Bitcoin wallets")?
        .iter()
        .any(|name| name == wallet_name);

    if !wallet_loaded {
        node_rpc
            .load_wallet(wallet_name)
            .await
            .wrap_err_with(|| format!("Failed to load Bitcoin wallet {wallet_name}"))?;
    }

    Ok(())
}

async fn fund_test_wallet(
    faucet_rpc: &ExtendedBitcoinRpc,
    wallet_rpc: &ExtendedBitcoinRpc,
    wallet_name: &str,
) -> eyre::Result<()> {
    let confirmed_balance = wallet_rpc
        .get_balance(Some(1), None)
        .await
        .wrap_err_with(|| format!("Failed to get confirmed balance for wallet {wallet_name}"))?;
    let confirmed_sats = confirmed_balance.to_sat();
    let target_sats = TEST_ACTOR_WALLET_FUNDING.to_sat();

    if confirmed_sats >= target_sats {
        return Ok(());
    }

    let funding_address = wallet_rpc
        .get_new_address(None, None)
        .await
        .wrap_err_with(|| format!("Failed to get funding address for wallet {wallet_name}"))?
        .assume_checked();

    faucet_rpc
        .send_to_address(
            &funding_address,
            Amount::from_sat(target_sats - confirmed_sats),
        )
        .await
        .wrap_err_with(|| format!("Failed to fund wallet {wallet_name}"))?;
    faucet_rpc
        .mine_blocks(1)
        .await
        .wrap_err_with(|| format!("Failed to confirm funding for wallet {wallet_name}"))?;

    Ok(())
}

/// Creates and funds the actor wallet `wallet_name`, points `config` at it, and returns a client
/// for it.
async fn configure_and_fund_test_wallet(
    config: &mut BridgeConfig,
    base_rpc_url: &str,
    wallet_name: &str,
) -> eyre::Result<ExtendedBitcoinRpc> {
    // Wallet management RPCs ignore the wallet in the URL, so the faucet client can run them.
    let faucet_rpc = connect_bitcoin_rpc(faucet_wallet_rpc_url(base_rpc_url), config)
        .await
        .wrap_err("Failed to connect to faucet Bitcoin wallet")?;
    ensure_wallet_loaded(&faucet_rpc, wallet_name).await?;

    let actor_wallet_url = wallet_rpc_url(base_rpc_url, wallet_name);
    let wallet_rpc = connect_bitcoin_rpc(actor_wallet_url.clone(), config)
        .await
        .wrap_err_with(|| format!("Failed to connect to test wallet {wallet_name}"))?;

    fund_test_wallet(&faucet_rpc, &wallet_rpc, wallet_name).await?;
    config.bitcoin_rpc.url = actor_wallet_url;

    Ok(wallet_rpc)
}

/// Funds enough exact-value outputs for tests that front two payouts before reimbursement.
/// `rpc` is the operator's wallet client.
async fn fund_operator_payout_liquidity(
    rpc: &ExtendedBitcoinRpc,
    config: &BridgeConfig,
) -> eyre::Result<()> {
    use crate::actor::Actor;

    let address = Actor::new(
        config.payout_wallet_secret_key(),
        config.protocol_paramset().network,
    )
    .address;
    for _ in 0..2 {
        rpc.send_to_address(&address, config.protocol_paramset().bridge_amount)
            .await
            .wrap_err("Failed to fund operator payout wallet UTXO")?;
    }
    Ok(())
}

#[derive(Debug)]
pub struct TestSigner<C: CitreaClientT> {
    pub signer: ClementineSignerClient<Channel>,
    pub config: BridgeConfig,
    pub shutdown_tx: oneshot::Sender<()>,
    pub addr: SocketAddr,
    pub client_type: PhantomData<C>,
    pub secret_key: bitcoin::secp256k1::SecretKey,
}

#[derive(Debug)]
pub struct TestWatchtower<C: CitreaClientT> {
    pub watchtower: ClementineWatchtowerClient<Channel>,
    pub config: BridgeConfig,
    pub db: Database,
    /// `None` while the watchtower is stopped.
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    pub addr: SocketAddr,
    pub client_type: PhantomData<C>,
    pub secret_key: bitcoin::secp256k1::SecretKey,
}

#[derive(Debug)]
pub struct TestOperator<C: CitreaClientT> {
    pub operator: ClementineOperatorClient<Channel>,
    pub config: BridgeConfig,
    pub db: Database,
    /// `None` while the operator is stopped.
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    pub addr: SocketAddr,
    pub client_type: PhantomData<C>,
    pub secret_key: bitcoin::secp256k1::SecretKey,
}

#[derive(Debug)]
pub struct TestAggregator {
    pub aggregator: ClementineAggregatorClient<Channel>,
    pub config: BridgeConfig,
    pub shutdown_tx: Option<oneshot::Sender<()>>,
    pub addr: SocketAddr,
}

/// Stops the server at `addr` and waits until it releases the address. The server aborts its
/// background tasks right after that.
async fn stop_server(shutdown_tx: oneshot::Sender<()>, addr: SocketAddr) -> eyre::Result<()> {
    let _ = shutdown_tx.send(());
    drop(rebind_actor_listener(addr).await?);
    Ok(())
}

/// This struct is used to control the actors in the test.
/// It contains signers, watchtowers, operators, and an aggregator.
/// It stores actor metadata and can add or remove actors.
/// After each actor set change, the aggregator is restarted with the current actor set in its config.
/// Signers, watchtowers, and operators are indexed from 0 by creation order.
#[derive(Debug)]
pub struct TestActors<C: CitreaClientT> {
    signers: BTreeMap<usize, TestSigner<C>>,
    watchtowers: BTreeMap<usize, TestWatchtower<C>>,
    operators: BTreeMap<usize, TestOperator<C>>,
    citrea_client: C,
    pub aggregator: TestAggregator,
    /// The next unused index for the signers, to ensure unique numbering
    pub signer_next_index: usize,
    /// The next unused index for the watchtowers, to ensure unique numbering
    pub watchtower_next_index: usize,
    /// The next unused index for the operators, to ensure unique numbering
    pub operator_next_index: usize,
    base_config: BridgeConfig,
}

impl<C: CitreaClientT> TestSigner<C> {
    /// Create a new `TestSigner` instance.
    ///
    /// # Parameters
    /// - `base_config`: The base configuration for all actors. For signers, the database name is appended with the index.
    /// - `index`: The index of the signer (its position in `TestActors`).
    /// - `secret_key`: The secret key of the signer.
    ///
    /// # Returns
    /// Returns a [`Result`](eyre::Result) containing the new [`TestSigner`] instance on success, or an error if creation fails.
    pub async fn new(
        base_config: &BridgeConfig,
        index: usize,
        secret_key: bitcoin::secp256k1::SecretKey,
    ) -> eyre::Result<Self> {
        let mut config_with_new_db = base_config.clone();
        config_with_new_db.postgres.dbname = format!("{}_v{}", base_config.postgres.dbname, index);
        assert_test_actor_db_name(
            "signer",
            &base_config.postgres.dbname,
            &config_with_new_db.postgres.dbname,
        );
        let wallet_name = config_with_new_db.postgres.dbname.clone();
        configure_and_fund_test_wallet(
            &mut config_with_new_db,
            &base_config.bitcoin_rpc.url,
            &wallet_name,
        )
        .await?;
        config_with_new_db.secret_key = secret_key;
        config_with_new_db.actor = ActorSettings::Signer(SignerConfig::default());
        initialize_database(&config_with_new_db).await;

        Self::serve(config_with_new_db, bind_test_listener().await?).await
    }

    /// Serves a signer with `config` on `listener`, using the database it already has.
    async fn serve(mut config: BridgeConfig, listener: TcpListener) -> eyre::Result<Self> {
        configure_transport(&mut config, &listener)?;
        let (addr, shutdown_tx) = crate::signer::serve::<C>(config.clone(), listener).await?;

        let signer_client = owner_client(addr, ClementineSignerClient::new, &config)?;

        Ok(TestSigner {
            signer: signer_client,
            secret_key: config.secret_key,
            config,
            shutdown_tx,
            addr,
            client_type: PhantomData,
        })
    }
}

impl<C: CitreaClientT> TestWatchtower<C> {
    /// Create a new `TestWatchtower` instance.
    pub async fn new(
        base_config: &BridgeConfig,
        index: usize,
        secret_key: bitcoin::secp256k1::SecretKey,
    ) -> eyre::Result<Self> {
        let mut config_with_new_db = base_config.clone();
        config_with_new_db.postgres.dbname = format!("{}_w{}", base_config.postgres.dbname, index);
        assert_test_actor_db_name(
            "watchtower",
            &base_config.postgres.dbname,
            &config_with_new_db.postgres.dbname,
        );
        let wallet_name = config_with_new_db.postgres.dbname.clone();
        configure_and_fund_test_wallet(
            &mut config_with_new_db,
            &base_config.bitcoin_rpc.url,
            &wallet_name,
        )
        .await?;
        config_with_new_db.secret_key = secret_key;
        config_with_new_db.actor = ActorSettings::Watchtower(match &base_config.actor {
            ActorSettings::Watchtower(watchtower) => watchtower.clone(),
            _ => WatchtowerConfig::default(),
        });
        initialize_database(&config_with_new_db).await;

        Self::serve(config_with_new_db).await
    }

    /// Serves a watchtower with `config` on a new address, using the database it already has.
    async fn serve(mut config: BridgeConfig) -> eyre::Result<Self> {
        let listener = bind_test_listener().await?;
        configure_transport(&mut config, &listener)?;
        let (addr, shutdown_tx) = crate::watchtower::serve::<C>(config.clone(), listener).await?;

        let watchtower_client = owner_client(addr, ClementineWatchtowerClient::new, &config)?;

        let db = Database::new(&config).await?;
        Ok(TestWatchtower {
            watchtower: watchtower_client,
            secret_key: config.secret_key,
            config,
            db,
            shutdown_tx: Some(shutdown_tx),
            addr,
            client_type: PhantomData,
        })
    }
}

impl<C: CitreaClientT> TestOperator<C> {
    /// Create a new `TestOperator` instance.
    ///
    /// # Parameters
    /// - `base_config`: The base configuration for all actors.
    /// - `index`: The index of the operator (its position in `TestActors`).
    /// - `secret_key`: The secret key of the operator.
    ///
    /// # Returns
    /// Returns a [`Result`](eyre::Result) containing the new [`TestOperator`] instance on success, or an error if creation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        base_config: &BridgeConfig,
        index: usize,
        secret_key: bitcoin::secp256k1::SecretKey,
        signer_endpoints: &[EntityEndpoint],
        aggregator_endpoint: Option<String>,
        collateral_funding_outpoint: Option<OutPoint>,
    ) -> eyre::Result<Self> {
        let mut operator_config = base_config.clone();
        operator_config.postgres.dbname = format!("{}_o{}", base_config.postgres.dbname, index);
        assert_test_actor_db_name(
            "operator",
            &base_config.postgres.dbname,
            &operator_config.postgres.dbname,
        );
        let wallet_name = operator_config.postgres.dbname.clone();
        let wallet_rpc = configure_and_fund_test_wallet(
            &mut operator_config,
            &base_config.bitcoin_rpc.url,
            &wallet_name,
        )
        .await?;
        operator_config.secret_key = secret_key;
        let mut operator = match &base_config.actor {
            ActorSettings::Operator(op) => op.clone(),
            _ => OperatorConfig::default(),
        };
        operator.operator_fee_collector_address =
            crate::actor::Actor::new(secret_key, base_config.protocol_paramset().network)
                .address
                .as_unchecked()
                .clone();
        operator.operator_collateral_funding_outpoint = collateral_funding_outpoint;
        operator.aggregator_endpoint = aggregator_endpoint;
        operator.signer_endpoints = signer_endpoints.to_vec();
        operator_config.actor = ActorSettings::Operator(operator);
        initialize_database(&operator_config).await;
        fund_operator_payout_liquidity(&wallet_rpc, &operator_config).await?;

        Self::serve(operator_config).await
    }

    /// Serves an operator with `config` on a new address, using the database it already has.
    async fn serve(mut config: BridgeConfig) -> eyre::Result<Self> {
        let listener = bind_test_listener().await?;
        configure_transport(&mut config, &listener)?;
        let (addr, shutdown_tx) = crate::operator::serve::<C>(config.clone(), listener).await?;

        let operator_client = owner_client(addr, ClementineOperatorClient::new, &config)?;

        let db = Database::new(&config).await?;
        Ok(TestOperator {
            operator: operator_client,
            secret_key: config.secret_key,
            config,
            db,
            shutdown_tx: Some(shutdown_tx),
            addr,
            client_type: PhantomData,
        })
    }
}

impl TestAggregator {
    /// Create a new `TestAggregator` instance using its own config plus current entity endpoints.
    ///
    /// # Parameters
    /// - `aggregator_config`: Aggregator configuration, including its database name and wallet URL.
    /// - `listener`: The listener to serve on, bound before the operators that are configured
    ///   with this aggregator's endpoint are created.
    /// - `signer_endpoints`: The URLs of the signers.
    /// - `operator_endpoints`: The URLs of the operators.
    ///
    /// # Returns
    /// Returns a [`Result`](eyre::Result) containing the new [`TestAggregator`] instance on success, or an error if creation fails.
    pub async fn new<C: CitreaClientT>(
        aggregator_config: &BridgeConfig,
        listener: TcpListener,
        signer_endpoints: &[EntityEndpoint],
        watchtower_endpoints: &[EntityEndpoint],
        operator_endpoints: &[EntityEndpoint],
    ) -> eyre::Result<Self> {
        let (deposit_concurrency, deposit_operator_concurrency) = match &aggregator_config.actor {
            ActorSettings::Aggregator(aggregator) => (
                aggregator.deposit_concurrency,
                aggregator.deposit_operator_concurrency,
            ),
            _ => (
                AggregatorConfig::DEFAULT_DEPOSIT_CONCURRENCY,
                AggregatorConfig::DEFAULT_DEPOSIT_OPERATOR_CONCURRENCY,
            ),
        };
        let mut aggregator_config = BridgeConfig {
            secret_key: test_aggregator_secret_key(),
            actor: ActorSettings::Aggregator(AggregatorConfig {
                signer_endpoints: signer_endpoints.to_vec(),
                watchtower_endpoints: watchtower_endpoints.to_vec(),
                operator_endpoints: operator_endpoints.to_vec(),
                citrea_secret_key: test_citrea_secret_key(),
                emergency_stop_encryption_public_key: test_emergency_stop_encryption_public_key(),
                deposit_concurrency,
                deposit_operator_concurrency,
            }),
            ..aggregator_config.clone()
        };
        configure_transport(&mut aggregator_config, &listener)?;

        let (addr, aggregator_shutdown_tx) =
            crate::aggregator::serve::<C>(aggregator_config.clone(), listener).await?;

        let aggregator_client =
            owner_client(addr, ClementineAggregatorClient::new, &aggregator_config)?;

        Ok(TestAggregator {
            aggregator: aggregator_client,
            config: aggregator_config,
            shutdown_tx: Some(aggregator_shutdown_tx),
            addr,
        })
    }
}

impl<C: CitreaClientT> TestActors<C> {
    /// Create a new `TestActors` instance.
    /// The signers and operators are created according to the secret keys in the config.
    ///
    /// # Parameters
    /// - `config`: The base configuration for all actors.
    ///
    /// # Returns
    /// Returns a [`Result`](eyre::Result) containing the new [`TestActors`] instance on success, or an error if creation fails.
    pub async fn new(config: &BridgeConfig) -> eyre::Result<Self> {
        let all_signers_secret_keys = &config.test_params.all_signers_secret_keys;
        let all_watchtower_secret_keys = &config.test_params.all_watchtower_secret_keys;
        let all_operators_secret_keys = &config.test_params.all_operators_secret_keys;

        let citrea_client = C::new(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            None,
            config.citrea_request_timeout,
            config.citrea_max_fee_per_gas,
        )
        .await?;
        // Actors read the registered keys when they start. Collaterals are added once operators
        // have pinned them.
        let xonly_pks = |secret_keys: &[bitcoin::secp256k1::SecretKey]| {
            secret_keys
                .iter()
                .map(|secret_key| secret_key.x_only_public_key(&SECP).0)
                .collect()
        };
        set_test_actor_set::<C>(
            config,
            xonly_pks(all_signers_secret_keys),
            xonly_pks(all_operators_secret_keys),
            vec![],
            xonly_pks(all_watchtower_secret_keys),
        )
        .await?;

        // Operators need the aggregator endpoint before it starts.
        let aggregator_listener = bind_test_listener().await?;
        let aggregator_endpoint = Some(actor_endpoint(
            aggregator_listener
                .local_addr()
                .wrap_err("Failed to read the aggregator's address")?,
        ));

        // Create signers
        let mut signers = BTreeMap::new();
        for (i, &secret_key) in all_signers_secret_keys.iter().enumerate() {
            let signer = TestSigner::new(config, i, secret_key).await?;
            signers.insert(i, signer);
        }

        let signer_endpoints: Vec<_> = signers
            .values()
            .map(|v| pinned_endpoint(v.addr, &v.secret_key))
            .collect();

        let mut watchtowers = BTreeMap::new();
        for (i, &secret_key) in all_watchtower_secret_keys.iter().enumerate() {
            let watchtower = TestWatchtower::new(config, i, secret_key).await?;
            watchtowers.insert(i, watchtower);
        }

        let watchtower_endpoints: Vec<_> = watchtowers
            .values()
            .map(|w| pinned_endpoint(w.addr, &w.secret_key))
            .collect();

        // Create operators
        let mut operators = BTreeMap::new();
        for (i, &secret_key) in all_operators_secret_keys.iter().enumerate() {
            let operator = TestOperator::new(
                config,
                i,
                secret_key,
                &signer_endpoints,
                aggregator_endpoint.clone(),
                None,
            )
            .await?;
            operators.insert(i, operator);
        }

        let operator_endpoints: Vec<_> = operators
            .values()
            .map(|o| pinned_endpoint(o.addr, &o.secret_key))
            .collect();

        // Create aggregator with its own database and Bitcoin wallet.
        let mut aggregator_config = config.clone();
        let aggregator_wallet_name = format!("{}_a0", config.postgres.dbname);
        aggregator_config.postgres.dbname = aggregator_wallet_name.clone();
        assert_test_actor_db_name(
            "aggregator",
            &config.postgres.dbname,
            &aggregator_config.postgres.dbname,
        );
        configure_and_fund_test_wallet(
            &mut aggregator_config,
            &config.bitcoin_rpc.url,
            &aggregator_wallet_name,
        )
        .await?;
        initialize_database(&aggregator_config).await;
        let aggregator = TestAggregator::new::<C>(
            &aggregator_config,
            aggregator_listener,
            &signer_endpoints,
            &watchtower_endpoints,
            &operator_endpoints,
        )
        .await?;

        let num_total_signers = all_signers_secret_keys.len();
        let num_total_watchtowers = all_watchtower_secret_keys.len();
        let num_total_operators = all_operators_secret_keys.len();

        let actors = TestActors {
            signers,
            watchtowers,
            operators,
            citrea_client,
            aggregator,
            signer_next_index: num_total_signers,
            watchtower_next_index: num_total_watchtowers,
            operator_next_index: num_total_operators,
            base_config: config.clone(),
        };
        actors.sync_test_clementine_actor_set().await?;
        Ok(actors)
    }

    async fn sync_test_clementine_actor_set(&self) -> eyre::Result<()> {
        set_test_actor_set::<C>(
            &self.base_config,
            self.get_signer_xonly_pks(),
            self.get_operators_xonly_pks(),
            self.get_operator_collaterals().await?,
            self.get_watchtower_xonly_pks(),
        )
        .await
    }

    pub fn get_operator_client_by_index(&self, index: usize) -> ClementineOperatorClient<Channel> {
        self.operators[&index].operator.clone()
    }

    pub fn get_watchtower_client_by_index(
        &self,
        index: usize,
    ) -> ClementineWatchtowerClient<Channel> {
        self.watchtowers[&index].watchtower.clone()
    }

    pub async fn get_operator_db_and_xonly_pk_by_index(
        &self,
        index: usize,
    ) -> (Database, XOnlyPublicKey) {
        let operator = &self.operators[&index];
        let xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
        (operator.db.clone(), xonly_pk)
    }

    /// Fetches and validates one operator's deposit signatures on demand before withdrawal.
    pub async fn ensure_operator_deposit_signatures(
        &self,
        operator_index: usize,
        move_to_vault_txid: Txid,
    ) -> Result<(), clementine_errors::BridgeError> {
        let operator = self
            .operators
            .get(&operator_index)
            .ok_or_else(|| eyre::eyre!("operator index {operator_index} is not configured"))?;
        let build_data = self
            .get_operator_data(operator_index)
            .await?
            .presigning_build_data();
        crate::operator::ensure_operator_deposit_signatures(
            &operator.db,
            &operator.config,
            move_to_vault_txid,
            &build_data,
        )
        .await
        .map(|_| ())
    }

    pub fn get_aggregator(&self) -> ClementineAggregatorClient<Channel> {
        self.aggregator.aggregator.clone()
    }

    pub fn citrea_client(&self) -> &C {
        &self.citrea_client
    }

    pub fn get_num_signers(&self) -> usize {
        self.signers.len()
    }
    pub fn get_num_watchtowers(&self) -> usize {
        self.watchtowers.len()
    }
    pub fn get_num_operators(&self) -> usize {
        self.operators.len()
    }

    /// The database of the operator or watchtower `GetEntityStatuses` identifies as `id`.
    pub fn duty_entity_db(&self, entity_type: EntityType, id: &str) -> Option<&Database> {
        match entity_type {
            EntityType::Operator => self
                .operators
                .values()
                .find(|operator| operator.secret_key.x_only_public_key(&SECP).0.to_string() == id)
                .map(|operator| &operator.db),
            EntityType::Watchtower => self
                .watchtowers
                .values()
                .find(|watchtower| {
                    watchtower.secret_key.x_only_public_key(&SECP).0.to_string() == id
                })
                .map(|watchtower| &watchtower.db),
            _ => None,
        }
    }

    /// Databases of running operators and watchtowers, which run the duty queue.
    pub fn duty_actor_dbs(&self) -> Vec<(EntityType, String, &Database)> {
        self.operators
            .values()
            .filter(|operator| operator.shutdown_tx.is_some())
            .map(|operator| {
                (
                    EntityType::Operator,
                    operator.secret_key.x_only_public_key(&SECP).0.to_string(),
                    &operator.db,
                )
            })
            .chain(
                self.watchtowers
                    .values()
                    .filter(|watchtower| watchtower.shutdown_tx.is_some())
                    .map(|watchtower| {
                        (
                            EntityType::Watchtower,
                            watchtower.secret_key.public_key(&SECP).to_string(),
                            &watchtower.db,
                        )
                    }),
            )
            .collect()
    }

    pub fn get_operator_by_index(&self, index: usize) -> Option<&TestOperator<C>> {
        self.operators.get(&index)
    }

    /// A config change takes effect when [`Self::start_operator`] starts the operator again.
    pub fn get_operator_mut_by_index(&mut self, index: usize) -> Option<&mut TestOperator<C>> {
        self.operators.get_mut(&index)
    }

    pub fn get_signer_by_index(&self, index: usize) -> Option<&TestSigner<C>> {
        self.signers.get(&index)
    }

    pub fn get_watchtower_by_index(&self, index: usize) -> Option<&TestWatchtower<C>> {
        self.watchtowers.get(&index)
    }

    /// A config change takes effect when [`Self::start_watchtower`] starts the watchtower again.
    pub fn get_watchtower_mut_by_index(&mut self, index: usize) -> Option<&mut TestWatchtower<C>> {
        self.watchtowers.get_mut(&index)
    }

    pub fn get_signers(&self) -> Vec<ClementineSignerClient<Channel>> {
        self.signers.values().map(|v| v.signer.clone()).collect()
    }

    /// Restart the aggregator with the current signer, watchtower, and operator endpoints.
    pub async fn restart_aggregator(&mut self) -> eyre::Result<()> {
        let signer_endpoints: Vec<_> = self
            .signers
            .values()
            .map(|v| pinned_endpoint(v.addr, &v.secret_key))
            .collect();
        let watchtower_endpoints: Vec<_> = self
            .watchtowers
            .values()
            .map(|w| pinned_endpoint(w.addr, &w.secret_key))
            .collect();
        let operator_endpoints: Vec<_> = self
            .operators
            .values()
            .map(|o| pinned_endpoint(o.addr, &o.secret_key))
            .collect();

        if let Some(shutdown_tx) = self.aggregator.shutdown_tx.take() {
            let _ = shutdown_tx.send(());
        }

        // Keep the endpoint stable across the restart.
        let listener = rebind_actor_listener(self.aggregator.addr).await?;
        let aggregator_config = self.aggregator.config.clone();
        // The new aggregator reads the registered keys when it starts.
        self.sync_test_clementine_actor_set().await?;
        let new_aggregator = TestAggregator::new::<C>(
            &aggregator_config,
            listener,
            &signer_endpoints,
            &watchtower_endpoints,
            &operator_endpoints,
        )
        .await?;

        // Update the aggregator field
        self.aggregator = new_aggregator;
        Ok(())
    }

    /// Restarts the aggregator with new deposit worker limits.
    pub async fn restart_aggregator_with_deposit_concurrency(
        &mut self,
        deposit_concurrency: NonZeroUsize,
        deposit_operator_concurrency: NonZeroUsize,
    ) -> eyre::Result<()> {
        let ActorSettings::Aggregator(aggregator) = &mut self.aggregator.config.actor else {
            eyre::bail!("the aggregator config has no aggregator settings");
        };
        aggregator.deposit_concurrency = deposit_concurrency;
        aggregator.deposit_operator_concurrency = deposit_operator_concurrency;
        self.restart_aggregator().await
    }

    /// Remove a signer with the given index and restart the aggregator with the current actor set.
    pub async fn remove_signer(&mut self, index: usize) -> eyre::Result<()> {
        self.signers.remove(&index);
        self.restart_aggregator().await?;
        Ok(())
    }

    /// Removes a watchtower and restarts the aggregator with the current actor set.
    pub async fn remove_watchtower(&mut self, index: usize) -> eyre::Result<()> {
        self.watchtowers
            .remove(&index)
            .ok_or_else(|| eyre::eyre!("watchtower {index} does not exist"))?;
        self.restart_aggregator().await
    }

    /// Stops a watchtower but keeps it in the actor set with its database, so
    /// [`Self::start_watchtower`] can start it again. Synced mining does not wait for it.
    pub async fn stop_watchtower(&mut self, index: usize) -> eyre::Result<()> {
        let watchtower = self
            .watchtowers
            .get_mut(&index)
            .ok_or_else(|| eyre::eyre!("watchtower {index} does not exist"))?;
        let shutdown_tx = watchtower
            .shutdown_tx
            .take()
            .ok_or_else(|| eyre::eyre!("watchtower {index} is already stopped"))?;
        stop_server(shutdown_tx, watchtower.addr).await
    }

    /// Starts a watchtower stopped by [`Self::stop_watchtower`] on its database, at a new address,
    /// and restarts the aggregator with that address.
    pub async fn start_watchtower(&mut self, index: usize) -> eyre::Result<()> {
        let watchtower = self
            .watchtowers
            .get_mut(&index)
            .ok_or_else(|| eyre::eyre!("watchtower {index} does not exist"))?;
        eyre::ensure!(
            watchtower.shutdown_tx.is_none(),
            "watchtower {index} is running"
        );
        *watchtower = TestWatchtower::serve(watchtower.config.clone()).await?;
        self.restart_aggregator().await
    }

    /// Stops an operator but keeps it in the actor set with its database, so
    /// [`Self::start_operator`] can start it again. Synced mining does not wait for it.
    pub async fn stop_operator(&mut self, index: usize) -> eyre::Result<()> {
        let operator = self
            .operators
            .get_mut(&index)
            .ok_or_else(|| eyre::eyre!("operator {index} does not exist"))?;
        let shutdown_tx = operator
            .shutdown_tx
            .take()
            .ok_or_else(|| eyre::eyre!("operator {index} is already stopped"))?;
        stop_server(shutdown_tx, operator.addr).await
    }

    /// Starts an operator stopped by [`Self::stop_operator`] on its database, at a new address,
    /// and restarts the aggregator with that address.
    pub async fn start_operator(&mut self, index: usize) -> eyre::Result<()> {
        let operator = self
            .operators
            .get_mut(&index)
            .ok_or_else(|| eyre::eyre!("operator {index} does not exist"))?;
        eyre::ensure!(
            operator.shutdown_tx.is_none(),
            "operator {index} is running"
        );
        *operator = TestOperator::serve(operator.config.clone()).await?;
        self.restart_aggregator().await
    }

    /// Restarts every actor on its database with `paramset`, as a deployment does after a
    /// protocol paramset change. Signers keep their addresses, so operator configs stay valid.
    /// Operators also get exact-value payout liquidity for the new `bridge_amount`.
    pub async fn restart_with_protocol_paramset(
        &mut self,
        paramset: &'static ProtocolParamset,
    ) -> eyre::Result<()> {
        self.base_config.protocol_paramset = paramset;

        for (index, signer) in std::mem::take(&mut self.signers) {
            let TestSigner {
                mut config,
                shutdown_tx,
                addr,
                ..
            } = signer;
            let _ = shutdown_tx.send(());
            let listener = rebind_actor_listener(addr).await?;
            config.protocol_paramset = paramset;
            self.signers
                .insert(index, TestSigner::serve(config, listener).await?);
        }

        for watchtower in self.watchtowers.values_mut() {
            if let Some(shutdown_tx) = watchtower.shutdown_tx.take() {
                stop_server(shutdown_tx, watchtower.addr).await?;
            }
            let mut config = watchtower.config.clone();
            config.protocol_paramset = paramset;
            *watchtower = TestWatchtower::serve(config).await?;
        }

        for operator in self.operators.values_mut() {
            if let Some(shutdown_tx) = operator.shutdown_tx.take() {
                stop_server(shutdown_tx, operator.addr).await?;
            }
            let mut config = operator.config.clone();
            config.protocol_paramset = paramset;
            let wallet_rpc =
                ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
                    .await
                    .wrap_err("Failed to connect RPC to fund operator payout wallet")?;
            fund_operator_payout_liquidity(&wallet_rpc, &config).await?;
            *operator = TestOperator::serve(config).await?;
        }

        self.aggregator.config.protocol_paramset = paramset;
        self.restart_aggregator().await
    }

    /// Whether the operator or watchtower that `GetEntityStatuses` identifies as `id` is stopped.
    pub fn is_stopped(&self, entity_type: EntityType, id: &str) -> bool {
        let is_id = |secret_key: &bitcoin::secp256k1::SecretKey| {
            secret_key.x_only_public_key(&SECP).0.to_string() == id
        };
        match entity_type {
            EntityType::Operator => self
                .operators
                .values()
                .any(|operator| operator.shutdown_tx.is_none() && is_id(&operator.secret_key)),
            EntityType::Watchtower => self.watchtowers.values().any(|watchtower| {
                watchtower.shutdown_tx.is_none() && is_id(&watchtower.secret_key)
            }),
            _ => false,
        }
    }

    /// Removes an operator and restarts the aggregator with the current actor set.
    pub async fn remove_operator(&mut self, index: usize) -> eyre::Result<()> {
        self.operators
            .remove(&index)
            .ok_or_else(|| eyre::eyre!("operator {index} does not exist"))?;
        self.restart_aggregator().await
    }

    /// Add a watchtower with the given secret key and restarts the aggregator with the current actor set.
    pub async fn add_watchtower(
        &mut self,
        secret_key: bitcoin::secp256k1::SecretKey,
    ) -> eyre::Result<()> {
        let watchtower =
            TestWatchtower::new(&self.base_config, self.watchtower_next_index, secret_key).await?;
        self.watchtowers
            .insert(self.watchtower_next_index, watchtower);
        self.restart_aggregator().await?;
        self.watchtower_next_index += 1;
        Ok(())
    }

    /// Add a signer with the given secret key and restarts the aggregator with the current actor set.
    pub async fn add_signer(
        &mut self,
        secret_key: bitcoin::secp256k1::SecretKey,
    ) -> eyre::Result<()> {
        let signer = TestSigner::new(&self.base_config, self.signer_next_index, secret_key).await?;
        self.signers.insert(self.signer_next_index, signer);
        self.restart_aggregator().await?;
        self.signer_next_index += 1;
        Ok(())
    }

    /// Add an operator and restart the aggregator with the current actor set.
    pub async fn add_operator(
        &mut self,
        secret_key: bitcoin::secp256k1::SecretKey,
        collateral_funding_outpoint: Option<OutPoint>,
    ) -> eyre::Result<()> {
        let signer_endpoints: Vec<_> = self
            .signers
            .values()
            .map(|v| pinned_endpoint(v.addr, &v.secret_key))
            .collect();
        let aggregator_endpoint = Some(actor_endpoint(self.aggregator.addr));
        let operator = TestOperator::new(
            &self.base_config,
            self.operator_next_index,
            secret_key,
            &signer_endpoints,
            aggregator_endpoint,
            collateral_funding_outpoint,
        )
        .await?;
        self.operators.insert(self.operator_next_index, operator);
        self.restart_aggregator().await?;
        self.operator_next_index += 1;
        Ok(())
    }

    /// Gets current signer keys in the canonical order required by Bridge.
    pub fn get_signer_xonly_pks(&self) -> Vec<bitcoin::XOnlyPublicKey> {
        let mut keys = self
            .signers
            .values()
            .map(|v| v.config.secret_key.public_key(&SECP))
            .map(|pk| pk.x_only_public_key().0)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    /// Get the x-only public keys of all current watchtowers.
    pub fn get_watchtower_xonly_pks(&self) -> Vec<bitcoin::XOnlyPublicKey> {
        self.get_watchtowers_secret_keys()
            .into_iter()
            .map(|w| w.x_only_public_key(&SECP).0)
            .collect()
    }

    /// Get the secret keys of all current signers.
    pub fn get_signers_secret_keys(&self) -> Vec<bitcoin::secp256k1::SecretKey> {
        self.signers.values().map(|v| v.secret_key).collect()
    }

    /// Get the secret keys of all current watchtowers.
    pub fn get_watchtowers_secret_keys(&self) -> Vec<bitcoin::secp256k1::SecretKey> {
        self.watchtowers.values().map(|w| w.secret_key).collect()
    }

    /// Get the secret keys of all current operators.
    pub fn get_operators_secret_keys(&self) -> Vec<bitcoin::secp256k1::SecretKey> {
        self.operators.values().map(|o| o.secret_key).collect()
    }

    /// Get the x-only public keys of all current operators.
    pub fn get_operators_xonly_pks(&self) -> Vec<bitcoin::XOnlyPublicKey> {
        self.get_operators_secret_keys()
            .into_iter()
            .map(|o| o.x_only_public_key(&SECP).0)
            .collect()
    }

    /// One operator's identity with the collateral it pinned at startup.
    pub async fn get_operator_data(&self, index: usize) -> eyre::Result<OperatorData> {
        let operator = self
            .operators
            .get(&index)
            .ok_or_else(|| eyre::eyre!("operator index {index} is not configured"))?;
        let xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
        let collateral_funding_outpoint = operator
            .db
            .get_pinned_operator_collateral(None, xonly_pk)
            .await?
            .ok_or_else(|| eyre::eyre!("operator {index} has no pinned collateral"))?;
        Ok(OperatorData {
            xonly_pk,
            collateral_funding_outpoint,
        })
    }

    /// Each operator's x-only key with the collateral it runs on.
    pub async fn get_operator_collaterals(&self) -> eyre::Result<Vec<(XOnlyPublicKey, OutPoint)>> {
        let mut collaterals = Vec::with_capacity(self.operators.len());
        for index in self.operators.keys().copied() {
            let operator = self.get_operator_data(index).await?;
            collaterals.push((operator.xonly_pk, operator.collateral_funding_outpoint));
        }
        Ok(collaterals)
    }
}

impl TestActors<CitreaClient> {
    /// Deploys and syncs the Citrea e2e contracts for the current actor set.
    pub async fn prepare_citrea_e2e_contracts(
        &self,
        citrea_client: &CitreaClient,
        config: &BridgeConfig,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        ensure_citrea_e2e_address_funded(
            &config.citrea_rpc_url,
            config.citrea_chain_id,
            citrea_client.wallet_address,
            "Citrea e2e admin wallet",
            sequencer,
        )
        .await?;
        self.prepare_clementine_actors_contract(citrea_client, config, sequencer)
            .await?;
        ensure_citrea_e2e_secret_key_funded(
            &self.aggregator.config.citrea_rpc_url,
            self.aggregator.config.citrea_chain_id,
            &self
                .aggregator
                .config
                .aggregator_config()
                .expect("test aggregator must have aggregator config")
                .citrea_secret_key,
            "aggregator ClementineActors proof sender",
            sequencer,
        )
        .await?;
        citrea_client
            .ensure_bridge_implementation_upgraded_for_e2e(sequencer)
            .await?;
        self.sync_bridge_signers(citrea_client, config.protocol_paramset(), sequencer)
            .await
    }

    /// Runs garbled setup and syncs the resulting active actor set on Citrea.
    ///
    /// Sequence:
    /// 1. Deploy the `ClementineActors` implementation and initialized proxy through the CREATE2
    ///    deployer that `update_config_with_citrea_e2e_values` bootstrapped, check the proxy owner
    ///    and maintainer, and add the operators and watchtowers as candidates.
    /// 2. Upgrade the genesis Bridge to the pinned implementation and set its signers and scripts.
    /// 3. Run garbled setup. The aggregator proves each completed pair with `proveGarbledSetup`.
    /// 4. Set the active operators and watchtowers, then unpause signing.
    pub async fn setup_citrea_e2e_garbled_setup(
        &self,
        config: &BridgeConfig,
        e2e: &crate::test::common::citrea::CitreaE2EData<'_>,
    ) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        self.prepare_citrea_e2e_contracts(e2e.citrea_client, config, e2e.sequencer)
            .await
            .map_err(BridgeError::from)?;
        crate::test::common::citrea::finalize_l2_state_for_lcp(e2e, self).await?;
        let signer_xonly_pks =
            setup_aggregator_with_source_confirmation_retry(config, e2e.rpc, self).await?;
        publish_pending_l2_transactions(e2e.sequencer)
            .await
            .map_err(BridgeError::from)?;
        self.sync_clementine_active_actors(e2e.citrea_client, e2e.sequencer)
            .await
            .map_err(BridgeError::from)?;
        Ok(signer_xonly_pks)
    }

    /// Deploys the initialized ClementineActors proxy and syncs candidate operators/watchtowers.
    async fn prepare_clementine_actors_contract(
        &self,
        citrea_client: &CitreaClient,
        config: &BridgeConfig,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        citrea_client
            .ensure_clementine_actors_deployed_with_create2(config, sequencer)
            .await?;
        citrea_client
            .validate_clementine_actors_initialized()
            .await?;
        self.sync_clementine_actor_candidates(citrea_client, sequencer)
            .await
    }

    /// Syncs Bridge signer scripts to the current TestActors signer set.
    pub async fn sync_bridge_signers(
        &self,
        citrea_client: &CitreaClient,
        paramset: &'static ProtocolParamset,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        citrea_client
            .update_bridge_scripts_for_signers(self.get_signer_xonly_pks(), paramset, sequencer)
            .await
    }

    /// Adds current TestActors operators and watchtowers as ClementineActors candidates.
    async fn sync_clementine_actor_candidates(
        &self,
        citrea_client: &CitreaClient,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        citrea_client
            .sync_clementine_actor_candidates_with_e2e_commit(
                self.get_operator_collaterals().await?,
                self.get_watchtower_xonly_pks(),
                sequencer,
            )
            .await
    }

    /// Syncs current TestActors operators and watchtowers into the active actor set.
    pub async fn sync_clementine_active_actors(
        &self,
        citrea_client: &CitreaClient,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        citrea_client
            .sync_clementine_active_actors_with_e2e_commit(
                self.get_operators_xonly_pks(),
                self.get_watchtower_xonly_pks(),
                sequencer,
            )
            .await
    }

    /// Disables an active operator in ClementineActors by x-only key.
    pub async fn disable_clementine_operator(
        &self,
        citrea_client: &CitreaClient,
        sequencer: &Node<SequencerConfig>,
        operator_key: XOnlyPublicKey,
    ) -> eyre::Result<()> {
        citrea_client
            .disable_clementine_operator_with_e2e_commit(operator_key, sequencer)
            .await
    }

    /// Disables an active watchtower in ClementineActors by x-only key.
    pub async fn disable_clementine_watchtower(
        &self,
        citrea_client: &CitreaClient,
        sequencer: &Node<SequencerConfig>,
        watchtower_key: XOnlyPublicKey,
    ) -> eyre::Result<()> {
        citrea_client
            .disable_clementine_watchtower_with_e2e_commit(watchtower_key, sequencer)
            .await
    }
}
