use std::future::Future;

use bitcoin::secp256k1::SecretKey;
use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::transport::Channel;

use crate::config::{ActorSettings, BridgeConfig, GrpcLimits, OperatorConfig, SignerConfig};
use crate::node::server::ServerHandle;
use crate::proto::clementine_entity_client::ClementineEntityClient;
use crate::proto::clementine_operator_client::ClementineOperatorClient;
use crate::proto::{Empty, SendDepositSignaturesRequest, Txid, XOnlyPublicKeyRpc};
use crate::rpc::access::MAX_CONNECTIONS_PER_KEY;
use crate::rpc::{get_client, proxy, TrustedServer};
use crate::test::common::citrea::MockCitreaClient;
use crate::test::common::create_regtest_rpc;
use crate::test::common::create_test_config_with_thread_name;
use crate::test::common::test_actors::set_test_actor_set;
use crate::test::common::{bind_test_listener, test_aggregator_secret_key};

fn operator_config() -> OperatorConfig {
    OperatorConfig {
        aggregator_endpoint: None,
        signer_endpoints: Vec::new(),
        ..OperatorConfig::default()
    }
}

fn xonly_pk(secret_key: SecretKey) -> XOnlyPublicKey {
    secret_key.x_only_public_key(&SECP).0
}

/// The same config authenticating as `secret_key`.
fn as_caller(config: &BridgeConfig, secret_key: SecretKey) -> BridgeConfig {
    BridgeConfig {
        secret_key,
        ..config.clone()
    }
}

/// Registers `signers` and `operators` in the mock contracts that `config` reads, and returns a
/// client that keeps those contracts alive.
async fn register(
    config: &BridgeConfig,
    signers: Vec<XOnlyPublicKey>,
    operators: Vec<XOnlyPublicKey>,
) -> Result<MockCitreaClient, eyre::Report> {
    let citrea = MockCitreaClient::from_config(config).await?;
    set_test_actor_set::<MockCitreaClient>(config, signers, operators, vec![], vec![]).await?;
    Ok(citrea)
}

/// A node served over TCP/TLS, which stops when this is dropped.
struct TestNode {
    endpoint: String,
    server: TrustedServer,
    _shutdown: oneshot::Sender<()>,
}

impl TestNode {
    /// Serves `config` with an actor's `serve` function on a fresh listener.
    async fn start<F>(
        config: &BridgeConfig,
        serve: impl FnOnce(BridgeConfig, TcpListener) -> F,
    ) -> Result<Self, eyre::Report>
    where
        F: Future<Output = Result<ServerHandle, BridgeError>>,
    {
        let (addr, shutdown) = serve(config.clone(), bind_test_listener().await?).await?;
        Ok(Self {
            endpoint: format!("https://{addr}"),
            server: TrustedServer::Key(xonly_pk(config.secret_key)),
            _shutdown: shutdown,
        })
    }

    /// Connects to the node as `caller` and wraps the channel with `client`.
    fn connect<T>(
        &self,
        caller: &BridgeConfig,
        client: impl FnOnce(Channel, &GrpcLimits) -> T,
    ) -> Result<T, BridgeError> {
        get_client(
            &self.endpoint,
            client,
            &caller.secret_key,
            &caller.grpc,
            self.server.clone(),
        )
    }
}

/// Starts a proxy that forwards to `endpoint` as `caller`, and returns a plaintext channel to it.
async fn channel_via_proxy(
    endpoint: &str,
    caller: &BridgeConfig,
    node: TrustedServer,
) -> Result<Channel, eyre::Report> {
    let listener = bind_test_listener().await?;
    let url = format!("http://{}", listener.local_addr()?);
    let upstream = get_client(
        endpoint,
        |channel, _| channel,
        &caller.secret_key,
        &caller.grpc,
        node,
    )?;
    tokio::spawn(proxy::serve(listener, upstream));
    Ok(Channel::from_shared(url)?.connect_lazy())
}

/// Exercises key-based authorization over TCP/TLS, directly and through the plaintext proxy.
#[tokio::test]
async fn test_auth_interceptor() -> Result<(), eyre::Report> {
    let mut config = create_test_config_with_thread_name().await;
    config.actor = ActorSettings::Operator(operator_config());
    config.secret_key = config.test_params.all_operators_secret_keys[0];
    let cli_key = SecretKey::new(&mut rand::thread_rng());
    config.allowlist_keys = vec![xonly_pk(cli_key)];
    let _rpc = create_regtest_rpc(&mut config).await;
    let signer_key = config.test_params.all_signers_secret_keys[0];
    let _citrea = register(&config, vec![xonly_pk(signer_key)], vec![]).await?;

    let node = TestNode::start(&config, crate::operator::serve::<MockCitreaClient>).await?;
    let connect = |caller: &BridgeConfig| node.connect(caller, |channel, _| channel);
    let operator = |channel: &Channel| ClementineOperatorClient::new(channel.clone());
    let entity = |channel: &Channel| ClementineEntityClient::new(channel.clone());

    let channel = connect(&as_caller(&config, test_aggregator_secret_key()))?;
    entity(&channel)
        .get_compatibility_params(Empty {})
        .await
        .expect("aggregator call succeeds");
    entity(&channel)
        .get_addresses(Empty {})
        .await
        .expect("aggregator can fetch entity addresses");
    let denied = operator(&channel)
        .internal_end_round(Empty {})
        .await
        .expect_err("aggregator cannot call internal method");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    // Request metadata cannot override the TLS identity.
    let mut forged = tonic::Request::new(Empty {});
    forged
        .metadata_mut()
        .insert("grpc-method", "GetCompatibilityParams".parse().unwrap());
    let denied = operator(&channel)
        .internal_end_round(forged)
        .await
        .expect_err("forged metadata cannot grant owner access");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);

    let channel = connect(&as_caller(&config, signer_key))?;
    let refused = entity(&channel)
        .get_compatibility_params(Empty {})
        .await
        .expect_err("another entity cannot connect to an operator, which has no route for it");
    assert!(
        format!("{refused:?}").contains("received fatal alert: AccessDenied"),
        "the TLS handshake refuses the registered key: {refused:?}"
    );

    let channel = connect(&config)?;
    entity(&channel)
        .get_compatibility_params(Empty {})
        .await
        .expect("own key can call a shared method");
    entity(&channel)
        .get_addresses(Empty {})
        .await
        .expect("own key can fetch entity addresses");
    operator(&channel)
        .internal_end_round(Empty {})
        .await
        .expect("own key can call a self-only method");

    let cli = as_caller(&config, cli_key);
    let channel = connect(&cli)?;
    operator(&channel)
        .internal_end_round(Empty {})
        .await
        .expect("an allowlisted key can call a self-only method");

    let proxied = channel_via_proxy(&node.endpoint, &cli, node.server.clone()).await?;
    operator(&proxied)
        .internal_end_round(Empty {})
        .await
        .expect("the proxy calls as its allowlisted key");

    let stranger = as_caller(&config, SecretKey::new(&mut rand::thread_rng()));
    let proxied = channel_via_proxy(&node.endpoint, &stranger, node.server.clone()).await?;
    let refused = operator(&proxied)
        .internal_end_round(Empty {})
        .await
        .expect_err("the proxy's key is neither allowlisted nor registered");
    assert_eq!(refused.code(), tonic::Code::Unavailable);

    let wrong_node = TrustedServer::Key(xonly_pk(config.test_params.all_signers_secret_keys[0]));
    let proxied = channel_via_proxy(&node.endpoint, &cli, wrong_node).await?;
    let refused = entity(&proxied)
        .get_compatibility_params(Empty {})
        .await
        .expect_err("the proxy refuses a node that is not the pinned key");
    assert_eq!(refused.code(), tonic::Code::Unavailable);

    // A client refuses a server that proves a different key.
    let mut pinned_to_signer = get_client(
        &node.endpoint,
        crate::rpc::entity_client,
        &config.secret_key,
        &config.grpc,
        TrustedServer::Key(xonly_pk(signer_key)),
    )?;
    let refused = pinned_to_signer
        .get_compatibility_params(Empty {})
        .await
        .expect_err("the server is not the pinned key");
    assert_eq!(refused.code(), tonic::Code::Unavailable);

    Ok(())
}

/// Exercises contract registration, per-key rate limiting and one call per connection over
/// TCP/TLS.
#[tokio::test]
async fn test_rate_limit_applies_to_other_entities_only() -> Result<(), eyre::Report> {
    let mut config = create_test_config_with_thread_name().await;
    config.actor = ActorSettings::Signer(SignerConfig::default());
    let _rpc = create_regtest_rpc(&mut config).await;
    config.grpc.ratelimit_other_per_min = 2;
    let operator_key = config.test_params.all_operators_secret_keys[0];
    let _citrea = register(
        &config,
        vec![xonly_pk(config.secret_key)],
        vec![xonly_pk(operator_key)],
    )
    .await?;

    let node = TestNode::start(&config, crate::signer::serve::<MockCitreaClient>).await?;
    let connect = |caller: &BridgeConfig| node.connect(caller, crate::rpc::signer_client);

    let request = || SendDepositSignaturesRequest {
        move_txid: Some(Txid { txid: vec![0; 32] }),
        operator_xonly_pk: Some(XOnlyPublicKeyRpc {
            xonly_pk: vec![0; 32],
        }),
    };

    // Another entity makes each call on a new connection, as operators do.
    let other = as_caller(&config, operator_key);
    let mut reused = connect(&other)?;
    let result = reused.send_deposit_signatures(request()).await;
    assert_ne!(
        result.err().map(|status| status.code()),
        Some(tonic::Code::ResourceExhausted),
        "call 1 is within the budget"
    );
    let refused = reused
        .send_deposit_signatures(request())
        .await
        .expect_err("a connection carries one call of another entity");
    assert_eq!(refused.message(), "one call per connection");
    let result = connect(&other)?.send_deposit_signatures(request()).await;
    assert_ne!(
        result.err().map(|status| status.code()),
        Some(tonic::Code::ResourceExhausted),
        "call 2 is within the budget, which the refused call did not spend"
    );
    let exhausted = connect(&other)?
        .send_deposit_signatures(request())
        .await
        .expect_err("the third call exceeds the budget");
    assert_eq!(exhausted.message(), "rate limit exceeded");

    let unregistered = SecretKey::new(&mut rand::thread_rng());
    let mut unregistered = connect(&as_caller(&config, unregistered))?;
    let refused = unregistered
        .send_deposit_signatures(request())
        .await
        .expect_err("a key outside the contracts cannot connect");
    assert!(
        format!("{refused:?}").contains("received fatal alert: AccessDenied"),
        "the TLS handshake refuses the key: {refused:?}"
    );

    let mut aggregator = connect(&as_caller(&config, test_aggregator_secret_key()))?;
    for call in 1..=4 {
        let result = aggregator.send_deposit_signatures(request()).await;
        assert_ne!(
            result.err().map(|status| status.code()),
            Some(tonic::Code::ResourceExhausted),
            "the aggregator is never rate limited, call {call}"
        );
    }

    Ok(())
}

/// Exercises the per-key connection limit over TCP/TLS.
#[tokio::test]
async fn test_connections_are_limited_per_key() -> Result<(), eyre::Report> {
    let mut config = create_test_config_with_thread_name().await;
    config.actor = ActorSettings::Operator(operator_config());
    config.secret_key = config.test_params.all_operators_secret_keys[0];
    let _rpc = create_regtest_rpc(&mut config).await;
    let signer_key = config.test_params.all_signers_secret_keys[0];
    let _citrea = register(&config, vec![xonly_pk(signer_key)], vec![]).await?;

    let node = TestNode::start(&config, crate::operator::serve::<MockCitreaClient>).await?;
    let connect = |caller: &BridgeConfig| node.connect(caller, crate::rpc::entity_client);

    // Each client has its own channel, so it holds one connection while it lives.
    let aggregator = as_caller(&config, test_aggregator_secret_key());
    let mut open = Vec::new();
    for connection in 1..=MAX_CONNECTIONS_PER_KEY {
        let mut client = connect(&aggregator)?;
        client
            .get_compatibility_params(Empty {})
            .await
            .unwrap_or_else(|e| panic!("connection {connection} is within the limit: {e}"));
        open.push(client);
    }
    let refused = connect(&aggregator)?
        .get_compatibility_params(Empty {})
        .await
        .expect_err("one connection over the limit is refused");
    assert!(
        format!("{refused:?}").contains("peer closed connection"),
        "the server drops the connection after the handshake: {refused:?}"
    );

    let mut own = Vec::new();
    for connection in 1..=MAX_CONNECTIONS_PER_KEY + 1 {
        let mut client = connect(&config)?;
        client
            .get_compatibility_params(Empty {})
            .await
            .unwrap_or_else(|e| panic!("own connection {connection} is not limited: {e}"));
        own.push(client);
    }

    // The server frees the slot once it sees the connection close.
    open.pop();
    let mut reconnected = false;
    for _ in 0..50 {
        if connect(&aggregator)?
            .get_compatibility_params(Empty {})
            .await
            .is_ok()
        {
            reconnected = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(reconnected, "a closed connection frees its slot");

    Ok(())
}
