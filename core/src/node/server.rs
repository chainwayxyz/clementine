//! # gRPC servers
//!
//! Serves an actor's gRPC service over TLS to the callers the access layer admits.
use crate::config::BridgeConfig;
use crate::identity::registered_keys::RegisteredKeys;
use crate::node::entity_service::{EntityNode, EntityService};
use crate::proto::clementine_entity_server::ClementineEntityServer;
use crate::rpc::access::AccessLayer;
use crate::rpc::connection_limit::ConnectionLimits;
use crate::rpc::tls;
use crate::task::BackgroundTasks;
use bitcoin::secp256k1::Keypair;
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use eyre::Context;
use std::time::Duration;
use tokio::sync::oneshot;
use tonic::server::NamedService;
use tonic::transport::server::TcpIncoming;

/// The address a server listens on and the sender that shuts it down.
pub type ServerHandle = (std::net::SocketAddr, oneshot::Sender<()>);

/// Runs a server until it stops, reporting its terminal result on `exited_tx`.
fn spawn_until_exit<F>(
    handle: F,
    server_name: &str,
    exited_tx: oneshot::Sender<std::result::Result<(), tonic::transport::Error>>,
) where
    F: std::future::Future<Output = std::result::Result<(), tonic::transport::Error>>
        + Send
        + 'static,
{
    let server_name = server_name.to_string();

    tokio::spawn(async move {
        let result = handle.await;
        if let Err(ref e) = result {
            tracing::error!("{} gRPC server error: {:?}", server_name, e);
        }
        let _ = exited_tx.send(result);
    });
}

/// Serves an actor's role `service` and its [`EntityService`] over TLS on a pre-bound TCP
/// listener, to the callers that `registered` and `config` admit. `tasks` run until the server
/// stops.
pub(crate) async fn serve_grpc<S, N: EntityNode + Clone>(
    listener: tokio::net::TcpListener,
    service: S,
    node: N,
    tasks: BackgroundTasks,
    server_name: &str,
    config: &BridgeConfig,
    registered: RegisteredKeys,
) -> Result<ServerHandle, BridgeError>
where
    S: tower::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + Sync
        + NamedService
        + 'static,
    S::Future: Send + 'static,
{
    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    // Report if serving exits before tonic polls the shutdown future and signals readiness.
    let (exited_tx, exited_rx) =
        oneshot::channel::<std::result::Result<(), tonic::transport::Error>>();

    let server_name_str = server_name.to_string();
    let shutdown = async move {
        let _ = ready_tx.send(());
        shutdown_rx.await.ok();
        tracing::info!("{} gRPC server shutting down", server_name_str);
    };

    let socket_addr = listener
        .local_addr()
        .wrap_err("Failed to read the address of the gRPC listener")?;
    tracing::info!(
        "Starting {} gRPC server with TCP address: {}",
        server_name,
        socket_addr
    );

    let keepalive = Duration::from_secs(config.grpc.tcp_keepalive_secs);
    let tcp = TcpIncoming::from(listener)
        .with_nodelay(Some(true))
        .with_keepalive(Some(keepalive));
    let access = AccessLayer::new(config, registered, S::NAME);
    let admit = access.clone();
    let tls_config = tls::server_config(
        &Keypair::from_secret_key(&SECP, &config.secret_key),
        move |caller| admit.admits_connection(caller),
    )?;
    let limits = ConnectionLimits::new(access.clone());
    let log_node = node.clone();
    let log_server_name = server_name.to_string();
    let entity_service = ClementineEntityServer::new(EntityService(node))
        .max_encoding_message_size(config.grpc.max_message_size)
        .max_decoding_message_size(config.grpc.max_message_size);
    let serve = tonic::transport::Server::builder()
        .layer(access)
        .timeout(Duration::from_secs(config.grpc.timeout_secs))
        .concurrency_limit_per_connection(config.grpc.req_concurrency_limit)
        .max_concurrent_streams(
            u32::try_from(config.grpc.req_concurrency_limit).unwrap_or(u32::MAX),
        )
        // Closes dead connections, which would otherwise hold their key's connection slot.
        .http2_keepalive_interval(Some(keepalive))
        .http2_keepalive_timeout(Some(keepalive))
        .http2_adaptive_window(Some(true))
        .add_service(service)
        .add_service(entity_service)
        .serve_with_incoming_shutdown(limits.limit(tls::incoming(tcp, tls_config)), shutdown);
    let handle = async move {
        let _tasks = tasks;
        let mut startup_log = tokio::task::JoinSet::new();
        startup_log.spawn(async move {
            match log_node.addresses().await {
                Ok(addresses) => tracing::info!("{log_server_name} addresses:\n{addresses}"),
                Err(error) => tracing::warn!(
                    error = %error,
                    "Failed to fetch {log_server_name} startup addresses"
                ),
            }
        });
        serve.await
    };
    spawn_until_exit(handle, server_name, exited_tx);

    // Report startup failures instead of returning an unusable shutdown handle.
    if ready_rx.await.is_err() {
        let cause = match exited_rx.await {
            Ok(Err(e)) => format!("{e:?}"),
            Ok(Ok(())) => "server stopped before signalling readiness".to_string(),
            Err(_) => "server task ended without reporting a result".to_string(),
        };

        return Err(eyre::eyre!("{} gRPC server failed to start: {}", server_name, cause).into());
    }

    tracing::info!("{} gRPC server started", server_name);

    Ok((socket_addr, shutdown_tx))
}

/// Binds the TCP listener on the host and port from the config.
pub async fn bind_configured_listener(
    config: &BridgeConfig,
) -> Result<tokio::net::TcpListener, BridgeError> {
    let addr: std::net::SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .wrap_err("Failed to parse address")?;
    Ok(tokio::net::TcpListener::bind(addr)
        .await
        .wrap_err(format!("Failed to bind TCP listener to {addr}"))?)
}
