use crate::config::GrpcLimits;
use crate::proto::{
    clementine_aggregator_client::ClementineAggregatorClient,
    clementine_entity_client::ClementineEntityClient,
    clementine_operator_client::ClementineOperatorClient,
    clementine_signer_client::ClementineSignerClient,
    clementine_watchtower_client::ClementineWatchtowerClient,
};
use bitcoin::secp256k1::{Keypair, SecretKey};
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use eyre::WrapErr;
use http::uri::Scheme;
use std::time::Duration;
use tonic::transport::{Channel, Uri};
pub mod access;
pub mod connection_limit;
pub mod deposit_signatures;
pub mod parser;
pub mod proxy;
pub mod rate_limit;
pub mod tls;
pub use tls::TrustedServer;

/// How long a client waits for the TCP and TLS handshakes with a node.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a listener waits before accepting again after an accept error, such as running out
/// of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// An entity-service client that sends and accepts messages up to `grpc.max_message_size`.
pub fn entity_client(channel: Channel, grpc: &GrpcLimits) -> ClementineEntityClient<Channel> {
    ClementineEntityClient::new(channel)
        .max_decoding_message_size(grpc.max_message_size)
        .max_encoding_message_size(grpc.max_message_size)
}

/// A signer client that sends and accepts messages up to `grpc.max_message_size`.
pub fn signer_client(channel: Channel, grpc: &GrpcLimits) -> ClementineSignerClient<Channel> {
    ClementineSignerClient::new(channel)
        .max_decoding_message_size(grpc.max_message_size)
        .max_encoding_message_size(grpc.max_message_size)
}

/// An operator client that sends and accepts messages up to `grpc.max_message_size`.
pub fn operator_client(channel: Channel, grpc: &GrpcLimits) -> ClementineOperatorClient<Channel> {
    ClementineOperatorClient::new(channel)
        .max_decoding_message_size(grpc.max_message_size)
        .max_encoding_message_size(grpc.max_message_size)
}

/// An aggregator client that sends and accepts messages up to `grpc.max_message_size`.
pub fn aggregator_client(
    channel: Channel,
    grpc: &GrpcLimits,
) -> ClementineAggregatorClient<Channel> {
    ClementineAggregatorClient::new(channel)
        .max_decoding_message_size(grpc.max_message_size)
        .max_encoding_message_size(grpc.max_message_size)
}

/// A watchtower client that sends and accepts messages up to `grpc.max_message_size`.
pub fn watchtower_client(
    channel: Channel,
    grpc: &GrpcLimits,
) -> ClementineWatchtowerClient<Channel> {
    ClementineWatchtowerClient::new(channel)
        .max_decoding_message_size(grpc.max_message_size)
        .max_encoding_message_size(grpc.max_message_size)
}

/// Returns a gRPC client of `endpoint` that authenticates with `secret_key` and connects only to a
/// `trusted` server.
pub fn get_client<CLIENT>(
    endpoint: &str,
    connect: impl FnOnce(Channel, &GrpcLimits) -> CLIENT,
    secret_key: &SecretKey,
    grpc: &GrpcLimits,
    trusted: TrustedServer,
) -> Result<CLIENT, BridgeError> {
    let invalid = || format!("Invalid endpoint URI {endpoint}");
    let mut uri = endpoint.parse::<Uri>().wrap_err_with(invalid)?.into_parts();
    // tonic's TLS feature, which exports `TlsConnectInfo`, fails `https` URIs on endpoints without
    // a tonic TLS config, not knowing that `tls::connect_lazy` does TLS itself. So tonic must see
    // `http`, although the connection is still TLS.
    // See https://github.com/grpc/grpc-rust/issues/2280.
    uri.scheme = Some(Scheme::HTTP);
    let uri = Uri::from_parts(uri).wrap_err_with(invalid)?;
    let tls_config = tls::client_config(&Keypair::from_secret_key(&SECP, secret_key))?;
    let keepalive = Duration::from_secs(grpc.tcp_keepalive_secs);
    let endpoint = Channel::builder(uri)
        .timeout(Duration::from_secs(grpc.timeout_secs))
        .connect_timeout(CONNECT_TIMEOUT)
        .concurrency_limit(grpc.req_concurrency_limit)
        .http2_keep_alive_interval(keepalive)
        .keep_alive_while_idle(true)
        .keep_alive_timeout(keepalive);
    Ok(connect(
        tls::connect_lazy(endpoint, tls_config, trusted),
        grpc,
    ))
}
