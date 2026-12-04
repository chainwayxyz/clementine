//! A plaintext gRPC endpoint that forwards every call to one node over key-bound TLS.
//!
//! It lets clients that cannot authenticate by key reach a node, and the node sees every call as
//! coming from the proxy's key. So anyone who can connect to the listener acts as that key, and
//! the listener must only be reachable by trusted clients, such as on loopback.

use std::convert::Infallible;

use http::{Request, Response};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tonic::body::Body;
use tonic::transport::Channel;
use tonic::Status;
use tower::ServiceExt;

use super::ACCEPT_RETRY_DELAY;

/// Serves plaintext HTTP/2 on `listener` and forwards every request unchanged to `upstream`.
/// Never returns.
pub async fn serve(listener: TcpListener, upstream: Channel) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!("Failed to accept a proxy connection: {error}");
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!("Dropping proxy connection: {error}");
            continue;
        }
        let upstream = upstream.clone();
        let service = TowerToHyperService::new(tower::service_fn(move |request| {
            forward(upstream.clone(), request)
        }));
        tokio::spawn(async move {
            if let Err(error) = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!("Proxy connection failed: {error}");
            }
        });
    }
}

/// Sends `request` to `upstream`, and answers with `UNAVAILABLE` if the node cannot be reached.
async fn forward(
    upstream: Channel,
    request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    Ok(upstream
        .oneshot(request.map(Body::new))
        .await
        .unwrap_or_else(|error| {
            Status::unavailable(format!(
                "Failed to reach the node: {:#}",
                eyre::Report::new(error)
            ))
            .into_http()
        }))
}
