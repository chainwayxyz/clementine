//! Per-key limits on live server connections.
//!
//! [`AccessLayer::max_connections`] decides each key's limit, and [`ConnectionLimits::limit`]
//! applies it to the connections of [`crate::rpc::tls::incoming`], whose handshakes proved the
//! client's key. A connection holds its slot until it closes.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use bitcoin::XOnlyPublicKey;
use futures::{Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tonic::transport::server::{Connected, TcpConnectInfo, TlsConnectInfo};

use crate::rpc::access::AccessLayer;
use crate::rpc::tls;

/// Live connection counts per client key.
type LiveConnections = Arc<Mutex<HashMap<XOnlyPublicKey, usize>>>;

/// Live connection counts per client key, and the access layer that decides each key's limit.
pub struct ConnectionLimits {
    access: AccessLayer,
    live: LiveConnections,
}

impl ConnectionLimits {
    pub fn new(access: AccessLayer) -> Self {
        Self {
            access,
            live: Arc::default(),
        }
    }

    /// Passes on the connections of `incoming` whose client key holds fewer connections than its
    /// limit, and drops the others.
    pub fn limit(
        self,
        incoming: impl Stream<Item = io::Result<TlsStream<TcpStream>>>,
    ) -> impl Stream<Item = io::Result<LimitedTlsStream>> {
        incoming.filter_map(move |accepted| {
            std::future::ready(accepted.map(|stream| self.admit(stream)).transpose())
        })
    }

    /// Returns `stream` with a slot of its client's key, or `None` if the key already holds its
    /// limit of connections.
    fn admit(&self, stream: TlsStream<TcpStream>) -> Option<LimitedTlsStream> {
        let key = tls::connected_peer_xonly_pk(stream.get_ref().1).ok()?;
        let slot = match self.access.max_connections(&key) {
            Some(max) => Some(ConnectionSlot::take(&self.live, key, max)?),
            None => None,
        };
        Some(LimitedTlsStream {
            stream,
            _slot: slot,
            call_claimed: Arc::default(),
        })
    }
}

/// One live connection of a key, released on drop.
struct ConnectionSlot {
    live: LiveConnections,
    key: XOnlyPublicKey,
}

impl ConnectionSlot {
    /// Takes a slot of `key`, or returns `None` if `key` already holds `max` slots.
    fn take(live: &LiveConnections, key: XOnlyPublicKey, max: usize) -> Option<Self> {
        // Preserve usable counts after an earlier panic.
        let mut counts = live.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_default();
        if *count >= max {
            tracing::debug!(%key, max, "Refused a connection over the key's limit");
            return None;
        }
        *count += 1;
        Some(Self {
            live: live.clone(),
            key,
        })
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = live.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                live.remove(&self.key);
            }
        }
    }
}

/// What a request knows about its connection.
#[derive(Clone)]
pub struct ConnectionInfo {
    pub tls: TlsConnectInfo<TcpConnectInfo>,
    call_claimed: Arc<AtomicBool>,
}

impl ConnectionInfo {
    /// Claims the connection's first call, and returns whether no earlier call claimed it.
    pub fn claim_call(&self) -> bool {
        !self.call_claimed.swap(true, Ordering::Relaxed)
    }
}

/// A server TLS connection that holds its client key's slot until it is dropped.
pub struct LimitedTlsStream {
    stream: TlsStream<TcpStream>,
    _slot: Option<ConnectionSlot>,
    call_claimed: Arc<AtomicBool>,
}

impl Connected for LimitedTlsStream {
    type ConnectInfo = ConnectionInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        ConnectionInfo {
            tls: self.stream.connect_info(),
            call_claimed: self.call_claimed.clone(),
        }
    }
}

impl AsyncRead for LimitedTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LimitedTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::common::test_xonly_pk as key;

    #[test]
    fn slots_are_limited_per_key_and_released_on_drop() {
        let live = LiveConnections::default();
        let first = ConnectionSlot::take(&live, key(1), 2).unwrap();
        let _second = ConnectionSlot::take(&live, key(1), 2).unwrap();
        assert!(
            ConnectionSlot::take(&live, key(1), 2).is_none(),
            "third connection"
        );
        let _other = ConnectionSlot::take(&live, key(2), 2).expect("another key has its own limit");

        drop(first);
        assert!(
            ConnectionSlot::take(&live, key(1), 2).is_some(),
            "a closed slot is free"
        );
    }
}
