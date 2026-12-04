//! Retry configuration and transient-error classification for RPC calls.

use std::iter::Take;
use std::sync::Arc;
use std::time::Duration;
use tokio_retry::strategy::{jitter, ExponentialBackoff};

/// Maximum retry attempts to prevent infinite loops.
const MAX_RETRY_ATTEMPTS: usize = 50;

/// Configuration for retry behavior with exponential backoff.
#[derive(Clone)]
pub struct RetryConfig {
    /// Initial delay in milliseconds before first retry.
    pub initial_delay_millis: u64,
    /// Maximum delay between retries.
    pub max_delay: Duration,
    /// Maximum number of retry attempts.
    pub max_attempts: usize,
    /// Backoff multiplier for exponential growth.
    pub backoff_multiplier: u64,
    /// Whether to add jitter to retry delays.
    pub is_jitter: bool,
    /// Pre-computed base strategy for efficiency.
    base_strategy: Arc<Take<ExponentialBackoff>>,
}

impl RetryConfig {
    /// Creates a new retry configuration.
    pub fn new(
        initial_delay_millis: u64,
        max_delay: Duration,
        max_attempts: usize,
        backoff_multiplier: u64,
        is_jitter: bool,
    ) -> Self {
        // The crate use is confusing. ExponentialBackoff::from_millis defines the base,
        // given the backoff_multiplier (this is supposed to be the initial delay), the
        // starting factor becomes backoff_multiplier / initial_delay_millis.
        let factor: u64 = initial_delay_millis / backoff_multiplier;

        let max_attempts = std::cmp::min(max_attempts, MAX_RETRY_ATTEMPTS);

        // Create the base strategy once
        let base_strategy = Arc::new(
            ExponentialBackoff::from_millis(backoff_multiplier)
                .max_delay(max_delay)
                .factor(factor)
                .take(max_attempts),
        );

        Self {
            initial_delay_millis,
            max_delay,
            max_attempts,
            backoff_multiplier,
            is_jitter,
            base_strategy,
        }
    }

    /// Returns a fresh iterator over retry delays.
    pub fn get_strategy(&self) -> Box<dyn Iterator<Item = Duration> + Send> {
        // Clone the base strategy to get a fresh iterator with the same initial state
        let base_strategy = (*self.base_strategy).clone();

        if self.is_jitter {
            Box::new(base_strategy.map(jitter))
        } else {
            Box::new(base_strategy)
        }
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self::new(100, Duration::from_secs(30), 5, 2, false)
    }
}

impl std::fmt::Debug for RetryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryConfig")
            .field("initial_delay_millis", &self.initial_delay_millis)
            .field("max_delay", &self.max_delay)
            .field("max_attempts", &self.max_attempts)
            .field("backoff_multiplier", &self.backoff_multiplier)
            .field("is_jitter", &self.is_jitter)
            .finish()
    }
}

/// JSON-RPC application codes for a node that is not ready.
const RPC_CLIENT_NOT_CONNECTED: i32 = -9;
const RPC_CLIENT_IN_INITIAL_DOWNLOAD: i32 = -10;
const RPC_IN_WARMUP_CODE: i32 = -28;

/// Returns true when an RPC application error is safe to retry.
///
/// Bitcoin Core emits `RPC_IN_WARMUP` from the RPC dispatcher before it calls
/// the command. The other transient codes are command-level errors and do not
/// prove that an arbitrary command had no effect. They are retried only when
/// repeating the command after an unknown outcome is safe.
fn is_retryable_rpc_code(code: i32, safe_after_unknown_outcome: bool) -> bool {
    code == RPC_IN_WARMUP_CODE
        || (safe_after_unknown_outcome
            && matches!(
                code,
                RPC_CLIENT_NOT_CONNECTED | RPC_CLIENT_IN_INITIAL_DOWNLOAD
            ))
}

/// Connection drops that can appear as I/O sources under a decode-kind reqwest
/// error when the peer resets or aborts while the response body is still being
/// read. Clean EOF (`UnexpectedEof`) is included; HTTP 401/404 empty bodies do
/// not produce these kinds.
fn is_connection_drop_io(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof
    )
}

/// Returns true if a decode-kind reqwest error was caused by the connection
/// dropping mid-response (transport EOF) instead of a malformed or empty
/// (e.g. HTTP 401/404) response body. reqwest's `Decoder` reports a body
/// closed before its Content-Length completes as `is_decode`, with a
/// `hyper::Error` (incomplete message) or a connection-drop `io::Error`
/// source; genuine JSON syntax errors have a plain `serde_json::Error`
/// source instead.
fn is_transport_eof_decode(error: &reqwest::Error) -> bool {
    if !error.is_decode() {
        return false;
    }

    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if cause
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return true;
        }
        if cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(is_connection_drop_io)
        {
            return true;
        }
        source = cause.source();
    }
    false
}

/// Returns true for reqwest transport errors that are safe to retry.
///
/// - Connect failures never reached the server: always safe.
/// - Mid-flight failures (request timeout, connection dropped while sending
///   the request or while streaming the response) are only safe when
///   `allow_mid_flight` is set, i.e. the command is idempotent: the server
///   may have already applied a mutating command, and re-issuing it would
///   apply it twice (double spend, extra blocks).
/// - Unparseable responses ([`reqwest::Error::is_decode`]) are never
///   retryable: bitcoind answers HTTP rejections such as 401 (bad auth) or
///   404 (unknown wallet) with a non-JSON body, which surfaces as a decode
///   error. Decode errors caused by transport EOF ([`is_transport_eof_decode`])
///   are the exception: they are mid-flight failures.
fn is_retryable_transport_error(
    error: &(dyn std::error::Error + 'static),
    allow_mid_flight: bool,
) -> bool {
    let Some(reqwest_error) = error.downcast_ref::<reqwest::Error>() else {
        return false;
    };

    reqwest_error.is_connect()
        || (allow_mid_flight
            && (reqwest_error.is_timeout()
                || reqwest_error.is_request()
                || reqwest_error.is_body()
                || is_transport_eof_decode(reqwest_error)))
}

/// Classifies local I/O failures without retrying known permanent errors.
fn is_retryable_io_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    match error.kind() {
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NotConnected
        | ErrorKind::BrokenPipe
        | ErrorKind::TimedOut
        | ErrorKind::Interrupted
        | ErrorKind::UnexpectedEof => true,
        ErrorKind::PermissionDenied
        | ErrorKind::NotFound
        | ErrorKind::InvalidInput
        | ErrorKind::InvalidData => false,
        _ => true,
    }
}

/// Returns true when repeating an RPC after an unknown outcome is safe and useful.
///
/// Commands with side effects or duplicate-in-progress failures are deliberately
/// absent. A retry-safe command missing from this list merely means its mid-flight
/// failures are not retried (conservative).
fn is_safe_to_repeat_after_unknown_outcome(cmd: &str) -> bool {
    matches!(
        cmd,
        // Chain and block queries
        "getbestblockhash"
            | "getblock"
            | "getblockchaininfo"
            | "getblockcount"
            | "getblockhash"
            | "getblockheader"
            | "getchaintips"
            | "getdeploymentinfo"
            | "getindexinfo"
            // Mempool and transaction queries
            | "getmempoolentry"
            | "getmempoolinfo"
            | "getrawmempool"
            | "getrawtransaction"
            | "gettxout"
            | "gettxspendingprevout"
            | "testmempoolaccept"
            // Fee estimation
            | "estimatesmartfee"
            | "estimaterawfee"
            // Node status
            | "getaddednodeinfo"
            | "getmemoryinfo"
            | "getmininginfo"
            | "getnetworkinfo"
            | "getpeerinfo"
            | "getrpcinfo"
            | "ping"
            | "uptime"
            // Wallet read-only queries
            | "deriveaddresses"
            | "getaddressesbylabel"
            | "getaddressinfo"
            | "getbalance"
            | "getbalances"
            | "getdescriptorinfo"
            | "gettransaction"
            | "getwalletinfo"
            | "listdescriptors"
            | "listunspent"
            | "listwalletdir"
            | "listwallets"
            // Stateless signing: no wallet or chain state change; a repeat
            // after an unknown outcome returns an equally valid result.
            | "signrawtransactionwithwallet"
            | "walletprocesspsbt"
            // Same hex is idempotent. Retrying avoids CPFP/withdraw funding a
            // new tx when the first send was accepted but the response dropped.
            | "sendrawtransaction"
            | "submitpackage"
    )
}

/// Command-aware retry classification for individual RPC calls.
///
/// Definite reqwest connection failures never reached the server and are safe
/// for every command. All errors with an unknown outcome are retried only for
/// commands that are safe to repeat. This fail-closed rule prevents retries
/// from repeating wallet-funded sends, fee bumps, or other monetary effects.
pub(crate) fn is_retryable_for_command(cmd: &str, error: &bitcoincore_rpc::Error) -> bool {
    let safe_after_unknown_outcome = is_safe_to_repeat_after_unknown_outcome(cmd);

    match error {
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Transport(transport_error)) => {
            is_retryable_transport_error(transport_error.as_ref(), safe_after_unknown_outcome)
        }
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(rpc_error)) => {
            is_retryable_rpc_code(rpc_error.code, safe_after_unknown_outcome)
        }
        // This error does not record whether the I/O failure happened before
        // or after dispatch, so treat its outcome as unknown.
        bitcoincore_rpc::Error::Io(io_error) => {
            safe_after_unknown_outcome && is_retryable_io_error(io_error)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    fn rpc_error(code: i32) -> bitcoincore_rpc::Error {
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(jsonrpc_async::error::RpcError {
            code,
            message: "test".to_string(),
            data: None,
        }))
    }

    async fn decode_error(response: Vec<u8>) -> reqwest::Error {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream.write_all(&response).await.unwrap();
        });

        let error = timeout(TEST_TIMEOUT, async {
            reqwest::Client::new()
                .post(format!("http://{address}"))
                .json(&serde_json::json!({"method": "test", "params": [], "id": 1}))
                .send()
                .await
                .unwrap()
                .json::<jsonrpc_async::Response>()
                .await
                .unwrap_err()
        })
        .await
        .expect("HTTP request timed out");
        server.await.unwrap();
        error
    }

    fn http_response(status: &str, body: &str, content_length: usize) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n{body}"
        )
        .into_bytes()
    }

    fn transport_error(error: reqwest::Error) -> bitcoincore_rpc::Error {
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Transport(Box::new(error)))
    }

    #[test]
    fn rpc_errors_are_classified_by_code() {
        let warmup = rpc_error(RPC_IN_WARMUP_CODE);
        assert!(is_retryable_for_command("sendtoaddress", &warmup));

        let insufficient_funds = rpc_error(-6);
        assert!(!is_retryable_for_command("getblock", &insufficient_funds));

        for code in [RPC_CLIENT_NOT_CONNECTED, RPC_CLIENT_IN_INITIAL_DOWNLOAD] {
            let error = rpc_error(code);
            assert!(
                is_retryable_for_command("getblock", &error),
                "{code} should be retried for a read-only command"
            );
            assert!(
                !is_retryable_for_command("sendtoaddress", &error),
                "{code} must not retry a wallet-funded command"
            );
        }
    }

    #[test]
    fn unknown_outcomes_never_retry_wallet_mutations() {
        for cmd in [
            "sendtoaddress",
            "sendmany",
            "bumpfee",
            "psbtbumpfee",
            "fundrawtransaction",
            "walletcreatefundedpsbt",
            "lockunspent",
            "generatetoaddress",
            "unknown-future-command",
        ] {
            let error = bitcoincore_rpc::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "test",
            ));
            assert!(
                !is_retryable_for_command(cmd, &error),
                "{cmd} must not be retried after an unknown outcome"
            );
        }

        for cmd in ["getblock", "sendrawtransaction", "submitpackage"] {
            let error = bitcoincore_rpc::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "test",
            ));
            assert!(
                is_retryable_for_command(cmd, &error),
                "{cmd} should be safe to repeat"
            );
        }
    }

    #[tokio::test]
    async fn definite_connect_failures_retry_every_command() {
        use bitcoincore_rpc::RpcApi;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        // Comes from the real client, so the test fails if this crate's reqwest is not the
        // version that bitcoincore-rpc uses.
        let error =
            bitcoincore_rpc::Client::new(&format!("http://{address}"), bitcoincore_rpc::Auth::None)
                .await
                .unwrap()
                .get_block_count()
                .await
                .unwrap_err();
        assert!(is_retryable_for_command("sendtoaddress", &error));
    }

    #[tokio::test]
    async fn decode_errors_distinguish_http_rejections_from_transport_eof() {
        for status in ["401 Unauthorized", "404 Not Found"] {
            let rejection = decode_error(http_response(status, "", 0)).await;
            assert!(rejection.is_decode());
            assert!(!is_transport_eof_decode(&rejection));
            assert!(!is_retryable_for_command(
                "getblock",
                &transport_error(rejection)
            ));
        }

        let partial_body = r#"{"result": {"ok": true}"#;
        let truncated = decode_error(http_response(
            "200 OK",
            partial_body,
            partial_body.len() + 32,
        ))
        .await;
        assert!(is_transport_eof_decode(&truncated));
        let truncated = transport_error(truncated);
        assert!(is_retryable_for_command("getblock", &truncated));
        assert!(is_retryable_for_command("sendrawtransaction", &truncated));
        assert!(!is_retryable_for_command("sendtoaddress", &truncated));
    }

    #[test]
    fn connection_drop_io_kinds_are_transport_eof_sources() {
        use std::io::{Error, ErrorKind};

        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::TimedOut,
            ErrorKind::UnexpectedEof,
        ] {
            assert!(
                is_connection_drop_io(&Error::new(kind, "test")),
                "{kind:?} should be a connection-drop source"
            );
        }
        assert!(!is_connection_drop_io(&Error::new(
            ErrorKind::InvalidData,
            "test"
        )));
    }
}
