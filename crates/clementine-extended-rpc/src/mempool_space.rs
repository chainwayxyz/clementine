//! The mempool.space REST API: fee rates, a chain-tip cross-check, and an optional second
//! broadcast path.
//!
//! `api/tx`, `api/blocks/tip/height` and `api/block-height/0` are standard Esplora endpoints, so a
//! self-hosted Esplora or blockstream.info works too. Everything under `api/v1/`, including the
//! package endpoint, is mempool.space-specific.

use bitcoin::{constants::genesis_block, Amount, BlockHash, Network, Transaction, Txid};
use bitcoincore_rpc::RawTx;
use clementine_config::MempoolConfig;
use clementine_errors::BitcoinRPCError;
use eyre::{eyre, Context};
use reqwest::StatusCode;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_retry::RetryIf;

use crate::retry::RetryConfig;

type Result<T> = std::result::Result<T, BitcoinRPCError>;

/// Request budget for tip lookups, deliberately tighter than the others because the tip gates a
/// safety-critical decision.
const TIP_TIMEOUT: Duration = Duration::from_secs(3);
const TIP_ATTEMPTS: usize = 3;

/// Request budget for fee lookups.
const FEE_TIMEOUT: Duration = Duration::from_secs(5);
const FEE_ATTEMPTS: usize = 3;

/// Per-request timeout for broadcasts and the network check. Broadcasts get one attempt, since
/// Bitcoin Core is the durable relay; the network check retries in its own loop.
const BROADCAST_TIMEOUT: Duration = Duration::from_secs(10);
const NETWORK_CHECK_MAX_RETRY_DELAY: Duration = Duration::from_mins(5);

/// Maximum retained response body.
const BODY_BYTE_LIMIT: usize = 8 * 1024;

/// A configured mempool API.
///
/// Bitcoin Core stays authoritative for transactions: fee lookups fall back to Core, and broadcasts
/// run detached after Core has accepted, so a failure here only produces a log line. The exception
/// is the tip cross-check, which this can fail on purpose to report that Core is lagging.
///
/// The scheme of `host` is unconstrained, because operators can run their own instance over
/// plain HTTP on a local network. A broadcast discloses that a transaction is ours, which is why
/// it is opt-in.
#[derive(Clone, Debug)]
pub struct MempoolApi {
    /// API base with a trailing slash.
    base_url: String,
    fee_endpoint: Option<String>,
    broadcast_enabled: bool,
    client: reqwest::Client,
    network_state: Arc<AtomicU8>,
}

/// Result of the host's genesis check.
///
/// `Pending` is not `Verified`: the check is detached, so a host is unverified briefly at startup,
/// and indefinitely if only `api/block-height/0` keeps failing. Fee rates, tip checks, and
/// broadcasts require `Verified`, so an unverified host cannot affect this node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NetworkState {
    Pending = 0,
    Verified = 1,
    Mismatched = 2,
}

impl From<u8> for NetworkState {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Verified,
            2 => Self::Mismatched,
            _ => Self::Pending,
        }
    }
}

impl MempoolApi {
    /// Builds the API from `config`, returning `None` only when no host is set.
    ///
    /// Spawns a check that the host serves `network`, since the network now lives in the host
    /// itself and is easy to get wrong. It never delays startup; see [`NetworkState`] for what is
    /// allowed before it answers.
    pub fn new(config: &MempoolConfig, network: Network) -> Result<Option<Self>> {
        let Some(host) = config.host.as_deref() else {
            return Ok(None);
        };
        let client = reqwest::Client::builder()
            .timeout(BROADCAST_TIMEOUT)
            .build()
            .wrap_err("failed to build mempool API HTTP client")?;

        let api = Self {
            base_url: format!("{}/", host.trim_end_matches('/')),
            fee_endpoint: config.endpoint.clone(),
            broadcast_enabled: config.broadcast_enabled,
            client,
            network_state: Arc::new(AtomicU8::new(NetworkState::Pending as u8)),
        };

        api.spawn_network_check(network);
        Ok(Some(api))
    }

    fn state(&self) -> NetworkState {
        self.network_state.load(Ordering::Relaxed).into()
    }

    /// Whether the host has answered for another chain, which no longer changes without a restart.
    pub(crate) fn network_mismatched(&self) -> bool {
        self.state() == NetworkState::Mismatched
    }

    /// Whether the host's genesis matches this node's network.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn is_verified(&self) -> bool {
        self.state() == NetworkState::Verified
    }

    /// Recommended fee rate in sat/kvB.
    pub async fn fee_rate_sat_kvb(&self) -> Result<Amount> {
        if self.state() != NetworkState::Verified {
            return Err(eyre!(
                "Mempool API host {} is not verified for this network",
                self.base_url
            )
            .into());
        }

        let endpoint = self
            .fee_endpoint
            .as_deref()
            .ok_or_else(|| eyre!("Fee rate API endpoint is not configured"))?;

        let body = self
            .get(endpoint.trim_start_matches('/'), FEE_TIMEOUT, FEE_ATTEMPTS)
            .await?;
        parse_fee_rate_sat_kvb(&body)
    }

    /// Chain tip height as the host sees it.
    pub async fn tip_height(&self) -> Result<u32> {
        match self.state() {
            NetworkState::Verified => {}
            NetworkState::Pending => {
                return Err(eyre!(
                    "Mempool API host {} is not yet verified for this network",
                    self.base_url
                )
                .into());
            }
            NetworkState::Mismatched => {
                return Err(
                    eyre!("Mempool API host {} serves another network", self.base_url).into(),
                );
            }
        }

        let body = self
            .get("api/blocks/tip/height", TIP_TIMEOUT, TIP_ATTEMPTS)
            .await?;
        Ok(body
            .trim()
            .parse::<u32>()
            .wrap_err_with(|| format!("invalid tip height: {body:?}"))?)
    }

    /// Sends `tx` in a detached task, logging any failure.
    pub(crate) fn broadcast(&self, hex: String, txid: Txid) {
        let Some(api) = self.broadcaster() else {
            return;
        };

        tokio::spawn(async move {
            match api.post("api/tx", hex, "text/plain").await {
                Ok(()) => tracing::debug!("Broadcast {txid} through the mempool API"),
                Err(e) => tracing::warn!("Mempool API broadcast failed for {txid}: {e:#}"),
            }
        });
    }

    /// Sends a `submitpackage` package in a detached task, logging any failure. `maxfeerate=0`
    /// disables the fee-rate cap, matching our `submitpackage` calls.
    pub(crate) fn broadcast_package(&self, package: &[&Transaction]) {
        let Some(api) = self.broadcaster() else {
            return;
        };
        let txids: Vec<Txid> = package.iter().map(|tx| tx.compute_txid()).collect();
        let hexes: Vec<String> = package.iter().map(|tx| (*tx).raw_hex()).collect();
        let body = match serde_json::to_string(&hexes) {
            Ok(body) => body,
            Err(e) => {
                tracing::warn!("Failed to encode mempool API package body: {e:#}");
                return;
            }
        };

        tokio::spawn(async move {
            let path = "api/v1/txs/package?maxfeerate=0";
            match api.post(path, body, "application/json").await {
                Ok(()) => tracing::debug!("Broadcast package {txids:?} through the mempool API"),
                Err(e) => tracing::warn!("Mempool API package broadcast failed: {e:#}"),
            }
        });
    }

    /// An owned copy to broadcast through, or `None` when broadcasting is off or the host's
    /// network is not verified.
    fn broadcaster(&self) -> Option<Self> {
        (self.broadcast_enabled && self.state() == NetworkState::Verified).then(|| self.clone())
    }

    /// Fetches `path` relative to the host, retrying only transient failures.
    ///
    /// `attempts` counts the initial request, so the total time is bounded by
    /// `attempts * timeout` plus backoff.
    async fn get(&self, path: &str, timeout: Duration, attempts: usize) -> Result<String> {
        let url = format!("{}{path}", self.base_url);
        let strategy = RetryConfig::new(
            250,
            Duration::from_secs(5),
            attempts.saturating_sub(1),
            2,
            true,
        )
        .get_strategy();
        let should_retry = |error: &reqwest::Error| {
            error.is_timeout()
                || error.is_connect()
                // As transient as a failed connect, and these GETs are safe to repeat.
                || error.is_body()
                || error.status().is_some_and(|status| {
                    status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS
                })
        };

        RetryIf::start(
            strategy,
            || async {
                let response = self
                    .client
                    .get(&url)
                    .timeout(timeout)
                    .send()
                    .await?
                    .error_for_status()?;
                read_capped_body(response).await
            },
            should_retry,
        )
        .await
        .wrap_err_with(|| format!("failed to fetch {url}"))
        .map_err(Into::into)
    }

    /// Sends one request, reading the response body only to describe a failure.
    ///
    /// Unlike [`MempoolApi::get`] this does not retry: tx-sender re-broadcasts its tracked
    /// unconfirmed transactions when the tip advances, while other callers retain Bitcoin Core
    /// as their durable relay.
    async fn post(&self, path: &str, body: String, content_type: &'static str) -> Result<()> {
        let url = format!("{}{path}", self.base_url);
        let response = self
            .client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .wrap_err_with(|| format!("failed to reach {url}"))?;

        let status = response.status();
        if !status.is_success() {
            // Only decorates an error that is already being returned.
            let body = read_capped_body(response).await.unwrap_or_default();
            return Err(eyre!("{url} returned {status}: {body:?}").into());
        }

        Ok(())
    }

    /// Compares the host's genesis block against `network`'s, disabling the API on a mismatch.
    ///
    /// An unreachable host stays enabled and is retried, so downtime does not permanently give up
    /// on it. Callers apply their own failure policy meanwhile.
    fn spawn_network_check(&self, network: Network) {
        let api = self.clone();
        let expected = genesis_block(network).block_hash();

        tokio::spawn(async move {
            let mut delay = Duration::from_secs(1);

            loop {
                match api.genesis_hash().await {
                    Ok(genesis) if genesis == expected => {
                        tracing::debug!("Mempool API host {} serves {network}", api.base_url);
                        api.set_state(NetworkState::Verified);
                        return;
                    }
                    Ok(genesis) => {
                        tracing::error!(
                            "Mempool API host {} is configured for the wrong network: it reports \
                             genesis {genesis}, but this node runs {network} (genesis {expected}). \
                             Disabling it; fee rates fall back to Bitcoin Core.",
                            api.base_url
                        );
                        api.set_state(NetworkState::Mismatched);
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Could not verify the mempool API host network, retrying in {delay:?}: {e:#}"
                        );
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(NETWORK_CHECK_MAX_RETRY_DELAY);
                    }
                }
            }
        });
    }

    fn set_state(&self, state: NetworkState) {
        self.network_state.store(state as u8, Ordering::Relaxed);
    }

    /// Reads the genesis hash from the Esplora `block-height/0` endpoint.
    async fn genesis_hash(&self) -> Result<BlockHash> {
        let body = self.get("api/block-height/0", BROADCAST_TIMEOUT, 1).await?;
        Ok(body
            .trim()
            .parse::<BlockHash>()
            .wrap_err_with(|| format!("invalid genesis hash: {body:?}"))?)
    }
}

/// Parses `fastestFee` (in sat/vB) from a mempool.space recommended-fees response into sat/kvB,
/// rejecting non-positive, non-finite, and overflowing values.
fn parse_fee_rate_sat_kvb(body: &str) -> Result<Amount> {
    let json: serde_json::Value =
        serde_json::from_str(body).wrap_err("failed to parse fee response")?;
    let sat_per_vb = json
        .get("fastestFee")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| eyre!("'fastestFee' field missing or invalid in fee response"))?;

    // The API returns sat/vB, so scale to sat/kvB.
    let sat_per_kvb = (sat_per_vb * 1000.0).ceil();
    if !sat_per_kvb.is_finite() || sat_per_kvb <= 0.0 || sat_per_kvb >= u64::MAX as f64 {
        return Err(eyre!("Invalid 'fastestFee' value {sat_per_vb} in fee response").into());
    }

    Ok(Amount::from_sat(sat_per_kvb as u64))
}

/// Reads at most [`BODY_BYTE_LIMIT`] bytes of `response` and discards the rest.
///
/// A mid-body failure is an error, not a short read: a truncated body can otherwise parse as a
/// valid but wrong value. [`MempoolApi::get`] retries on it.
async fn read_capped_body(mut response: reqwest::Response) -> reqwest::Result<String> {
    let mut bytes: Vec<u8> = Vec::new();
    while bytes.len() < BODY_BYTE_LIMIT {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        bytes.extend_from_slice(&chunk);
    }
    bytes.truncate(BODY_BYTE_LIMIT);

    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_url(host: &str) -> Option<String> {
        MempoolApi::new(
            &MempoolConfig {
                host: Some(host.to_string()),
                ..Default::default()
            },
            Network::Bitcoin,
        )
        .unwrap()
        .map(|api| api.base_url)
    }

    #[tokio::test]
    async fn base_url_keeps_configured_path_and_tolerates_missing_slash() {
        assert_eq!(
            base_url("https://mempool.space/").as_deref(),
            Some("https://mempool.space/")
        );
        assert_eq!(
            base_url("https://mempool.space/testnet4").as_deref(),
            Some("https://mempool.space/testnet4/")
        );
        // A dedicated instance serves its network at the root.
        assert_eq!(
            base_url("https://mempool.devnet.citrea.xyz/").as_deref(),
            Some("https://mempool.devnet.citrea.xyz/")
        );
    }

    #[test]
    fn missing_host_disables_the_api() {
        assert!(MempoolApi::new(&MempoolConfig::default(), Network::Bitcoin)
            .unwrap()
            .is_none());
    }

    /// Pins that the expected genesis hash is the same encoding `block-height/0` returns.
    #[test]
    fn genesis_hash_matches_the_encoding_esplora_returns() {
        assert_eq!(
            genesis_block(Network::Bitcoin).block_hash(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
                .parse::<BlockHash>()
                .unwrap()
        );
    }

    #[test]
    fn parse_fee_rate_rejects_zero_negative_and_overflow() {
        assert_eq!(
            parse_fee_rate_sat_kvb(r#"{"fastestFee": 0.1}"#).unwrap(),
            Amount::from_sat(100)
        );
        assert_eq!(
            parse_fee_rate_sat_kvb(r#"{"fastestFee": 2.5}"#).unwrap(),
            Amount::from_sat(2500)
        );

        for invalid in [
            r#"{"fastestFee": 0}"#,
            r#"{"fastestFee": 0.0}"#,
            r#"{"fastestFee": -1}"#,
            r#"{"fastestFee": 18446744073709552}"#,
            r#"{"fastestFee": 1e20}"#,
            r#"{"fastestFee": 1e308}"#,
            r#"{"fastestFee": 1e309}"#,
        ] {
            assert!(
                parse_fee_rate_sat_kvb(invalid).is_err(),
                "expected {invalid} to be rejected"
            );
        }
    }
}
