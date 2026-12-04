//! Extended Bitcoin RPC client with retry logic.

use async_trait::async_trait;
use bitcoin::{
    Address, Amount, BlockHash, Network, OutPoint, Psbt, Transaction, TxOut, Txid, Weight,
};
use bitcoincore_rpc::{
    json::GetTxSpendingPrevoutOptions, Auth, Client, PackageSubmissionResult,
    PackageTransactionResult, RawTx, RpcApi,
};
use clementine_errors::BitcoinRPCError;
use clementine_primitives::FeeRateKvb;
use eyre::{eyre, Context, OptionExt};
use secrecy::ExposeSecret;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;
use tokio_retry::RetryIf;

use crate::mempool_space::MempoolApi;
use crate::retry::is_retryable_for_command;
pub use crate::retry::RetryConfig;
use clementine_config::{BitcoinRpcConfig, FinalityDepth, MempoolConfig};

/// Result type for RPC operations.
type Result<T> = std::result::Result<T, BitcoinRPCError>;

const BITCOIN_CORE_V31_VERSION: usize = 310000;
const REQUIRED_INDEXES: [&str; 2] = ["txindex", "txospenderindex"];

/// Timeout for a single Bitcoin RPC request. Some calls legitimately take a
/// while (e.g. mining hundreds of regtest blocks in one `generatetoaddress`
/// call on a loaded CI machine), so keep this generous; the retry layer on
/// top handles genuine node outages. The underlying client's built-in
/// default (15s) is too tight and caused flaky timeouts in tests.
const RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveBlockInfo {
    pub height: u32,
    pub confirmations: u32,
}

/// A spender of one outpoint, confirmed in a finalized block.
///
/// `txid` and `tx` are two views of one transaction. A matcher branches on `txid` and a handler
/// reads `tx`, so the only constructor checks they agree.
#[derive(Debug, Clone)]
pub struct ConfirmedSpend {
    txid: Txid,
    height: u32,
    tx: Arc<Transaction>,
}

impl ConfirmedSpend {
    /// Pairs `txid` with `tx` after checking they name the same transaction.
    pub fn new(txid: Txid, height: u32, tx: Arc<Transaction>) -> Result<Self> {
        if tx.compute_txid() != txid {
            return Err(eyre!(
                "ConfirmedSpend txid {txid} does not match transaction {}",
                tx.compute_txid()
            )
            .into());
        }
        Ok(Self { txid, height, tx })
    }

    pub fn txid(&self) -> Txid {
        self.txid
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    pub fn tx_arc(&self) -> &Arc<Transaction> {
        &self.tx
    }
}

/// A confirmed spender without its transaction body: txid, height, and blockhash.
#[derive(Debug, Clone, Copy)]
pub struct SpenderRef {
    pub txid: Txid,
    pub height: u32,
    pub blockhash: BlockHash,
}

/// A spender of an outpoint in the mempool or on the active chain.
#[derive(Debug, Clone, Copy)]
pub enum Spender {
    Mempool(Txid),
    Confirmed(SpenderRef),
}

impl Spender {
    pub fn txid(&self) -> Txid {
        match self {
            Self::Mempool(txid) => *txid,
            Self::Confirmed(spend) => spend.txid,
        }
    }
}

/// Whether Bitcoin Core reports that it knows no such transaction.
pub fn is_not_found_error(err: &bitcoincore_rpc::Error) -> bool {
    let s = err.to_string();
    // Keep this narrow: Bitcoin Core also prefixes txindex-disabled and
    // txindex-still-indexing errors with "No such mempool transaction". Those
    // are node-readiness/configuration errors, not definitive absence.
    s.contains("No such mempool or blockchain transaction")
        || s.contains("No such transaction found in the provided block")
}

/// Bitcoin RPC wrapper with retry logic.
///
/// Provides useful wrapper functions for common operations, as well as
/// direct access to Bitcoin RPC through the `RpcApi` trait.
#[derive(Clone)]
pub struct ExtendedBitcoinRpc {
    url: String,
    client: Arc<Client>,
    retry_config: RetryConfig,
    /// Set by [`Self::with_mempool`]. Every use of the mempool API goes through this.
    mempool: Option<MempoolApi>,
    /// Depth at which a block on the active chain is assumed to stay there.
    finality_depth: FinalityDepth,
    /// Heights of active-chain blocks at least `finality_depth` deep, shared by every clone.
    finalized_block_heights: Arc<Mutex<HashMap<BlockHash, u32>>>,

    #[cfg(any(test, feature = "test-utils"))]
    cached_mining_address: Arc<tokio::sync::RwLock<Option<String>>>,
}

impl std::fmt::Debug for ExtendedBitcoinRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtendedBitcoinRpc")
            .field("url", &self.url)
            .finish()
    }
}

impl ExtendedBitcoinRpc {
    /// Connects to Bitcoin RPC server and checks that the node answers.
    ///
    /// `Client::with_timeouts` is lazy. The live check is `ping`, which goes through
    /// [`RpcApi::call`] and the same command-aware retry path as every other RPC.
    ///
    /// # Parameters
    ///
    /// * `config` - The RPC server URL and credentials
    /// * `finality_depth` - The node's finality depth. Block heights at least this deep are
    ///   cached for the life of the client, so it must be the depth the node trusts.
    /// * `retry_config` - Optional retry configuration. If None, uses default config.
    ///
    /// # Returns
    ///
    /// - `Result<ExtendedBitcoinRpc>`: A new ExtendedBitcoinRpc instance on success
    ///
    /// # Errors
    ///
    /// - [`BitcoinRPCError`]: If the client cannot be created, or ping fails after retries
    pub async fn connect(
        config: &BitcoinRpcConfig,
        finality_depth: FinalityDepth,
        retry_config: Option<RetryConfig>,
    ) -> Result<Self> {
        let retry_config = retry_config.unwrap_or_default();
        let url = config.url.clone();
        let auth = Auth::UserPass(
            config.user.expose_secret().to_string(),
            config.password.expose_secret().to_string(),
        );

        tracing::debug!(
            "Attempting to connect to Bitcoin RPC at {} with retry config: {:?}",
            &url,
            &retry_config
        );
        // with_timeouts only stores URL, auth, and timeouts; it does not open a socket.
        let client = Client::with_timeouts(&url, auth, Some(RPC_REQUEST_TIMEOUT), None)
            .await
            .wrap_err("Failed to connect to Bitcoin RPC")?;

        let rpc = Self {
            url,
            client: Arc::new(client),
            retry_config,
            mempool: None,
            finality_depth,
            finalized_block_heights: Arc::default(),
            #[cfg(any(test, feature = "test-utils"))]
            cached_mining_address: Arc::new(tokio::sync::RwLock::new(None)),
        };

        tracing::debug!(
            "Pinging Bitcoin RPC at {} to make sure it's alive",
            &rpc.url
        );
        rpc.ping().await.wrap_err("Failed to ping Bitcoin RPC")?;

        tracing::debug!("Connected to Bitcoin RPC successfully");
        Ok(rpc)
    }

    /// Attaches a mempool.space-compatible API, which this node then uses for fee rates, the
    /// chain-tip cross-check, and, if `config` enables it, a second broadcast path.
    ///
    /// Without this the node talks to Bitcoin Core alone.
    pub fn with_mempool(mut self, config: &MempoolConfig, network: Network) -> Result<Self> {
        self.mempool = MempoolApi::new(config, network)?;
        Ok(self)
    }

    /// Whether the attached mempool API host has been verified for this node's network.
    ///
    /// False when no mempool API is configured, or the host is still pending or mismatched.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn is_mempool_verified(&self) -> bool {
        self.mempool.as_ref().is_some_and(MempoolApi::is_verified)
    }

    /// Returns the URL of the RPC server.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The finality depth this client was connected with.
    pub fn finality_depth(&self) -> FinalityDepth {
        self.finality_depth
    }

    /// Returns a reference to the retry configuration.
    pub fn retry_config(&self) -> &RetryConfig {
        &self.retry_config
    }

    /// Returns a reference to the inner client.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Ensures the connected Bitcoin Core node supports the v31 RPC surface.
    pub async fn ensure_bitcoin_core_v31_or_newer(&self) -> Result<()> {
        let network_info = self
            .get_network_info()
            .await
            .wrap_err("Failed to get Bitcoin Core network info")?;

        if network_info.version < BITCOIN_CORE_V31_VERSION {
            return Err(eyre!(
                "Bitcoin Core v31.0+ is required, connected node reports version {} ({})",
                network_info.version,
                network_info.subversion
            )
            .into());
        }

        Ok(())
    }

    async fn index_infos(&self) -> Result<serde_json::Value> {
        self.call("getindexinfo", &[])
            .await
            .wrap_err("Failed to call getindexinfo")
            .map_err(Into::into)
    }

    /// Ensures all Clementine-required Bitcoin Core indexes are enabled.
    pub async fn ensure_required_indexes_available(&self) -> Result<()> {
        let index_info: serde_json::Value = self.index_infos().await?;
        let missing: Vec<&str> = REQUIRED_INDEXES
            .into_iter()
            .filter(|name| index_info.get(*name).is_none())
            .collect();

        if !missing.is_empty() {
            let args = missing
                .iter()
                .map(|name| format!("-{name}=1"))
                .collect::<Vec<_>>()
                .join(" and ");
            return Err(
                eyre!("Bitcoin Core missing required indexes; start bitcoind with {args}").into(),
            );
        }

        Ok(())
    }

    /// Returns whether Clementine-required indexes are fully synced.
    pub async fn required_indexes_synced(&self) -> Result<(bool, bool)> {
        let index_info = self.index_infos().await?;
        let is_synced = |name| {
            index_info
                .get(name)
                .and_then(|index| index.get("synced"))
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| eyre!("Bitcoin Core getindexinfo returned no boolean {name}.synced"))
        };

        Ok((is_synced("txindex")?, is_synced("txospenderindex")?))
    }

    pub async fn active_block_info_cached(
        &self,
        cache: &mut HashMap<BlockHash, Option<ActiveBlockInfo>>,
        blockhash: BlockHash,
    ) -> Result<Option<ActiveBlockInfo>> {
        if let Some(info) = cache.get(&blockhash) {
            return Ok(*info);
        }
        let header = self
            .get_block_header_info(&blockhash)
            .await
            .wrap_err("Failed to get block header")?;
        let info = if header.confirmations > 0 {
            Some(ActiveBlockInfo {
                height: u32::try_from(header.height).wrap_err("Failed to convert block height")?,
                confirmations: u32::try_from(header.confirmations)
                    .wrap_err("Failed to convert block confirmations")?,
            })
        } else {
            None
        };
        cache.insert(blockhash, info);
        Ok(info)
    }

    /// Height of `blockhash` if it is on the active chain.
    ///
    /// A block at least `finality_depth` deep is remembered for the life of the client, which
    /// assumes no reorg goes that deep. `cache` dedupes shallower blocks within one call.
    async fn active_block_height_cached(
        &self,
        cache: &mut HashMap<BlockHash, Option<ActiveBlockInfo>>,
        blockhash: BlockHash,
    ) -> Result<Option<u32>> {
        if let Some(height) = self.lock_finalized_block_heights().get(&blockhash) {
            return Ok(Some(*height));
        }
        let Some(info) = self.active_block_info_cached(cache, blockhash).await? else {
            return Ok(None);
        };
        if info.confirmations >= self.finality_depth.get() {
            self.lock_finalized_block_heights()
                .insert(blockhash, info.height);
        }
        Ok(Some(info.height))
    }

    fn lock_finalized_block_heights(&self) -> std::sync::MutexGuard<'_, HashMap<BlockHash, u32>> {
        self.finalized_block_heights
            .lock()
            .expect("finalized block height cache is never poisoned")
    }

    pub async fn confirmed_tx_heights(&self, txids: &[Txid]) -> Result<Vec<(Txid, u32)>> {
        let mut seen = HashSet::new();
        let mut block_cache = HashMap::new();
        let mut heights = Vec::new();
        for txid in txids {
            if !seen.insert(*txid) {
                continue;
            }
            let info = match self.get_raw_transaction_info(txid, None).await {
                Ok(info) => info,
                Err(e) if is_not_found_error(&e) => continue,
                Err(e) => return Err(eyre!(e).into()),
            };
            let Some(blockhash) = info.blockhash else {
                continue;
            };
            if info.confirmations.is_none_or(|c| c == 0) {
                continue;
            }
            if let Some(height) = self
                .active_block_height_cached(&mut block_cache, blockhash)
                .await?
            {
                heights.push((info.txid, height));
            }
        }
        Ok(heights)
    }

    /// Whether `outpoint` is spent on the confirmed chain or in the mempool.
    ///
    /// Errors if the creating transaction is unknown or `vout` is out of range.
    /// `get_tx_out` none then means the output is spent.
    pub async fn is_spent_including_mempool(&self, outpoint: &OutPoint) -> Result<bool> {
        let tx = match self.get_raw_transaction(&outpoint.txid, None).await {
            Ok(tx) => tx,
            Err(e) if is_not_found_error(&e) => {
                return Err(eyre!("Outpoint {outpoint} does not exist").into());
            }
            Err(e) => {
                return Err(eyre!(e)
                    .wrap_err(format!(
                        "Failed to fetch creating transaction of {outpoint}"
                    ))
                    .into());
            }
        };
        let vout = usize::try_from(outpoint.vout)
            .wrap_err_with(|| format!("Outpoint {outpoint} vout does not fit usize"))?;
        if tx.output.get(vout).is_none() {
            return Err(eyre!("Outpoint {outpoint} does not exist").into());
        }

        let output = self
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .await
            .wrap_err_with(|| format!("Failed to query output {outpoint}"))?;
        Ok(output.is_none())
    }

    /// Whether a confirmed spender of `outpoint` exists at height `<= height`.
    ///
    /// Mempool spends and confirmed spends in later blocks are ignored.
    pub async fn spent_on_or_before(&self, outpoint: &OutPoint, height: u32) -> Result<bool> {
        Ok(self
            .confirmed_spender_refs(&[*outpoint], Some(height))
            .await?
            .contains_key(outpoint))
    }

    /// Fetches one spending transaction and checks it against the claimed outpoints.
    ///
    /// Block-scoped `getrawtransaction`, then `tx.compute_txid()` must equal `txid` and the
    /// transaction must spend every outpoint in `outpoints`.
    pub async fn confirmed_spend(
        &self,
        txid: Txid,
        height: u32,
        blockhash: BlockHash,
        outpoints: &[OutPoint],
    ) -> Result<ConfirmedSpend> {
        let tx = self
            .get_raw_transaction(&txid, Some(&blockhash))
            .await
            .wrap_err_with(|| {
                format!("Failed to fetch spending transaction {txid} in block {blockhash}")
            })?;
        let tx = Arc::new(tx);
        for outpoint in outpoints {
            if !tx
                .input
                .iter()
                .any(|input| input.previous_output == *outpoint)
            {
                return Err(eyre!("spending transaction {txid} does not spend {outpoint}").into());
            }
        }
        ConfirmedSpend::new(txid, height, tx)
    }

    /// Confirmed spenders of `outpoints` on the active chain, without transaction bodies.
    ///
    /// Drops mempool spenders and, when `max_height` is `Some`, spends confirmed above
    /// `max_height`; see [`Self::spenders_including_mempool`].
    pub async fn confirmed_spender_refs(
        &self,
        outpoints: &[OutPoint],
        max_height: Option<u32>,
    ) -> Result<HashMap<OutPoint, SpenderRef>> {
        Ok(self
            .spenders_including_mempool(outpoints)
            .await?
            .into_iter()
            .filter_map(|(outpoint, spender)| match spender {
                Spender::Confirmed(spend)
                    if max_height.is_none_or(|max_height| spend.height <= max_height) =>
                {
                    Some((outpoint, spend))
                }
                _ => None,
            })
            .collect())
    }

    /// Spenders of `outpoints` in the mempool or on the active chain, in one batched
    /// `gettxspendingprevout` with `mempool_only=false`.
    ///
    /// `return_spending_tx` is always false, so one transaction that spends many watched
    /// outpoints is not repeated in the response. A spender in a block that is not on the active
    /// chain is dropped. Resolves each distinct spending block once with `getblockheader`, and
    /// finalized blocks only once per client. Bitcoin Core errors if `txospenderindex` is missing
    /// or not synced to the tip, so a missing entry means the outpoint is unspent.
    pub async fn spenders_including_mempool(
        &self,
        outpoints: &[OutPoint],
    ) -> Result<HashMap<OutPoint, Spender>> {
        if outpoints.is_empty() {
            return Ok(HashMap::new());
        }

        let options = GetTxSpendingPrevoutOptions {
            mempool_only: Some(false),
            return_spending_tx: Some(false),
        };
        let spenders = self
            .get_tx_spending_prevouts(outpoints, Some(&options))
            .await
            .wrap_err("Failed to get tx spending prevouts")?;

        let mut block_cache = HashMap::new();
        let mut spends = HashMap::new();
        for spender in spenders {
            let Some(txid) = spender.spending_txid else {
                continue;
            };
            let Some(blockhash) = spender.blockhash else {
                spends.insert(spender.outpoint(), Spender::Mempool(txid));
                continue;
            };
            let Some(height) = self
                .active_block_height_cached(&mut block_cache, blockhash)
                .await?
            else {
                continue;
            };
            spends.insert(
                spender.outpoint(),
                Spender::Confirmed(SpenderRef {
                    txid,
                    height,
                    blockhash,
                }),
            );
        }
        Ok(spends)
    }

    /// Generates a new Bitcoin address for the wallet.
    pub async fn get_new_wallet_address(&self) -> Result<Address> {
        self.get_new_address(None, Some(bitcoincore_rpc::json::AddressType::Bech32m))
            .await
            .wrap_err("Failed to get new address")
            .map(|addr| addr.assume_checked())
            .map_err(Into::into)
    }

    /// Returns a stable receiving address for `label`, creating one Bech32m address under that
    /// label if none exists yet.
    ///
    /// Reusing a labeled address keeps repeated read-only lookups from advancing the wallet
    /// keypool.
    pub async fn get_or_create_labeled_wallet_address(
        &self,
        label: &str,
        network: bitcoin::Network,
    ) -> Result<Address> {
        /// Bitcoin Core's `RPC_WALLET_INVALID_LABEL_NAME`, returned when a label has no addresses.
        const RPC_WALLET_INVALID_LABEL_NAME: i32 = -11;

        #[derive(serde::Deserialize)]
        struct LabeledAddressInfo {
            purpose: String,
        }

        match self
            .call::<HashMap<bitcoin::Address<bitcoin::address::NetworkUnchecked>, LabeledAddressInfo>>(
                "getaddressesbylabel",
                &[label.into()],
            )
            .await
        {
            Ok(addresses) => {
                let mut receiving = addresses
                    .into_iter()
                    .filter(|(_, info)| info.purpose == "receive")
                    .map(|(addr, _)| {
                        addr.require_network(network)
                            .wrap_err("Wallet address has the wrong Bitcoin network")
                    })
                    .collect::<eyre::Result<Vec<_>>>()?;
                receiving.sort_by_key(ToString::to_string);
                if let Some(address) = receiving.into_iter().next() {
                    return Ok(address);
                }
            }
            Err(bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(rpc_error)))
                if rpc_error.code == RPC_WALLET_INVALID_LABEL_NAME => {}
            Err(err) => {
                return Err(eyre::Report::new(err)
                    .wrap_err("Failed to query wallet addresses by label")
                    .into());
            }
        }

        let address = self
            .get_new_address(
                Some(label),
                Some(bitcoincore_rpc::json::AddressType::Bech32m),
            )
            .await
            .wrap_err("Failed to get new labeled wallet address")?
            .require_network(network)
            .wrap_err("New wallet address has the wrong Bitcoin network")?;
        Ok(address)
    }
    /// Returns the number of confirmations for a transaction.
    ///
    /// # Parameters
    ///
    /// * `txid`: TXID of the transaction to check.
    ///
    /// # Returns
    ///
    /// - [`u32`]: The number of confirmations for the transaction. `0` if the transaction is only
    ///   in a block that is not on the active chain.
    ///
    /// # Errors
    ///
    /// - [`BitcoinRPCError`]: If the transaction is in the mempool or if there was an error
    ///   retrieving the transaction info.
    pub async fn confirmation_blocks(&self, txid: &bitcoin::Txid) -> Result<u32> {
        let raw_tx_res = self
            .get_raw_transaction_info(txid, None)
            .await
            .wrap_err("Failed to get transaction info")?;
        raw_tx_res
            .confirmations
            .ok_or_else(|| eyre::eyre!("No confirmation data for transaction {}", txid))
            .map_err(Into::into)
    }

    /// Retrieves the current blockchain height (number of blocks).
    ///
    /// # Returns
    ///
    /// - [`u32`]: Current block height
    pub async fn get_current_chain_height(&self) -> Result<u32> {
        let height = self
            .get_block_count()
            .await
            .wrap_err("Failed to get current chain height")?;
        Ok(u32::try_from(height).wrap_err("Failed to convert block count to u32")?)
    }

    /// Returns the local node's chain height after checking it is not lagging behind mempool.space.
    ///
    /// The local Bitcoin Core node remains authoritative. The external API is only a lag detector:
    /// an external tip behind the local node does not affect the returned height.
    ///
    /// When the external tip cannot be read, this fails rather than returning unchecked. Without a
    /// mempool API there is nothing to cross-check against, and the local tip is returned as is.
    pub async fn cross_checked_chain_height(&self, max_local_tip_lag: u32) -> Result<u32> {
        let local_tip = self.get_current_chain_height().await?;

        if let Some(mempool) = &self.mempool {
            let external_tip = mempool.tip_height().await?;
            let local_lag = external_tip.saturating_sub(local_tip);
            if local_lag > max_local_tip_lag {
                return Err(eyre!(
                    "Bitcoin Core tip is {local_lag} blocks behind mempool.space: local={local_tip}, external={external_tip}, maximum allowed lag={max_local_tip_lag}"
                )
                .into());
            }
        }

        Ok(local_tip)
    }

    /// Broadcasts `tx` through Bitcoin Core, then sends it to the mempool API when one is
    /// configured with broadcasting enabled.
    ///
    /// Shadows [`RpcApi::send_raw_transaction`], so a caller holding a concrete
    /// [`ExtendedBitcoinRpc`] gets the second send while generic or fully qualified `RpcApi`
    /// dispatch does not. Core stays authoritative: the send happens only after Core accepts, so
    /// an error here still means the transaction was not published by us and callers may persist
    /// after a success. It is then fire-and-forget, detached from this call.
    ///
    /// That ordering also skips the send when Core fails ambiguously, such as a timeout after it
    /// took the transaction. Publishing ahead of Core would advertise a transaction our own state
    /// does not record, and the next poll retries anyway.
    pub async fn send_raw_transaction<R: RawTx + Send + Sync>(
        &self,
        tx: R,
    ) -> std::result::Result<Txid, bitcoincore_rpc::Error> {
        let hex = self.mempool.is_some().then(|| tx.clone().raw_hex());
        let txid = RpcApi::send_raw_transaction(self, tx).await?;

        if let (Some(mempool), Some(hex)) = (&self.mempool, hex) {
            mempool.broadcast(hex, txid);
        }
        Ok(txid)
    }

    /// Sends a transaction only to the optional mempool API relay.
    ///
    /// Callers must first establish that Bitcoin Core already accepted `tx`; normal first-time
    /// submissions must use [`Self::send_raw_transaction`] so Core remains authoritative.
    pub fn rebroadcast_raw_transaction_to_mempool(&self, tx: &Transaction) {
        if let Some(mempool) = &self.mempool {
            mempool.broadcast(tx.raw_hex(), tx.compute_txid());
        }
    }

    /// Submits `package` through Bitcoin Core, then sends it to the mempool API under the same
    /// terms as [`Self::send_raw_transaction`].
    ///
    /// An RPC-level `Ok` is not acceptance, so the per-transaction results decide. Core reports a
    /// package it already holds as a failure, and a held package that never propagated is the case
    /// this exists for, so those still send. Any other rejection does not: Core is authoritative,
    /// and a remote service under different policy could publish what Core refused.
    pub async fn submit_package(
        &self,
        package: &[&Transaction],
        maxfeerate: Option<Amount>,
        maxburnamount: Option<Amount>,
    ) -> std::result::Result<PackageSubmissionResult, bitcoincore_rpc::Error> {
        let result = RpcApi::submit_package(self, package, maxfeerate, maxburnamount).await?;

        if let Some(mempool) = &self.mempool {
            if package_is_held_by_core(&result) {
                mempool.broadcast_package(package);
            } else {
                tracing::debug!("Core rejected part of the package, not forwarding it");
            }
        }
        Ok(result)
    }

    /// Returns block hash of a transaction, if confirmed on the active chain.
    ///
    /// # Parameters
    ///
    /// * `txid`: TXID of the transaction to check.
    ///
    /// # Returns
    ///
    /// - [`bitcoin::BlockHash`]: Block hash of the block that the transaction
    ///   is in.
    ///
    /// # Errors
    ///
    /// - [`BitcoinRPCError`]: If the transaction is not confirmed on the active
    ///   chain or if there was an error retrieving the transaction info.
    pub async fn get_blockhash_of_tx(&self, txid: &bitcoin::Txid) -> Result<bitcoin::BlockHash> {
        let raw_transaction_results = self
            .get_raw_transaction_info(txid, None)
            .await
            .wrap_err("Failed to get transaction info")?;
        // A tx that a reorg removed keeps its stale block hash, with 0 confirmations.
        match raw_transaction_results.blockhash {
            Some(blockhash) if raw_transaction_results.confirmations.is_some_and(|c| c > 0) => {
                Ok(blockhash)
            }
            _ => Err(eyre::eyre!("Transaction not confirmed: {0}", txid).into()),
        }
    }

    /// Retrieves the block header and hash for a given block height.
    ///
    /// # Arguments
    ///
    /// * `height`: Target block height.
    ///
    /// # Returns
    ///
    /// - ([`bitcoin::BlockHash`], [`bitcoin::block::Header`]): A tuple
    ///   containing the block hash and header.
    pub async fn get_block_info_by_height(
        &self,
        height: u64,
    ) -> Result<(bitcoin::BlockHash, bitcoin::block::Header)> {
        let block_hash = self.get_block_hash(height).await.wrap_err(format!(
            "Couldn't retrieve block hash from height {height} from rpc"
        ))?;
        let block_header = self.get_block_header(&block_hash).await.wrap_err(format!(
            "Couldn't retrieve block header with block hash {block_hash} from rpc"
        ))?;

        Ok((block_hash, block_header))
    }

    /// Gets the transaction data for a given transaction ID.
    ///
    /// # Parameters
    ///
    /// * `txid`: TXID of the transaction to check.
    ///
    /// # Returns
    ///
    /// - [`bitcoin::Transaction`]: Transaction itself.
    pub async fn get_tx_of_txid(&self, txid: &bitcoin::Txid) -> Result<bitcoin::Transaction> {
        let raw_transaction = self
            .get_raw_transaction(txid, None)
            .await
            .wrap_err("Failed to get raw transaction")?;
        Ok(raw_transaction)
    }

    /// Checks if a transaction is on-chain.
    ///
    /// # Parameters
    ///
    /// * `txid`: TXID of the transaction to check.
    ///
    /// # Returns
    ///
    /// - [`bool`]: `true` if the transaction is on-chain, `false` otherwise.
    pub async fn is_tx_on_chain(&self, txid: &bitcoin::Txid) -> Result<bool> {
        Ok(!self.confirmed_tx_heights(&[*txid]).await?.is_empty())
    }

    /// Checks if an UTXO is spent.
    ///
    /// # Parameters
    ///
    /// * `outpoint`: The outpoint to check
    ///
    /// # Returns
    ///
    /// - [`bool`]: `true` if the UTXO is spent, `false` otherwise.
    ///
    /// # Errors
    ///
    /// - [`BitcoinRPCError`]: If the transaction is not confirmed or if there
    ///   was an error retrieving the transaction output.
    pub async fn is_utxo_spent(&self, outpoint: &OutPoint) -> Result<bool> {
        if !self.is_tx_on_chain(&outpoint.txid).await? {
            return Err(BitcoinRPCError::TransactionNotConfirmed);
        }

        let res = self
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(false))
            .await
            .wrap_err("Failed to get transaction output")?;

        Ok(res.is_none())
    }

    /// Attempts to mine the specified number of blocks and returns their hashes.
    ///
    /// This test-only async function will mine `block_num` blocks on the Bitcoin regtest network
    /// using a cached mining address or a newly generated one. It retries up to 5 times on failure
    /// with exponential backoff.
    ///
    /// # Parameters
    /// - `block_num`: The number of blocks to mine.
    ///
    /// # Returns
    /// - `Ok(Vec<BlockHash>)`: A vector of block hashes for the mined blocks.
    /// - `Err`: If mining fails after all retry attempts.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn mine_blocks(&self, block_num: u64) -> Result<Vec<bitcoin::BlockHash>> {
        if block_num == 0 {
            return Ok(vec![]);
        }

        self.try_mine(block_num).await
    }

    /// Internal helper that performs the actual block mining logic.
    ///
    /// It uses a cached mining address if available, otherwise it generates and caches
    /// a new one. It then uses the address to mine `block_num` blocks.
    ///
    /// # Parameters
    /// - `block_num`: The number of blocks to mine.
    ///
    /// # Returns
    /// - `Ok(Vec<BlockHash>)`: The list of block hashes.
    /// - `Err`: If the client fails to get a new address or mine the blocks.
    #[cfg(any(test, feature = "test-utils"))]
    async fn try_mine(&self, block_num: u64) -> Result<Vec<bitcoin::BlockHash>> {
        let address = {
            let read = self.cached_mining_address.read().await;
            if let Some(addr) = &*read {
                addr.clone()
            } else {
                drop(read);
                let mut write = self.cached_mining_address.write().await;

                if let Some(addr) = &*write {
                    addr.clone()
                } else {
                    let new_addr = self
                        .get_new_address(None, None)
                        .await
                        .wrap_err("Failed to get new address")?
                        .assume_checked()
                        .to_string();
                    *write = Some(new_addr.clone());
                    new_addr
                }
            }
        };

        let address = Address::from_str(address.as_str())
            .wrap_err("Invalid address format")?
            .assume_checked();
        let blocks = self
            .generate_to_address(block_num, &address)
            .await
            .wrap_err("Failed to generate to address")?;

        Ok(blocks)
    }

    /// Gets the number of transactions in the mempool.
    ///
    /// # Returns
    ///
    /// - [`usize`]: The number of transactions in the mempool.
    pub async fn mempool_size(&self) -> Result<usize> {
        let mempool_info = self
            .get_mempool_info()
            .await
            .wrap_err("Failed to get mempool info")?;
        Ok(mempool_info.size)
    }

    /// Sends a specified amount of Bitcoins to the given address.
    ///
    /// # Parameters
    ///
    /// * `address` - The recipient address
    /// * `amount_sats` - The amount to send in satoshis
    ///
    /// # Returns
    ///
    /// - [`OutPoint`]: The outpoint (txid and vout) of the newly created output.
    pub async fn send_to_address(
        &self,
        address: &Address,
        amount_sats: Amount,
    ) -> Result<OutPoint> {
        let txid = self
            .client
            .send_to_address(
                address,
                amount_sats,
                None,
                None,
                None,
                Some(true),
                Some(2),
                Some(bitcoincore_rpc::json::EstimateMode::Conservative),
            )
            .await
            .wrap_err("Failed to send to address")?;

        let tx_result = self
            .get_transaction(&txid, None)
            .await
            .wrap_err("Failed to get transaction")?;
        let vout = tx_result.details[0].vout;

        Ok(OutPoint { txid, vout })
    }

    /// Retrieves the transaction output for a given outpoint.
    ///
    /// # Arguments
    ///
    /// * `outpoint` - The outpoint (txid and vout) to retrieve
    ///
    /// # Returns
    ///
    /// - [`TxOut`]: The transaction output at the specified outpoint.
    pub async fn get_txout_from_outpoint(&self, outpoint: &OutPoint) -> Result<TxOut> {
        let tx = self
            .get_raw_transaction(&outpoint.txid, None)
            .await
            .wrap_err("Failed to get transaction")?;
        let txout = tx
            .output
            .get(outpoint.vout as usize)
            .ok_or(eyre!(
                "No output at index {} for txid {}",
                outpoint.vout,
                outpoint.txid
            ))?
            .to_owned();

        Ok(txout)
    }

    /// Creates and signs a Replace-By-Fee replacement of a wallet transaction that meets or
    /// exceeds a target fee rate. The replacement is not broadcast, so the caller can persist it
    /// first.
    ///
    /// It works as follows:
    /// 1. If the transaction is already confirmed, returns Err(TransactionAlreadyInBlock)
    /// 2. If the current fee rate is already >= the requested fee rate, returns `None`
    /// 3. Otherwise, increases the fee rate by adding the node's incremental fee to the current
    ///    fee rate, then builds the replacement with `psbtbumpfee` and signs it with the wallet
    ///
    /// Note: This function currently only supports fee payer TXs.
    ///
    /// # Arguments
    /// * `txid` - The transaction ID to bump
    /// * `fee_rate` - The target fee rate to achieve
    ///
    /// # Errors
    ///
    /// * `TransactionAlreadyInBlock` - If the transaction is already confirmed
    pub async fn create_bump_fee_tx(
        &self,
        txid: Txid,
        fee_rate: FeeRateKvb,
    ) -> Result<Option<Transaction>> {
        // Check if transaction is already confirmed
        let transaction_info = self
            .get_transaction(&txid, None)
            .await
            .wrap_err("Failed to get transaction")?;
        if let Some(blockhash) = transaction_info.info.blockhash {
            return Err(BitcoinRPCError::TransactionAlreadyInBlock(blockhash));
        }

        // Calculate current fee rate
        let tx = transaction_info
            .transaction()
            .wrap_err("Failed to get transaction")?;
        let tx_weight = tx.weight().to_wu();
        let current_fee_sat = u64::try_from(
            transaction_info
                .fee
                .expect("Fee should be present")
                .to_sat()
                .abs(),
        )
        .wrap_err("Failed to convert fee to sat")?;

        let required_fee = fee_rate
            .fee_wu(Weight::from_wu(tx_weight))
            .ok_or_eyre("Fee overflow while calculating required fee for fee bump")?;

        tracing::debug!(
            "Creating bump fee tx for txid: {txid} - Current fee sat: {current_fee_sat} - required fee from current fee rate: {required_fee}, current fee rate: {fee_rate}"
        );

        // If current fee rate is already sufficient, no bump is needed
        if current_fee_sat >= required_fee.to_sat() {
            return Ok(None);
        }

        // Get node's incremental fee to determine how much to increase
        let network_info = self
            .get_network_info()
            .await
            .wrap_err("Failed to get network info")?;
        // incremental fee is in sat/kvB
        let incremental_fee = network_info.incremental_fee;

        let current_fee_sat_kvb =
            (current_fee_sat as f64 / (tx_weight as f64 / 4.0 / 1000.0)).ceil() as u64;

        // Calculate new fee rate by adding incremental fee to current fee rate, or use the target fee rate if it's higher
        let new_fee_rate = FeeRateKvb::from_sat_per_kvb(std::cmp::max(
            current_fee_sat_kvb + incremental_fee.to_sat(),
            fee_rate.to_sat_per_kvb(),
        ));

        tracing::debug!(
            "Bumping fee for txid: {txid} from {current_fee_sat_kvb} to {new_fee_rate} with incremental fee {incremental_fee} - Final fee rate: {new_fee_rate}, current chain fee rate: {fee_rate}"
        );

        let bump_fee_result = self
            .psbt_bump_fee(
                &txid,
                Some(&bitcoincore_rpc::json::BumpFeeOptions {
                    fee_rate: Some(bitcoincore_rpc::json::FeeRate::per_kvbyte(
                        Amount::from_sat(new_fee_rate.to_sat_per_kvb()),
                    )),
                    replaceable: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .wrap_err_with(|| {
                format!("Failed to create fee bump PSBT for {txid} at {new_fee_rate}")
            })?;

        let psbt = bump_fee_result
            .psbt
            .ok_or_eyre("psbtbumpfee returned no PSBT")?;
        let signed = self
            .wallet_process_psbt(&psbt, Some(true), None, None)
            .await
            .wrap_err("Failed to sign the fee bump PSBT with the wallet")?;
        if !signed.complete {
            return Err(eyre!("Wallet could not fully sign the fee bump of {txid}").into());
        }
        let bumped_tx = Psbt::from_str(&signed.psbt)
            .wrap_err("Failed to decode the signed fee bump PSBT")?
            .extract_tx_unchecked_fee_rate();

        Ok(Some(bumped_tx))
    }

    /// Retrieves the block for a given height.
    ///
    /// # Arguments
    ///
    /// * `height` - The target block height.
    ///
    /// # Returns
    ///
    /// - [`bitcoin::Block`]: The block at the specified height.
    pub async fn get_block_by_height(&self, height: u64) -> Result<bitcoin::Block> {
        let hash = self
            .get_block_info_by_height(height)
            .await
            .wrap_err("Failed to get block info by height")?
            .0;

        Ok(self
            .get_block(&hash)
            .await
            .wrap_err("Failed to get block by height")?)
    }

    /// Gets the current recommended fee rate in sat/kvB from Mempool Space and Bitcoin Core and selects the minimum.
    /// For Regtest and Signet, it uses a fixed fee rate of 1000 sat/kvB.
    /// # Logic
    /// *   **Regtest:** Uses a fixed fee rate of 1000 sat/kvB for simplicity.
    /// *   **Mainnet, Testnet4 and Signet:** Fetches fee rates from both Mempool Space API and Bitcoin Core RPC and takes the minimum.
    /// *   **Hard Cap:** Applies a hard cap from configuration to prevent excessive fees.
    /// # Fallbacks
    /// *   If one source fails, it uses the other.
    /// *   If both fail, it falls back to a default of 1000 sat/kvB.
    pub async fn get_fee_rate_kvb(
        &self,
        network: Network,
        mempool_fee_rate_multiplier: u64,
        mempool_fee_rate_offset_sat_kvb: u64,
        fee_rate_hard_cap: u64,
    ) -> Result<FeeRateKvb> {
        let fee_sat_kvb = self
            .get_fee_rate_sat_per_kvb(
                network,
                mempool_fee_rate_multiplier,
                mempool_fee_rate_offset_sat_kvb,
                fee_rate_hard_cap,
            )
            .await?;

        Ok(FeeRateKvb::from_sat_per_kvb(fee_sat_kvb))
    }

    /// Gets Bitcoin Core's own next-block fee rate estimate, per kvB.
    pub async fn estimate_core_fee_rate_per_kvb(&self) -> Result<Amount> {
        let estimate = timeout(Duration::from_secs(30), self.estimate_smart_fee(1, None))
            .await
            .map_err(|_| eyre!("RPC estimate_smart_fee timed out after 30 seconds"))?
            .wrap_err("Failed to estimate smart fee using Bitcoin Core RPC")?;
        Ok(estimate
            .fee_rate
            .ok_or_eyre("Failed to extract fee rate from Bitcoin Core RPC response")?)
    }

    async fn get_fee_rate_sat_per_kvb(
        &self,
        network: Network,
        mempool_fee_rate_multiplier: u64,
        mempool_fee_rate_offset_sat_kvb: u64,
        fee_rate_hard_cap: u64,
    ) -> Result<u64> {
        match network {
            // Regtest use a fixed, low fee rate.
            Network::Regtest => {
                tracing::debug!("Using fixed fee rate of 1000 sat/kvB for {network} network");
                Ok(1000)
            }

            // Mainnet and Testnet4 fetch fees from Mempool Space and Bitcoin Core RPC.
            Network::Bitcoin | Network::Testnet4 | Network::Signet => {
                tracing::debug!("Fetching fee rate for {network} network...");

                // Fetch fees from both mempool.space and Bitcoin Core RPC
                let mempool_fee = match &self.mempool {
                    Some(mempool) => mempool.fee_rate_sat_kvb().await,
                    None => Err(eyre!("No mempool API is configured").into()),
                };

                let mempool_min_fee =
                    match timeout(Duration::from_secs(5), self.get_mempool_info()).await {
                        Ok(Ok(info)) => Some(info.mempool_min_fee),
                        Ok(Err(e)) => {
                            tracing::debug!(
                            "Failed to read Bitcoin Core mempoolminfee for fee validation: {e:#}"
                        );
                            None
                        }
                        Err(_) => {
                            tracing::debug!(
                                "Timed out reading Bitcoin Core mempoolminfee for fee validation"
                            );
                            None
                        }
                    };

                let mempool_fee = match (mempool_fee, mempool_min_fee) {
                    (Ok(mempool_amt), Some(min_fee)) if mempool_amt < min_fee => Err(eyre!(
                        "Mempool API fee rate {} sat/kvB is below Bitcoin Core mempool minimum fee {} sat/kvB",
                        mempool_amt.to_sat(),
                        min_fee.to_sat()
                    )
                    .into()),
                    (mempool_fee, _) => mempool_fee,
                };

                let rpc_fee = self.estimate_core_fee_rate_per_kvb().await;

                // Use the minimum of both fee sources, with fallback logic, carefully avoiding overflow
                let selected_fee_amount = match (mempool_fee, rpc_fee) {
                    (Ok(mempool_amt), Ok(rpc_amt)) => {
                        // Use checked arithmetic to avoid overflow
                        let multiplier = mempool_fee_rate_multiplier;
                        let offset = mempool_fee_rate_offset_sat_kvb;
                        let rpc_amt_sat = rpc_amt.to_sat();

                        let threshold_sat = multiplier
                            .checked_mul(rpc_amt_sat)
                            .and_then(|v| v.checked_add(offset))
                            .ok_or_else(|| {
                                eyre!("Overflow when calculating threshold_sat in fee selection ({multiplier} * {rpc_amt_sat} + {offset})")
                            })?;

                        let threshold = Amount::from_sat(threshold_sat);

                        if mempool_amt <= threshold {
                            tracing::debug!(
                                "Selected mempool.space fee rate: {} sat/kvB (mempool: {}, rpc: {}, threshold: {})",
                                mempool_amt.to_sat(),
                                mempool_amt.to_sat(),
                                rpc_amt.to_sat(),
                                threshold
                            );
                            mempool_amt
                        } else {
                            tracing::debug!(
                                "Selected Bitcoin Core RPC fee rate: {} sat/kvB (mempool: {}, rpc: {}, threshold: {})",
                                rpc_amt.to_sat(),
                                mempool_amt.to_sat(),
                                rpc_amt.to_sat(),
                                threshold
                            );
                            rpc_amt
                        }
                    }
                    (Ok(mempool_amt), Err(rpc_err)) => {
                        if network == Network::Bitcoin {
                            tracing::info!(
                                "RPC fee estimation failed, using mempool.space: {:#}",
                                rpc_err
                            );
                        } else {
                            // rpc fee estimation fails constantly in testnet4
                            tracing::debug!(
                                "RPC fee estimation failed, using mempool.space: {:#}",
                                rpc_err
                            );
                        }
                        mempool_amt
                    }
                    (Err(mempool_err), Ok(rpc_amt)) => {
                        // A wrong-network host fails every call until it is reconfigured, so it
                        // stays visible; a transient fetch failure does not.
                        if self
                            .mempool
                            .as_ref()
                            .is_some_and(MempoolApi::network_mismatched)
                        {
                            tracing::warn!(
                                "Mempool API host serves another network, so fee rates come from \
                                 Bitcoin Core until MEMPOOL_API_HOST is fixed"
                            );
                        } else {
                            tracing::debug!(
                                "Mempool.space fee fetch failed, using Bitcoin Core RPC: {:#}",
                                mempool_err
                            );
                        }
                        rpc_amt
                    }
                    (Err(mempool_err), Err(rpc_err)) => {
                        let fallback =
                            Amount::from_sat(1000).max(mempool_min_fee.unwrap_or(Amount::ZERO));
                        tracing::warn!(
                            "Both fee sources failed (mempool: {:#}, rpc: {:#}), using fallback of {} sat/kvB",
                            mempool_err,
                            rpc_err,
                            fallback.to_sat()
                        );
                        fallback
                    }
                };

                let mut fee_sat_kvb = selected_fee_amount.to_sat();

                // Apply hard cap from config
                let hard_cap_sat_kvb = fee_rate_hard_cap * 1000;
                if fee_sat_kvb > hard_cap_sat_kvb {
                    if mempool_min_fee.is_some_and(|min_fee| min_fee.to_sat() > hard_cap_sat_kvb) {
                        tracing::warn!(
                            "Bitcoin Core mempoolminfee exceeds fee rate hard cap {} sat/kvB; clamping to hard cap",
                            hard_cap_sat_kvb
                        );
                    } else {
                        tracing::debug!(
                            "Fee rate {} sat/kvB exceeds hard cap {} sat/kvB, using hard cap",
                            fee_sat_kvb,
                            hard_cap_sat_kvb
                        );
                    }
                    fee_sat_kvb = hard_cap_sat_kvb;
                }

                tracing::debug!("Final fee rate: {} sat/kvB", fee_sat_kvb);
                Ok(fee_sat_kvb)
            }

            // All other network types are unsupported.
            _ => Err(eyre!(
                "Fee rate estimation is not supported for network: {:?}",
                network
            )
            .into()),
        }
    }
}

/// Whether Bitcoin Core rejected a resubmitted transaction as an insufficient-fee replacement.
fn is_rejecting_replacement_error(s: &str) -> bool {
    s.contains("insufficient fee, rejecting replacement")
}

/// Whether Bitcoin Core already has or confirmed this exact transaction.
///
/// Takes a string because `submitpackage` reports per-transaction reject reasons as plain text.
pub fn is_already_known_error(s: &str) -> bool {
    s.contains("already in the mempool")
        || s.contains("txn-already-in-mempool")
        // `sendrawtransaction` wording; Core v25 renamed it from "already in block chain".
        || s.contains("already in utxo set")
        // `submitpackage` reports the same confirmed-already case as a raw reject reason.
        || s.contains("txn-already-known")
}

/// Whether a CPFP package submission can be ignored by tx-sender control flow.
pub fn is_expected_cpfp_resubmit_error(s: &str) -> bool {
    is_rejecting_replacement_error(s) || is_already_known_error(s)
}

/// Whether Core holds every transaction in `result`: accepted now, already in the mempool, or
/// rejected only because it is already there.
pub fn package_is_held_by_core(result: &PackageSubmissionResult) -> bool {
    !result.tx_results.is_empty()
        && result.tx_results.values().all(|tx_result| match tx_result {
            PackageTransactionResult::Failure { error, .. } => is_already_known_error(error),
            _ => true,
        })
}

/// Records the RPC method `cmd` in an error response of Bitcoin Core, for [`rpc_error_method`].
///
/// Bitcoin Core sets only `code` and `message` in its error responses, so the method goes in the
/// unused `data` field, as `{"method": cmd}`. A `data` set by the server is kept.
fn record_rpc_method(cmd: &str, error: bitcoincore_rpc::Error) -> bitcoincore_rpc::Error {
    match error {
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(mut rpc_error))
            if rpc_error.data.is_none() =>
        {
            rpc_error.data =
                serde_json::value::to_raw_value(&serde_json::json!({ "method": cmd })).ok();
            bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(rpc_error))
        }
        error => error,
    }
}

/// Returns the RPC method of an error response that [`ExtendedBitcoinRpc`] returned.
pub fn rpc_error_method(rpc_error: &jsonrpc_async::error::RpcError) -> Option<String> {
    let data: serde_json::Value = serde_json::from_str(rpc_error.data.as_ref()?.get()).ok()?;
    data.get("method")?.as_str().map(str::to_owned)
}

#[async_trait]
/// Implementation of RpcApi with retry logic for all calls.
impl RpcApi for ExtendedBitcoinRpc {
    async fn call<T: for<'a> serde::de::Deserialize<'a>>(
        &self,
        cmd: &str,
        args: &[serde_json::Value],
    ) -> std::result::Result<T, bitcoincore_rpc::Error> {
        tracing::trace!("Calling Bitcoin RPC command: {}", cmd);
        let strategy = self.retry_config.get_strategy();

        RetryIf::start(
            strategy,
            || async { self.client.call(cmd, args).await },
            |error: &bitcoincore_rpc::Error| is_retryable_for_command(cmd, error),
        )
        .await
        .map_err(|error| record_rpc_method(cmd, error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc_error(data: Option<&str>) -> bitcoincore_rpc::Error {
        bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(jsonrpc_async::error::RpcError {
            code: -26,
            message: "min relay fee not met".to_string(),
            data: data
                .map(|data| serde_json::value::RawValue::from_string(data.to_string()).unwrap()),
        }))
    }

    fn method(error: &bitcoincore_rpc::Error) -> Option<String> {
        match error {
            bitcoincore_rpc::Error::JsonRpc(jsonrpc_async::Error::Rpc(rpc_error)) => {
                rpc_error_method(rpc_error)
            }
            _ => None,
        }
    }

    #[test]
    fn rpc_error_records_its_method() {
        let error = record_rpc_method("sendrawtransaction", rpc_error(None));
        assert_eq!(method(&error).as_deref(), Some("sendrawtransaction"));

        let error = record_rpc_method("sendrawtransaction", rpc_error(Some(r#""server data""#)));
        assert_eq!(method(&error), None);
    }
}
