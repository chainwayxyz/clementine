use crate::config::TxSenderConfig;
use crate::TxSender;
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_primitives::FeeRateKvb;
use std::time::Duration;

#[derive(Debug)]
pub struct TxSenderTaskInternal {
    pub current_tip_height: u32,
    pub last_processed_tip_height: u32,
    pub inner: TxSender,
}

impl TxSenderTaskInternal {
    pub fn new(inner: TxSender) -> Self {
        Self {
            current_tip_height: 0,
            last_processed_tip_height: 0,
            inner,
        }
    }

    /// Runs one pass: syncs confirmations, sends and bumps the queued transactions, then sweeps.
    ///
    /// A transaction that fails to send does not stop the pass. The pass returns one error at
    /// its end that lists the failed transactions, grouped by the kind of their error.
    #[tracing::instrument(skip(self), name = "tx_sender_task")]
    pub async fn run_once(&mut self) -> Result<bool, BridgeError> {
        // Get current tip height from Bitcoin RPC, then sync confirmations/spent tracking.
        self.current_tip_height = self
            .inner
            .rpc
            .get_current_chain_height()
            .await
            .map_err(|e| BridgeError::Eyre(eyre::eyre!(e)))?;

        let (txindex_synced, txospenderindex_synced) = self
            .inner
            .rpc
            .required_indexes_synced()
            .await
            .map_err(|e| BridgeError::Eyre(eyre::eyre!(e)))?;

        if !txindex_synced || !txospenderindex_synced {
            // `synced=false` means the index is still doing initial catch-up or
            // has otherwise not reached usable state. Once synced, Bitcoin Core
            // keeps this flag true and RPCs wait for block notification backlog
            // when they need tip-current index data.
            tracing::warn!(
                current_tip_height = self.current_tip_height,
                txindex_synced,
                txospenderindex_synced,
                "Bitcoin Core indexes are still catching up; skipping tx-sender loop"
            );
            return Ok(false);
        }

        let mempool_info = self
            .inner
            .rpc
            .get_mempool_info()
            .await
            .map_err(|e| BridgeError::Eyre(eyre::eyre!(e)))?;

        if mempool_info.loaded != Some(true) {
            tracing::warn!(
                current_tip_height = self.current_tip_height,
                mempool_loaded = ?mempool_info.loaded,
                "Bitcoin Core mempool is still loading; skipping tx-sender loop"
            );
            return Ok(false);
        }

        tracing::debug!("TXSENDER: Getting fee rate");
        let fee_rate = self.inner.get_fee_rate().await?;
        tracing::debug!("TXSENDER: Fee rate result: {fee_rate:?}");
        let is_tip_height_increased = self.last_processed_tip_height != self.current_tip_height;

        self.inner.failures.clear();
        let result = self.run_pass(fee_rate, is_tip_height_increased).await;
        self.inner.finish_pass(result)?;
        Ok(false)
    }

    /// Syncs confirmations, sends and bumps the queued transactions, then sweeps. Records each
    /// transaction that fails in `self.inner.failures`.
    async fn run_pass(
        &mut self,
        fee_rate: FeeRateKvb,
        is_tip_height_increased: bool,
    ) -> eyre::Result<()> {
        #[cfg(feature = "citrea")]
        self.inner
            .sync_citrea_txs(fee_rate, is_tip_height_increased)
            .await?;
        // No need for db transaction as it doesn't matter if it fails midway, we resync from rpc continuously
        self.inner
            .sync_transaction_confirmations_via_rpc(None)
            .await?;

        self.inner
            .try_to_send_unconfirmed_txs(fee_rate, self.current_tip_height, is_tip_height_increased)
            .await?;
        self.last_processed_tip_height = self.current_tip_height;

        self.inner
            .db
            .update_synced_height(self.current_tip_height)
            .await?;

        // Sweeping is not urgent, so once per block is enough.
        if is_tip_height_increased {
            self.inner.sweep_released_outputs(fee_rate).await?;
        }
        Ok(())
    }
}

/// Spawns a tokio task that runs txsender indefinitely.
///
/// This is a standalone loop helper with no dependency on the `clementine-core` task framework.
/// Callers that own the txsender schema should run migrations before spawning it.
pub fn spawn_txsender_loop(config: TxSenderConfig) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let poll_delay = Duration::from_millis(config.poll_delay_ms);
        #[cfg(feature = "json-rpc")]
        let mut jsonrpc_handle: Option<crate::jsonrpc::server::TxSenderJsonRpcServer> = None;

        loop {
            let init_res: Result<TxSender, BridgeError> = async {
                let tx_sender = TxSender::new(config.clone()).await?;

                #[cfg(feature = "json-rpc")]
                if let Some(rpc_cfg) = config.jsonrpc.clone() {
                    // If we previously had a server, stop it before re-binding.
                    if let Some(old) = jsonrpc_handle.take() {
                        let handle = old.stop();
                        let _ = handle.stop();
                    }

                    let bind: std::net::IpAddr = rpc_cfg.bind.parse().map_err(|e| {
                        BridgeError::ConfigError(format!("Invalid TX_SENDER_JSONRPC_BIND: {e}"))
                    })?;
                    let addr = std::net::SocketAddr::new(bind, rpc_cfg.port);

                    let server = crate::jsonrpc::server::start_jsonrpc_server(
                        tx_sender.client(),
                        tx_sender.tracker(),
                        addr,
                    )
                    .await?;
                    jsonrpc_handle = Some(server);
                }

                Ok(tx_sender)
            }
            .await;

            let tx_sender = match init_res {
                Ok(x) => x,
                Err(e) => {
                    tracing::error!("txsender init failed (will retry): {e:?}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };

            let mut internal = TxSenderTaskInternal::new(tx_sender);
            loop {
                if let Err(e) = internal.run_once().await {
                    tracing::error!("txsender loop iteration failed: {e:?}");
                }
                tokio::time::sleep(poll_delay).await;
            }
        }
    })
}
