//! # Clementine Transaction Sender
//!
//! This crate handles the creation, signing, and broadcasting of Bitcoin transactions,
//! supporting various fee-bumping strategies like CPFP and RBF.

#[cfg(feature = "citrea")]
pub mod citrea;
pub mod client;
pub mod config;
mod confirmations;
pub mod cpfp;
pub mod db;
mod failures;
#[cfg(feature = "json-rpc")]
pub mod jsonrpc;
pub mod nonstandard;
pub mod rbf;
#[cfg(test)]
mod replacement_cycling_tests;
mod rpc_errors;
mod signer;
mod sweep;
pub mod task;
#[cfg(test)]
pub mod test_utils;
mod tracking;

pub use clementine_errors::SendTxError;
pub use client::TxSenderClient;
pub use tracking::TxSenderTracker;
pub use tx_sender_types::ActivatedWithTxid;

use bitcoin::{Amount, OutPoint, Transaction, Txid, Weight};
use bitcoincore_rpc::RpcApi;
use clementine_config::tx_sender::TxSenderLimits;
use clementine_errors::{BridgeError, ResultExt};
use clementine_primitives::FeeRateKvb;

pub type Result<T, E = SendTxError> = std::result::Result<T, E>;

pub use clementine_primitives::DEFAULT_SEQUENCE;
use db::tx_sender::TryToSendTx;
use eyre::{OptionExt, WrapErr};
use failures::SendFailures;
use signer::TxSenderSigningKey;
use tx_sender_types::{FeePayingType, TxMetadata};

/// Weight of a P2TR key-path spend input, such as a fee payer or a swept output.
const P2TR_KEY_SPEND_INPUT_WEIGHT: Weight = Weight::from_wu(230);

/// Fee rate, in percent of the previous one, that a stuck transaction is bumped to at least.
const STUCK_FEE_RATE_STEP_PERCENT: u64 = 125;

/// Represents a spendable UTXO.
#[derive(Debug, Clone)]
pub struct SpendableUtxo {
    pub outpoint: OutPoint,
    pub txout: bitcoin::TxOut,
}

/// Serialize a transaction for `fund_raw_transaction`, working around Bitcoin Core's
/// deserialization bug for 0-input segwit transactions. fund_raw_transaction RPC
/// gives deserialization error for 0-input transactions with segwit flag.
///
/// For transactions with no inputs, this uses legacy-style serialization
/// (version, inputs, outputs, locktime) without segwit markers. Core will
/// then add inputs and return a proper segwit transaction.
pub(crate) fn serialize_tx_for_fund_raw(tx: &Transaction) -> Vec<u8> {
    if tx.input.is_empty() {
        use bitcoin::consensus::Encodable;

        let mut buf = Vec::new();
        // Serialize version
        tx.version
            .consensus_encode(&mut buf)
            .expect("Failed to serialize version");
        // Serialize inputs
        tx.input
            .consensus_encode(&mut buf)
            .expect("Failed to serialize inputs");
        // Serialize outputs
        tx.output
            .consensus_encode(&mut buf)
            .expect("Failed to serialize outputs");
        // Serialize locktime
        tx.lock_time
            .consensus_encode(&mut buf)
            .expect("Failed to serialize locktime");

        buf
    } else {
        bitcoin::consensus::encode::serialize(tx)
    }
}

pub use db::{TxSenderDb, TxSenderDbTx, TxSenderTransaction};

/// Manages the process of sending Bitcoin transactions, including handling fee bumping
/// strategies like Replace-By-Fee (RBF) and Child-Pays-For-Parent (CPFP).
///
/// It interacts with a Bitcoin Core RPC endpoint (`ExtendedBitcoinRpc`) to query network state
/// (like fee rates) and submit transactions. It uses a `Database` to persist transaction
/// state, track confirmation status, and manage associated data like fee payer UTXOs.
/// The `Actor` provides signing capabilities for transactions controlled by this service.
///
#[derive(Clone)]
pub struct TxSender {
    signer: TxSenderSigningKey,
    #[cfg(feature = "citrea")]
    da_signer: TxSenderSigningKey,
    pub rpc: clementine_extended_rpc::ExtendedBitcoinRpc,
    pub db: TxSenderDb,
    client: TxSenderClient,
    pub network: bitcoin::Network,
    pub tx_sender_limits: TxSenderLimits,
    pub finality_depth: u32,
    wtxid_grind_prefix: Vec<u8>,
    /// Wallet-owned change script reused across RBF and CPFP funding flows.
    change_script_pubkey: bitcoin::ScriptBuf,
    /// Transactions that failed to send in the current pass.
    pub(crate) failures: SendFailures,
    /// Send errors of the latest send pass, which tracking reports.
    last_errors: tracking::LastSendErrors,
}

impl std::fmt::Debug for TxSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("TxSender");
        builder.field("signer", &self.signer);
        #[cfg(feature = "citrea")]
        builder.field("da_signer", &self.da_signer);
        builder
            .field("db", &self.db)
            .field("network", &self.network)
            .field("tx_sender_limits", &self.tx_sender_limits)
            .field("wtxid_grind_prefix", &self.wtxid_grind_prefix)
            .finish()
    }
}

impl TxSender {
    pub fn address(&self) -> &bitcoin::Address {
        self.signer.address()
    }

    pub fn xonly_pk(&self) -> bitcoin::XOnlyPublicKey {
        self.signer.xonly_pk()
    }

    /// Connects to the Bitcoin RPC and mempool API in `tx_sender_config` and creates a TxSender.
    pub async fn new(
        tx_sender_config: crate::config::TxSenderConfig,
    ) -> std::result::Result<Self, BridgeError> {
        let rpc = clementine_extended_rpc::ExtendedBitcoinRpc::connect(
            &tx_sender_config.bitcoin_rpc,
            tx_sender_config.finality_depth,
            None,
        )
        .await
        .map_err(|e| BridgeError::Eyre(e.into()))?
        .with_mempool(&tx_sender_config.mempool, tx_sender_config.network)
        .map_err(|e| BridgeError::Eyre(e.into()))?;
        Self::with_rpc(tx_sender_config, rpc).await
    }

    /// Creates a TxSender that sends through `rpc`, so it shares that client's connections.
    ///
    /// `rpc` is used instead of the `bitcoin_rpc` and `mempool` settings of `tx_sender_config`.
    /// Errors if `rpc` was connected with a finality depth other than the one in
    /// `tx_sender_config`.
    pub async fn with_rpc(
        tx_sender_config: crate::config::TxSenderConfig,
        rpc: clementine_extended_rpc::ExtendedBitcoinRpc,
    ) -> std::result::Result<Self, BridgeError> {
        let crate::config::TxSenderConfig {
            network,
            secret_key,
            private_da_key: _private_da_key,
            postgres,
            bitcoin_rpc: _,
            mempool: _,
            limits,
            finality_depth,
            poll_delay_ms: _,
            wtxid_grind_test_mode,
            jsonrpc: _,
        } = tx_sender_config;
        if rpc.finality_depth() != finality_depth {
            return Err(BridgeError::ConfigError(format!(
                "tx-sender finality depth {finality_depth} does not match the Bitcoin RPC client's finality depth {}",
                rpc.finality_depth()
            )));
        }

        let signer = TxSenderSigningKey::new(secret_key, network);
        #[cfg(feature = "citrea")]
        let da_signer = {
            let da_key = _private_da_key.unwrap_or(secret_key);
            TxSenderSigningKey::new(da_key, network)
        };
        // Connect to PostgreSQL before deriving a wallet address so retries during a
        // database outage do not consume a fresh address on every attempt.
        let db = TxSenderDb::connect(&postgres).await?;
        let client = TxSenderClient::new(db.clone());

        rpc.ensure_bitcoin_core_v31_or_newer().await.map_err(|e| {
            BridgeError::ConfigError(format!(
                "tx-sender requires a Bitcoin Core v31.0+ RPC node: {e}"
            ))
        })?;
        rpc.ensure_required_indexes_available().await.map_err(|e| {
            BridgeError::ConfigError(format!(
                "tx-sender requires Bitcoin Core txindex and txospenderindex: {e}"
            ))
        })?;
        let change_script_pubkey = rpc
            .get_new_wallet_address()
            .await
            .map_err(|e| BridgeError::Eyre(e.into()))?
            .script_pubkey();

        Ok(Self {
            signer,
            #[cfg(feature = "citrea")]
            da_signer,
            rpc,
            db,
            client,
            network,
            tx_sender_limits: limits,
            finality_depth: finality_depth.get(),
            wtxid_grind_prefix: crate::config::resolve_wtxid_grind_prefix(wtxid_grind_test_mode),
            change_script_pubkey,
            failures: SendFailures::default(),
            last_errors: Default::default(),
        })
    }

    /// Ends the current send pass, publishing per-tx errors to tracking and returning the pass
    /// result combined with any recorded send failures.
    pub(crate) fn finish_pass(&mut self, result: eyre::Result<()>) -> eyre::Result<()> {
        std::mem::take(&mut self.failures).finish(&self.last_errors, result)
    }

    pub async fn get_fee_rate(&self) -> Result<FeeRateKvb, BridgeError> {
        self.rpc
            .get_fee_rate_kvb(
                self.network,
                self.tx_sender_limits.mempool_fee_rate_multiplier,
                self.tx_sender_limits.mempool_fee_rate_offset_sat_kvb,
                self.tx_sender_limits.fee_rate_hard_cap,
            )
            .await
            .map_err(|e| BridgeError::Eyre(e.into()))
    }

    /// Returns the fee rate for a transaction that stayed unconfirmed at `previous_rate` for
    /// `fee_bump_after_blocks`, before the hard cap.
    ///
    /// The selected fee rate can come from the untrusted mempool API, so a stuck transaction
    /// rises to at least Bitcoin Core's own estimate and a fixed step above `previous_rate`.
    async fn stuck_fee_rate(
        &self,
        previous_rate: FeeRateKvb,
        new_fee_rate: FeeRateKvb,
    ) -> FeeRateKvb {
        let stepped_rate = previous_rate
            .to_sat_per_kvb()
            .saturating_mul(STUCK_FEE_RATE_STEP_PERCENT)
            / 100;
        // Regtest uses a fixed fee rate, and Core has no estimate there.
        let core_rate = if self.network == bitcoin::Network::Regtest {
            0
        } else {
            match self.rpc.estimate_core_fee_rate_per_kvb().await {
                Ok(rate) => rate.to_sat(),
                Err(e) => {
                    tracing::debug!("Bitcoin Core fee rate estimate failed for a stuck tx: {e:#}");
                    0
                }
            }
        };

        FeeRateKvb::from_sat_per_kvb(
            stepped_rate
                .max(core_rate)
                .max(new_fee_rate.to_sat_per_kvb()),
        )
    }

    /// Re-submits a mempool transaction so Core will re-relay it.
    ///
    /// "Already known" is success and is still forwarded to the mempool API.
    /// Any other failure is logged. Callers use this only after Core already
    /// holds the transaction, so a relay failure must not abort the poll.
    async fn rebroadcast_existing_tx(&self, txid: Txid) {
        let tx = match self.rpc.get_tx_of_txid(&txid).await {
            Ok(tx) => tx,
            Err(e) => {
                tracing::debug!(%txid, error = %e, "Failed to rebroadcast transaction");
                return;
            }
        };
        match self.rpc.send_raw_transaction(&tx).await {
            Ok(_) => {}
            Err(e) if rpc_errors::is_already_known_rpc_error(&e) => {
                self.rpc.rebroadcast_raw_transaction_to_mempool(&tx);
            }
            Err(e) => {
                tracing::debug!(%txid, error = %e, "Failed to rebroadcast transaction");
            }
        }
    }

    /// Estimates a CPFP child containing one anchor input, fee-payer inputs, and change.
    fn estimate_cpfp_child_weight(num_fee_payer_utxos: usize) -> Result<Weight> {
        // Anchor input and transaction overhead: 207 WU; P2TR change output: 172 WU.
        let child_weight = u64::try_from(num_fee_payer_utxos)
            .ok()
            .and_then(|count| P2TR_KEY_SPEND_INPUT_WEIGHT.checked_mul(count))
            .and_then(|weight| weight.checked_add(Weight::from_wu(207)))
            .and_then(|weight| weight.checked_add(Weight::from_wu(172)))
            .ok_or_eyre("CPFP child weight overflow")?;

        Ok(child_weight)
    }

    /// Calculates the child fee needed to bring a parent-child package to `fee_rate`.
    fn calculate_cpfp_child_fee(
        parent_tx_weight: Weight,
        parent_tx_fee: Amount,
        num_fee_payer_utxos: usize,
        fee_rate: FeeRateKvb,
    ) -> Result<Amount> {
        let child_vbytes = Self::estimate_cpfp_child_weight(num_fee_payer_utxos)?.to_vbytes_ceil();
        Self::calculate_cpfp_child_fee_for_vbytes(
            parent_tx_weight,
            parent_tx_fee,
            child_vbytes,
            fee_rate,
        )
    }

    /// Calculates the required fee for a child whose exact virtual size is known.
    fn calculate_cpfp_child_fee_for_vbytes(
        parent_tx_weight: Weight,
        parent_tx_fee: Amount,
        child_vbytes: u64,
        fee_rate: FeeRateKvb,
    ) -> Result<Amount> {
        let package_vbytes = parent_tx_weight
            .to_vbytes_ceil()
            .checked_add(child_vbytes)
            .ok_or_eyre("CPFP package size overflow")?;
        let package_target_fee = fee_rate
            .fee_vb(package_vbytes)
            .ok_or_eyre("CPFP package fee overflow")?;
        let child_target_fee = fee_rate
            .fee_vb(child_vbytes)
            .ok_or_eyre("CPFP child fee overflow")?;
        let package_deficit = package_target_fee
            .checked_sub(parent_tx_fee)
            .unwrap_or(Amount::ZERO);

        // Keep the child independently at the target fee rate even when the parent has
        // already paid some or all of the package target.
        if package_deficit < child_target_fee {
            tracing::debug!(
                parent_fee_sat = parent_tx_fee.to_sat(),
                package_target_fee_sat = package_target_fee.to_sat(),
                package_deficit_sat = package_deficit.to_sat(),
                child_target_fee_sat = child_target_fee.to_sat(),
                "Using conservative CPFP child fee floor"
            );
        }

        Ok(std::cmp::max(package_deficit, child_target_fee))
    }

    pub fn find_p2a_vout(&self, tx: &Transaction) -> Result<usize, BridgeError> {
        clementine_utils::address::find_cpfp_p2a_vout(tx)
    }

    /// Fetches transactions that are eligible to be sent or bumped from
    /// database based on the given fee rate and tip height. Then, places a send
    /// transaction request to the Bitcoin based on the fee strategy.
    ///
    /// For each eligible transaction (`id`):
    ///
    /// 1.  **Send/Bump Main Tx:** Calls `send_tx` to either perform RBF or CPFP on the main
    ///     transaction (`id`) using the `new_fee_rate`.
    /// 2.  **Handle Errors:** Any error of a transaction or its fee payer, from loading it to
    ///     broadcasting it, adds it to `self.failures` and does not stop the other transactions.
    ///
    /// # Arguments
    /// * `new_fee_rate` - The current target fee rate based on network conditions.
    /// * `current_tip_height` - The current blockchain height, used for time-lock checks.
    /// * `is_tip_height_increased` - True if the tip height has increased since the last time we sent unconfirmed transactions.
    #[tracing::instrument(skip_all, fields(new_fee_rate, current_tip_height))]
    async fn try_to_send_unconfirmed_txs(
        &mut self,
        new_fee_rate: FeeRateKvb,
        current_tip_height: u32,
        is_tip_height_increased: bool,
    ) -> Result<()> {
        // get_sendable_txs doesn't return non-CPFP txs that we already sent in the past
        // with >= fee rate to the current fee rate.
        // but if we have a new block height, but the tx is still not confirmed, we want to send it again anyway in case
        // some error occurred on our bitcoin rpc/our tx got evicted from mempool somehow (for ex: if a fee payer of cpfp tx was reorged,
        // cpfp tx will get evicted as v3 cpfp cannot have unconfirmed ancestors)
        // if block height is increased, we use a dummy high fee rate to get all sendable txs
        let get_sendable_txs_fee_rate = if is_tip_height_increased {
            FeeRateKvb::from_sat_per_kvb(u32::MAX as u64)
        } else {
            new_fee_rate
        };
        let txs = self
            .db
            .get_sendable_txs(None, get_sendable_txs_fee_rate, current_tip_height)
            .await
            .map_to_eyre()?;

        // bump fees of fee payer transactions that are unconfirmed
        self.bump_fees_of_unconfirmed_fee_payer_txs(
            new_fee_rate,
            current_tip_height,
            is_tip_height_increased,
        )
        .await?;

        if !txs.is_empty() {
            tracing::debug!("Trying to send {} sendable txs ", txs.len());
        }

        if std::env::var("TXSENDER_DBG_INACTIVE_TXS").is_ok() {
            self.db
                .debug_inactive_txs(get_sendable_txs_fee_rate, current_tip_height)
                .await;
        }

        for id in txs {
            tracing::debug!(
                try_to_send_id = id,
                "Processing TX in try_to_send_unconfirmed_txs with fee rate {new_fee_rate}",
            );

            let queued_tx = match self
                .db
                .get_try_to_send_tx(None, id)
                .await
                .wrap_err("Failed to get tx details")
            {
                Ok(queued_tx) => queued_tx,
                Err(error) => {
                    self.failures.add(id, None, &error);
                    continue;
                }
            };
            let tx_type = queued_tx
                .metadata
                .as_ref()
                .map(|metadata| metadata.tx_type.clone());
            if let Err(error) = self
                .send_queued_tx(
                    id,
                    queued_tx,
                    new_fee_rate,
                    current_tip_height,
                    is_tip_height_increased,
                )
                .await
            {
                self.failures.add(id, tx_type.as_deref(), &error);
            }
        }

        Ok(())
    }

    /// Sends or bumps the queued transaction `id`, unless it is already confirmed or is
    /// nonstandard.
    async fn send_queued_tx(
        &self,
        id: u32,
        queued_tx: TryToSendTx,
        new_fee_rate: FeeRateKvb,
        current_tip_height: u32,
        is_tip_height_increased: bool,
    ) -> eyre::Result<()> {
        let TryToSendTx {
            metadata: tx_metadata,
            tx,
            fee_paying_type,
            seen_at_height,
            rbf_signing_info,
        } = queued_tx;

        // Check if the transaction is already confirmed (only happens if it was confirmed after this loop started)
        if let Some(seen_at_height) = seen_at_height {
            tracing::debug!(
                try_to_send_id = id,
                "Transaction already confirmed (first seen at height {})",
                seen_at_height
            );
            return Ok(());
        }

        if matches!(
            self.network,
            bitcoin::Network::Bitcoin | bitcoin::Network::Testnet4
        ) && Self::is_bridge_tx_nonstandard(&tx)
        {
            // Keep reminding until this tx confirms or its input is spent. Bitcoin Core
            // will not relay it; the hex was logged once at insert. Do not mark the
            // row terminal. Log at INFO on a new tip (and the first poll after
            // startup), not every 30s poll.
            if is_tip_height_increased {
                tracing::info!(
                    try_to_send_id = id,
                    txid = %tx.compute_txid(),
                    tx_metadata = ?tx_metadata,
                    network = %self.network,
                    "Skipping broadcast of nonstandard transaction, needs help of a miner to be broadcast."
                );
            }
            return Ok(());
        }

        // Get effective fee rate and block height to calculate adjusted fee rate
        let (previous_effective_fee_rate, last_bump_block_height) = self
            .db
            .get_effective_fee_rate(None, id)
            .await
            .wrap_err("Failed to get effective fee rate")?;

        // Calculate adjusted fee rate considering:
        // 1. If new_fee_rate > previous_effective_fee_rate + min_bump_kvb, use max(new_fee_rate, previous_effective_fee_rate + incremental_fee_rate)
        // 2. If tx has been stuck for `fee_bump_after_blocks`, bump to at least Core's estimate and a fixed step
        let adjusted_fee_rate = self
            .calculate_target_fee_rate(
                previous_effective_fee_rate,
                new_fee_rate,
                last_bump_block_height,
                current_tip_height,
            )
            .await?;

        match fee_paying_type {
            FeePayingType::CPFP => {
                self.send_cpfp_tx(
                    id,
                    tx,
                    tx_metadata,
                    adjusted_fee_rate,
                    current_tip_height,
                    is_tip_height_increased,
                )
                .await?
            }
            FeePayingType::RBF | FeePayingType::RbfWtxidGrind => {
                self.send_rbf_tx(
                    id,
                    tx,
                    tx_metadata,
                    adjusted_fee_rate,
                    rbf_signing_info,
                    current_tip_height,
                    fee_paying_type == FeePayingType::RbfWtxidGrind,
                    is_tip_height_increased,
                )
                .await?
            }
            FeePayingType::NoFunding => self.send_no_funding_tx(id, tx, tx_metadata).await?,
        }
        Ok(())
    }
    pub fn client(&self) -> TxSenderClient {
        self.client.clone()
    }

    /// Calculates the effective fee rate for a transaction, considering previous effective fee rate
    /// and minimum incremental fee requirements.
    ///
    /// This function implements the logic for fee bumping that ensures:
    /// 1. If no previous effective fee rate exists, use the new fee rate
    /// 2. If previous effective fee rate exists, use the maximum of:
    ///    - The new fee rate
    ///    - Previous effective fee rate + minimum incremental fee rate
    /// 3. If the tx is stuck for `fee_bump_after_blocks`, also raise it to the
    ///    [`Self::stuck_fee_rate`]
    ///
    /// # Arguments
    /// * `previous_effective_fee_rate` - The previous effective fee rate (if any)
    /// * `new_fee_rate` - The target fee rate for the new attempt
    /// * `last_bump_block_height` - The block height when the last fee bump was done (if any)
    /// * `current_tip_height` - The current blockchain tip height
    ///
    /// # Returns
    /// The effective fee rate to use (in sat/kvB), capped by the hard cap from config
    pub async fn calculate_target_fee_rate(
        &self,
        previous_effective_fee_rate: Option<FeeRateKvb>,
        new_fee_rate: FeeRateKvb,
        last_bump_block_height: Option<u32>,
        current_tip_height: u32,
    ) -> Result<FeeRateKvb> {
        // Hard cap from config (in sat/vB), convert to sat/kvB
        let hard_cap = FeeRateKvb::from_sat_per_vb(self.tx_sender_limits.fee_rate_hard_cap)
            .expect("fee_rate_hard_cap should be valid");

        let Some(previous_rate) = previous_effective_fee_rate else {
            // No previous effective fee rate, use the new fee rate (capped)
            return Ok(std::cmp::min(new_fee_rate, hard_cap));
        };

        // Check if the tx has been stuck for `fee_bump_after_blocks`
        let is_stuck = match last_bump_block_height {
            Some(block_height) => {
                current_tip_height.saturating_sub(block_height)
                    >= self.tx_sender_limits.fee_bump_after_blocks
            }
            None => false,
        };

        // Get minimum fee increment rate from node for BIP125 compliance. Returned value is in BTC/kvB
        let incremental_fee_rate = self
            .rpc
            .get_network_info()
            .await
            .map_err(|e| eyre::eyre!(e))?
            .incremental_fee;
        let incremental_fee_rate_sat_per_kvb = incremental_fee_rate.to_sat();
        let incremental_fee_rate = FeeRateKvb::from_sat_per_kvb(incremental_fee_rate_sat_per_kvb);

        // Minimum bump fee rate required by BIP125
        let min_bump_feerate =
            previous_rate.to_sat_per_kvb() + incremental_fee_rate.to_sat_per_kvb();
        let effective_feerate = std::cmp::max(new_fee_rate.to_sat_per_kvb(), min_bump_feerate);

        // If new fee rate is higher than previous, only bump when effective increment clears min_bump_kvb
        if new_fee_rate.to_sat_per_kvb() > previous_rate.to_sat_per_kvb() && !is_stuck {
            // Check the increment based on the requested fee rate, not the BIP125-adjusted one
            let requested_increment = new_fee_rate
                .to_sat_per_kvb()
                .saturating_sub(previous_rate.to_sat_per_kvb());

            // if the requested increment is less than min_bump_kvb, do not bump
            if requested_increment < self.tx_sender_limits.min_bump_kvb {
                return Ok(previous_rate);
            }

            let result = FeeRateKvb::from_sat_per_kvb(effective_feerate);
            return Ok(std::cmp::min(result, hard_cap));
        }
        // If the tx is stuck for `fee_bump_after_blocks`, force a fee bump
        else if is_stuck {
            let result = std::cmp::max(
                FeeRateKvb::from_sat_per_kvb(effective_feerate),
                self.stuck_fee_rate(previous_rate, new_fee_rate).await,
            );
            let capped_result = std::cmp::min(result, hard_cap);

            tracing::debug!(
                "TX stuck for at least {} blocks, forcing fee bump from {} to {} sat/kvB (hard cap: {} sat/kvB)",
                self.tx_sender_limits.fee_bump_after_blocks,
                previous_rate.to_sat_per_kvb(),
                capped_result.to_sat_per_kvb(),
                hard_cap.to_sat_per_kvb()
            );

            return Ok(capped_result);
        }
        Ok(previous_rate)
    }

    /// Sends a transaction that is already fully funded and signed.
    ///
    /// This function is used for transactions that do not require fee bumping strategies
    /// like RBF or CPFP. The transaction is submitted directly to the Bitcoin network
    /// without any modifications.
    ///
    /// # Arguments
    /// * `try_to_send_id` - The database ID tracking this send attempt.
    /// * `tx` - The fully funded and signed transaction ready for broadcast.
    /// * `tx_metadata` - Optional metadata associated with the transaction for debugging.
    ///
    /// # Behavior
    /// Attempts to broadcast the transaction using `send_raw_transaction` RPC. A transaction that
    /// Bitcoin Core already knows counts as sent.
    ///
    /// # Returns
    /// * `Ok(())` - If the transaction was successfully broadcast.
    /// * `Err(SendTxError)` - If the broadcast failed.
    #[tracing::instrument(skip_all, fields(try_to_send_id, tx_meta=?tx_metadata))]
    pub async fn send_no_funding_tx(
        &self,
        try_to_send_id: u32,
        tx: Transaction,
        tx_metadata: Option<TxMetadata>,
    ) -> Result<()> {
        match self.rpc.send_raw_transaction(&tx).await {
            Ok(sent_txid) => {
                tracing::debug!(
                    try_to_send_id,
                    "Successfully sent no funding tx with txid {}",
                    sent_txid
                );
            }
            Err(e) => {
                if rpc_errors::is_already_known_rpc_error(&e) {
                    tracing::debug!(
                        try_to_send_id,
                        "No funding tx is already known to Bitcoin Core: {e}"
                    );
                    self.rpc.rebroadcast_raw_transaction_to_mempool(&tx);
                    return Ok(());
                }
                return Err(eyre::Report::new(e)
                    .wrap_err("Failed to broadcast no funding tx")
                    .into());
            }
        };

        Ok(())
    }
}
