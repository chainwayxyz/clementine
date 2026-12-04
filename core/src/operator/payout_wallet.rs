//! Operator payout-wallet discovery and selection.

use crate::actor::{Actor, TweakCache};
use crate::config::BridgeConfig;
use crate::database::{Database, DatabaseTransaction};
use crate::protocol::TxHandler;
use bitcoin::{Address, Amount, OutPoint, XOnlyPublicKey};
use bitcoincore_rpc::json::{ImportDescriptors, Timestamp};
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::UTXO;
use eyre::{eyre, Context};
use std::collections::HashSet;

/// Earliest relevant payout-wallet activity (2026-08-12T15:38:26Z).
const PAYOUT_WALLET_DESCRIPTOR_TIMESTAMP: u64 = 1_786_549_106;

/// Current payout-wallet liquidity grouped by operational state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PayoutWalletStatus {
    pub available_utxos: usize,
    pub reserved_utxos: usize,
    pub awaiting_confirmation_utxos: usize,
    pub non_matching_utxos: usize,
}

/// Derived payout signer and its watch-only Bitcoin Core wallet.
#[derive(Debug, Clone)]
pub struct OperatorPayoutWallet {
    signer: Actor,
    rpc: ExtendedBitcoinRpc,
    db: Database,
}

impl OperatorPayoutWallet {
    /// Derives the payout signer and creates or loads its watch-only Bitcoin Core wallet.
    pub async fn new(config: &BridgeConfig, db: Database) -> Result<Self, BridgeError> {
        let signer = Self::signer_from_config(config);
        let rpc = Self::initialize_rpc(config, &signer.address, signer.xonly_pk).await?;
        Ok(Self { signer, rpc, db })
    }

    /// The payout signer as derived from config alone, before any wallet exists.
    pub(crate) fn signer_from_config(config: &BridgeConfig) -> Actor {
        Actor::new(
            config.payout_wallet_secret_key(),
            config.protocol_paramset().network,
        )
    }

    pub fn address(&self) -> &Address {
        &self.signer.address
    }

    pub fn xonly_pk(&self) -> XOnlyPublicKey {
        self.signer.xonly_pk
    }

    pub(crate) fn signer(&self) -> &Actor {
        &self.signer
    }

    /// Returns exact-value payout liquidity and other wallet UTXO counts.
    pub(crate) async fn status(
        &self,
        bridge_amount: Amount,
    ) -> Result<PayoutWalletStatus, BridgeError> {
        let reserved: HashSet<OutPoint> = self
            .db
            .get_reserved_payout_wallet_outpoints(None)
            .await?
            .into_iter()
            .collect();
        let addresses = [self.address()];
        // Include unsafe (typically unconfirmed incoming) outputs so startup
        // status can report funds that are still awaiting confirmation.
        // Selection continues to use include_unsafe=false.
        let utxos = self
            .rpc
            .list_unspent(Some(0), None, Some(&addresses), Some(true), None)
            .await
            .wrap_err("Failed to inspect payout wallet UTXOs")?;

        let mut status = PayoutWalletStatus {
            available_utxos: 0,
            reserved_utxos: reserved.len(),
            awaiting_confirmation_utxos: 0,
            non_matching_utxos: 0,
        };
        for utxo in utxos
            .into_iter()
            .filter(|utxo| utxo.script_pub_key == self.address().script_pubkey())
        {
            if utxo.amount != bridge_amount {
                status.non_matching_utxos += 1;
            } else if utxo.confirmations == 0 || !utxo.safe {
                status.awaiting_confirmation_utxos += 1;
            } else if !reserved.contains(&OutPoint::new(utxo.txid, utxo.vout)) {
                status.available_utxos += 1;
            }
        }
        Ok(status)
    }

    /// Logs current payout liquidity and the exact funding requirement.
    pub async fn log_startup_status(&self, bridge_amount: Amount) -> Result<(), BridgeError> {
        let status = self.status(bridge_amount).await?;
        tracing::info!(
            payout_wallet_address = %self.address(),
            bridge_amount_sats = bridge_amount.to_sat(),
            available_exact_utxos = status.available_utxos,
            awaiting_confirmation_exact_utxos = status.awaiting_confirmation_utxos,
            reserved_utxos = status.reserved_utxos,
            non_matching_utxos = status.non_matching_utxos,
            "Operator payout wallet status"
        );
        if status.available_utxos + status.awaiting_confirmation_utxos + status.reserved_utxos == 0
        {
            tracing::info!(
                "You need to send exact {} sat UTXOs to {} to enable operator withdrawals from Citrea.",
                bridge_amount.to_sat(),
                self.address()
            );
        }
        Ok(())
    }

    /// Signs the payout input controlled by this wallet.
    pub fn sign_payout(&self, txhandler: &mut TxHandler) -> Result<(), BridgeError> {
        let mut tweak_cache = TweakCache::default();
        self.signer
            .sign_schnorr(txhandler, Some(&mut tweak_cache))
            .wrap_err("Failed to sign operator payout liquidity input")?;
        Ok(())
    }

    async fn initialize_rpc(
        config: &BridgeConfig,
        address: &Address,
        xonly_pk: XOnlyPublicKey,
    ) -> Result<ExtendedBitcoinRpc, BridgeError> {
        let wallet_name = format!("clementine-payout-{xonly_pk}");
        let node_url = config
            .bitcoin_rpc
            .url
            .split_once("/wallet/")
            .map_or(config.bitcoin_rpc.url.as_str(), |(base, _)| base)
            .trim_end_matches('/');
        let node_rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: node_url.to_string(),
                ..config.bitcoin_rpc.clone()
            },
            config.finality_depth,
            None,
        )
        .await
        .wrap_err("Failed to connect to Bitcoin node for payout wallet initialization")?;

        let loaded = node_rpc
            .list_wallets()
            .await
            .wrap_err("Failed to list loaded Bitcoin wallets")?;
        if !loaded.iter().any(|name| name == &wallet_name) {
            let exists = node_rpc
                .list_wallet_dir()
                .await
                .wrap_err("Failed to list Bitcoin wallet directory")?
                .iter()
                .any(|name| name == &wallet_name);
            if exists {
                let _: serde_json::Value = node_rpc
                    .call(
                        "loadwallet",
                        &[
                            wallet_name.clone().into(),
                            true.into(), // load_on_startup
                        ],
                    )
                    .await
                    .wrap_err("Failed to load payout wallet")?;
            } else {
                // bitcoincore-rpc's create_wallet omits descriptors/load_on_startup.
                let _: serde_json::Value = node_rpc
                    .call(
                        "createwallet",
                        &[
                            wallet_name.clone().into(),
                            true.into(),             // disable_private_keys (watch-only)
                            true.into(),             // blank (no keys; descriptor imported later)
                            serde_json::Value::Null, // passphrase
                            false.into(),            // avoid_reuse
                            true.into(),             // descriptors
                            true.into(),             // load_on_startup
                        ],
                    )
                    .await
                    .wrap_err("Failed to create watch-only payout wallet")?;
            }
        }

        let wallet_rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: format!("{node_url}/wallet/{wallet_name}"),
                ..config.bitcoin_rpc.clone()
            },
            config.finality_depth,
            None,
        )
        .await
        .wrap_err("Failed to connect to payout wallet RPC")?;
        Self::ensure_descriptor_imported(&wallet_rpc, address).await?;
        Ok(wallet_rpc)
    }

    async fn ensure_descriptor_imported(
        rpc: &ExtendedBitcoinRpc,
        address: &Address,
    ) -> Result<(), BridgeError> {
        let info = rpc
            .get_address_info(address)
            .await
            .wrap_err("Failed to inspect payout wallet address")?;
        if info.is_mine.unwrap_or(false) || info.is_watchonly.unwrap_or(false) {
            return Ok(());
        }

        let descriptor = rpc
            .get_descriptor_info(&format!("addr({address})"))
            .await
            .wrap_err("Failed to canonicalize payout wallet descriptor")?
            .descriptor;
        let result = rpc
            .import_descriptors(ImportDescriptors {
                descriptor,
                timestamp: Timestamp::Time(PAYOUT_WALLET_DESCRIPTOR_TIMESTAMP),
                active: Some(false),
                internal: Some(false),
                label: Some("clementine-payout-wallet".to_string()),
                ..Default::default()
            })
            .await
            .wrap_err("Failed to import payout wallet descriptor")?
            .into_iter()
            .next()
            .ok_or_else(|| eyre!("Bitcoin Core returned no payout descriptor import result"))?;
        if !result.success {
            let message = result
                .error
                .map(|error| error.message)
                .unwrap_or_else(|| "unknown descriptor import error".to_string());
            return Err(eyre!("Failed to import payout wallet descriptor: {message}").into());
        }
        Ok(())
    }

    /// Selects a confirmed, unreserved UTXO worth exactly `bridge_amount`.
    pub async fn select_utxo(
        &self,
        dbtx: DatabaseTransaction<'_>,
        bridge_amount: Amount,
    ) -> Result<UTXO, BridgeError> {
        let reserved: HashSet<OutPoint> = self
            .db
            .get_reserved_payout_wallet_outpoints(Some(dbtx))
            .await?
            .into_iter()
            .collect();
        let addresses = [self.address()];
        let mut available = self
            .rpc
            .list_unspent(Some(1), None, Some(&addresses), Some(false), None)
            .await
            .wrap_err("Failed to list payout wallet UTXOs")?
            .into_iter()
            .filter(|entry| {
                entry.safe
                    && entry.amount == bridge_amount
                    && entry.script_pub_key == self.address().script_pubkey()
                    && !reserved.contains(&OutPoint::new(entry.txid, entry.vout))
            })
            .map(|entry| UTXO {
                outpoint: OutPoint::new(entry.txid, entry.vout),
                txout: bitcoin::TxOut {
                    value: entry.amount,
                    script_pubkey: entry.script_pub_key,
                },
            })
            .collect::<Vec<_>>();
        available.sort_by_key(|utxo| utxo.outpoint);
        available.into_iter().next().ok_or_else(|| {
            eyre!(
                "No confirmed payout-wallet UTXO worth exactly {} at {}",
                bridge_amount,
                self.address()
            )
            .into()
        })
    }
}
