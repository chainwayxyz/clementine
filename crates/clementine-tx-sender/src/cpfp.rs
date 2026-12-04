//! # Child Pays For Parent (CPFP) Support For Transaction Sender
//!
//! This module implements the Child Pays For Parent (CPFP) strategy for sending
//! Bitcoin transactions with transaction sender.
//!
//! ## Child Transaction Details
//!
//! A child transaction is created to pay for the fees of a parent transaction.
//! They must be submitted together as a package for Bitcoin nodes to accept
//! them.
//!
//! ### Fee Payer Transactions/UTXOs
//!
//! Child transaction needs to spend an UTXO for the fees. But because of the
//! TRUC rules (https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki#specification),
//! a third transaction can't be put into the package. So, a so called "fee
//! payer" transaction must be send and confirmed before the CPFP package is
//! send.

use super::Result;
use crate::db::tx_sender::UnconfirmedFeePayer;
use crate::rpc_errors::{optional_mempool_entry, optional_wallet_transaction};
use crate::TxSender;
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{
    taproot, Amount, OutPoint, ScriptBuf, TapSighashType, Transaction, TxIn, TxOut, Txid, Weight,
    Witness,
};
use bitcoincore_rpc::json::{
    FundRawTransactionOptions, GetMempoolEntryResult, GetTxSpendingPrevoutOptions,
};
use bitcoincore_rpc::{PackageTransactionResult, RpcApi};
use clementine_errors::{BitcoinRPCError, BridgeError, ResultExt as _, SendTxError};
use clementine_extended_rpc::is_already_known_error;
use clementine_primitives::FeeRateKvb;
use clementine_primitives::{MIN_TAPROOT_AMOUNT, V3};
use eyre::{eyre, Context};
use std::collections::{HashMap, HashSet};
use std::env;
use tx_sender_types::TxMetadata;

const CPFP_FEE_PAYER_FEE_BUFFER_MULTIPLIER: f64 = 2.0;

/// The parent's mempool child that our child must replace, with its descendants.
struct CurrentCpfpChild {
    txid: Txid,
    /// Fee rate of the cluster chunk that Core mines the parent in.
    parent_chunk_fee_rate: FeeRateKvb,
    /// Modified fees of the child and its descendants, which a replacement evicts.
    descendant_fee: Amount,
    /// Virtual size of the child and its descendants.
    descendant_vsize: u64,
}

/// Foreign mempool transactions that spend an input of a CPFP parent, with their descendants.
struct ConflictingTxs {
    modified_fee: Amount,
    /// Highest fee rate among the cluster chunks that Core mines the conflicts in.
    max_chunk_fee_rate: FeeRateKvb,
    /// True if any foreign conflict spends a key-path `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`
    /// input (such as a user's `WithdrawalUtxo` in `Payout` or `OptimisticPayout`).
    spends_single_plus_anyonecanpay_key_path: bool,
}

impl TxSender {
    fn anchor_prevout(anchor_sat: Amount) -> TxOut {
        TxOut {
            value: anchor_sat,
            script_pubkey: clementine_utils::address::p2a_anchor_script(),
        }
    }

    fn build_and_sign_child_tx(
        &self,
        p2a_anchor: OutPoint,
        anchor_sat: Amount,
        fee_payer_utxos: Vec<crate::SpendableUtxo>,
        change_script_pubkey: ScriptBuf,
        required_fee: Amount,
    ) -> Result<Transaction> {
        let total_in: Amount = fee_payer_utxos
            .iter()
            .map(|u| u.txout.value)
            .sum::<Amount>()
            + anchor_sat;

        let change_amount = total_in
            .checked_sub(required_fee)
            .ok_or_else(|| SendTxError::Other(eyre!("required_fee > total_in")))?;

        let mut inputs: Vec<TxIn> = Vec::with_capacity(1 + fee_payer_utxos.len());
        inputs.push(TxIn {
            previous_output: p2a_anchor,
            script_sig: ScriptBuf::new(),
            sequence: crate::DEFAULT_SEQUENCE,
            witness: Witness::new(),
        });

        for utxo in &fee_payer_utxos {
            inputs.push(TxIn {
                previous_output: utxo.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: crate::DEFAULT_SEQUENCE,
                witness: Witness::new(),
            });
        }

        let mut child_tx = Transaction {
            version: V3,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: vec![TxOut {
                value: change_amount,
                script_pubkey: change_script_pubkey,
            }],
        };

        // Prevouts must match the tx input order (anchor first).
        let mut prevouts: Vec<TxOut> = Vec::with_capacity(child_tx.input.len());
        prevouts.push(Self::anchor_prevout(anchor_sat));
        prevouts.extend(fee_payer_utxos.into_iter().map(|u| u.txout));

        // The anchor input needs no signature, and fee payers are key-only outputs.
        let fee_payer_inputs = (1..child_tx.input.len()).map(|input_index| (input_index, None));
        self.signer
            .sign_key_path_inputs(&mut child_tx, &prevouts, fee_payer_inputs)
            .map_err(|e| SendTxError::Other(e.into()))?;

        Ok(child_tx)
    }

    fn calculate_fee_payer_total_amount(required_fee: Amount) -> Option<Amount> {
        let buffered_fee_sat =
            (required_fee.to_sat() as f64 * CPFP_FEE_PAYER_FEE_BUFFER_MULTIPLIER).ceil();
        if !buffered_fee_sat.is_finite()
            || buffered_fee_sat < 0.0
            || buffered_fee_sat > u64::MAX as f64
        {
            return None;
        }

        Amount::from_sat(buffered_fee_sat as u64).checked_add(MIN_TAPROOT_AMOUNT)
    }

    /// Creates and broadcasts a new "fee payer" UTXO to be used for CPFP
    /// transactions.
    ///
    /// This function is called when a CPFP attempt fails due to insufficient funds
    /// in the existing confirmed fee payer UTXOs associated with a transaction (`bumped_id`).
    /// It calculates the required fee based on the parent transaction (`tx`) and the current
    /// `fee_rate`, adding a buffer (2x required fee + dust limit) to handle potential fee spikes.
    /// It then has the wallet fund and sign a transaction that pays the `TxSender`'s own signer
    /// address (`fund_and_sign_with_wallet`), saves the resulting UTXO information (`outpoint`,
    /// `amount`) to the database, linking it to the `bumped_id`, and then broadcasts it.
    ///
    /// # Arguments
    /// * `bumped_id` - The database ID of the parent transaction requiring the fee bump.
    /// * `tx` - The parent transaction itself.
    /// * `fee_rate` - The target fee rate for the CPFP package.
    /// * `total_fee_payer_amount` - The sum of amounts in currently available confirmed fee payer UTXOs.
    /// * `fee_payer_utxos_len` - The number of currently available confirmed fee payer UTXOs.
    /// * `minimum_child_fee` - An absolute replacement-policy fee floor, when replacing a child.
    async fn create_fee_payer_utxo(
        &self,
        bumped_id: u32,
        tx: &Transaction,
        fee_rate: FeeRateKvb,
        total_fee_payer_amount: Amount,
        fee_payer_utxos_len: usize,
        minimum_child_fee: Option<Amount>,
    ) -> Result<()> {
        tracing::debug!(
            "Creating fee payer UTXO for txid {} with bump id {}",
            &tx.compute_txid().to_string(),
            bumped_id
        );
        let parent_fee = self.get_tx_fee(tx).await?;
        let required_fee = std::cmp::max(
            Self::calculate_cpfp_child_fee(
                tx.weight(),
                parent_fee,
                fee_payer_utxos_len + 1,
                fee_rate,
            )?,
            minimum_child_fee.unwrap_or(Amount::ZERO),
        );

        // Aggressively buffer the required fee to account for sudden spikes.
        // We won't actually use the buffered fees, but the fee payer utxo will hold that much amount so that while fee payer utxo gets mined
        // if fees increase the utxo should still be sufficient to fund the tx with high probability
        // leftover fees will get sent back to wallet with a change output in fn create_child_tx
        let new_total_fee_needed = Self::calculate_fee_payer_total_amount(required_fee);
        if new_total_fee_needed.is_none() {
            return Err(eyre!("Total fee needed is too large, required fee: {}, total fee payer amount: {}, fee rate: {}", required_fee, total_fee_payer_amount, fee_rate).into());
        }
        let new_fee_payer_amount =
            new_total_fee_needed.and_then(|fee| fee.checked_sub(total_fee_payer_amount));

        let new_fee_payer_amount = match new_fee_payer_amount {
            Some(fee) => fee,
            // if underflow, no new fee payer utxo is needed, log it anyway in case its a bug
            None => {
                tracing::debug!("create_fee_payer_utxo was called but no new fee payer utxo is needed for tx: {:?}, required fee: {}, total fee payer amount: {}, current fee rate: {}", tx, required_fee, total_fee_payer_amount, fee_rate);
                return Ok(());
            }
        };

        tracing::debug!(
            "Creating fee payer UTXO with amount {} ({} sat/kvB)",
            new_fee_payer_amount,
            fee_rate
        );

        let fee_payer_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: new_fee_payer_amount,
                script_pubkey: self.signer.address().script_pubkey(),
            }],
        };

        let signed_fee_payer_tx = self
            .fund_and_sign_with_wallet(&fee_payer_tx, fee_rate)
            .await
            .wrap_err("Failed to fund cpfp fee payer tx")?;

        self.save_and_broadcast_fee_payer(
            bumped_id,
            &signed_fee_payer_tx,
            new_fee_payer_amount,
            None,
        )
        .await
    }

    /// Saves `tx` as a fee payer of `bumped_id`, then broadcasts it.
    ///
    /// The row is saved first, because a broadcast `tx` without a row would stay untracked. A row
    /// whose `tx` never reaches the mempool is harmless: a replacement's family stays tracked
    /// through the transaction it would replace, and a new fee payer's family is marked evicted
    /// by the next [`Self::bump_fees_of_unconfirmed_fee_payer_txs`] pass. If the same `tx` is
    /// built again, saving it reuses that row.
    async fn save_and_broadcast_fee_payer(
        &self,
        bumped_id: u32,
        tx: &Transaction,
        amount: Amount,
        replacement_of_id: Option<u32>,
    ) -> Result<()> {
        let txid = tx.compute_txid();
        let signer_script = self.signer.address().script_pubkey();
        let vout = tx
            .output
            .iter()
            .position(|o| o.value == amount && o.script_pubkey == signer_script)
            .ok_or_else(|| eyre!("Fee payer tx {txid} has no output of {amount} to the signer"))?;

        self.db
            .save_fee_payer_tx(
                None,
                bumped_id,
                txid,
                vout as u32,
                amount,
                replacement_of_id,
            )
            .await
            .map_to_eyre()?;
        self.rpc
            .send_raw_transaction(tx)
            .await
            .wrap_err_with(|| format!("Failed to send fee payer tx {txid}"))?;
        Ok(())
    }

    /// Adds wallet inputs and a change output to `tx` at `fee_rate`, then signs it with the wallet.
    ///
    /// The change output goes after the outputs of `tx`, so their indices stay the same.
    pub(crate) async fn fund_and_sign_with_wallet(
        &self,
        tx: &Transaction,
        fee_rate: FeeRateKvb,
    ) -> eyre::Result<Transaction> {
        let funded_tx = self
            .rpc
            .fund_raw_transaction(
                &crate::serialize_tx_for_fund_raw(tx),
                Some(&FundRawTransactionOptions {
                    add_inputs: Some(true),
                    // Always avoid unsafe wallet UTXOs while funding.
                    include_unsafe: Some(false),
                    change_address: None,
                    change_position: Some(tx.output.len() as u32),
                    change_type: None,
                    include_watching: None,
                    lock_unspents: None,
                    fee_rate: Some(Amount::from_sat(fee_rate.to_sat_per_kvb())),
                    subtract_fee_from_outputs: None,
                    replaceable: Some(true),
                    conf_target: None,
                    estimate_mode: None,
                }),
                None,
            )
            .await
            .wrap_err("Failed to fund transaction with the wallet")?
            .hex;
        self.rpc
            .sign_raw_transaction_with_wallet(&funded_tx, None, None)
            .await
            .wrap_err("Failed to sign funded transaction with the wallet")?
            .transaction()
            .wrap_err("Failed to decode transaction signed by the wallet")
    }

    /// Creates a Child-Pays-For-Parent (CPFP) child transaction.
    ///
    /// This transaction spends:
    /// 1.  The designated "P2A anchor" output of the parent transaction (`p2a_anchor`).
    /// 2.  One or more confirmed "fee payer" UTXOs (`fee_payer_utxos`) controlled by the `signer`.
    ///
    /// The remaining value after paying `required_fee` is sent to the CPFP change script.
    ///
    /// # Signing
    /// We sign all fee payer UTXOs. The input spending the P2A anchor needs no signature.
    ///
    /// # Returns
    /// The constructed and signed child transaction.
    fn create_child_tx(
        &self,
        p2a_anchor: OutPoint,
        anchor_sat: Amount,
        fee_payer_utxos: Vec<crate::SpendableUtxo>,
        required_fee: Amount,
    ) -> Result<Transaction> {
        let change_script_pubkey = self.change_script_pubkey.clone();

        let total_fee_payer_amount = fee_payer_utxos
            .iter()
            .map(|utxo| utxo.txout.value)
            .sum::<Amount>()
            + anchor_sat;

        if change_script_pubkey.minimal_non_dust() + required_fee > total_fee_payer_amount {
            return Err(SendTxError::InsufficientFeePayerAmount);
        }

        self.build_and_sign_child_tx(
            p2a_anchor,
            anchor_sat,
            fee_payer_utxos,
            change_script_pubkey,
            required_fee,
        )
    }

    /// Creates a transaction package for CPFP submission.
    ///
    /// Finds the P2A anchor output in the parent transaction (`tx`), then constructs
    /// the child transaction using `create_child_tx`.
    ///
    /// # Returns
    ///
    /// - [`Vec<Transaction>`]: Parent transaction followed by the child
    ///   transaction ready for submission via the `submitpackage` RPC.
    async fn create_package(
        &self,
        tx: Transaction,
        fee_rate: FeeRateKvb,
        fee_payer_utxos: Vec<crate::SpendableUtxo>,
        minimum_child_fee: Option<Amount>,
    ) -> Result<Vec<Transaction>> {
        let txid = tx.compute_txid();
        let p2a_vout = self
            .find_p2a_vout(&tx)
            .map_err(|e: BridgeError| SendTxError::Other(e.into()))?;
        let anchor_sat = tx.output[p2a_vout].value;
        let parent_tx_fee = self.get_tx_fee(&tx).await?;
        let required_fee = std::cmp::max(
            Self::calculate_cpfp_child_fee(
                tx.weight(),
                parent_tx_fee,
                fee_payer_utxos.len(),
                fee_rate,
            )?,
            minimum_child_fee.unwrap_or(Amount::ZERO),
        );

        let child_tx = self.create_child_tx(
            OutPoint {
                txid,
                vout: p2a_vout as u32,
            },
            anchor_sat,
            fee_payer_utxos,
            required_fee,
        )?;

        Ok(vec![tx, child_tx])
    }

    /// Retrieves confirmed fee payer UTXOs associated with a specific send attempt.
    ///
    /// Queries the database for UTXOs linked to `try_to_send_id` that are marked as confirmed.
    /// These UTXOs are controlled by the `TxSender`'s `signer` and are intended to be
    /// spent by a CPFP child transaction.
    ///
    /// # Returns
    ///
    /// - [`Vec<crate::SpendableUtxo>`]: fee payer UTXOs that are ready to be included as inputs
    ///   in the CPFP child tx.
    /// - [`None`]: a fee payer UTXO left the confirmed UTXO set and `parent_txid` is on chain, so
    ///   this send attempt has nothing left to do.
    async fn get_confirmed_fee_payer_utxos(
        &self,
        try_to_send_id: u32,
        parent_txid: bitcoin::Txid,
    ) -> Result<Option<Vec<crate::SpendableUtxo>>> {
        let utxos = self
            .db
            .get_confirmed_fee_payer_utxos(None, try_to_send_id)
            .await
            .map_err(|e: BridgeError| SendTxError::Other(e.into()))?;

        let mut spendables = Vec::with_capacity(utxos.len());

        for (txid, vout, _db_amount) in utxos {
            let utxo = self
                .rpc
                .get_tx_out(&txid, vout, Some(false))
                .await
                .wrap_err("Failed to gettxout for fee payer utxo")?;

            let Some(utxo) = utxo else {
                // gettxout ignores the mempool, so this is gone from the confirmed UTXO set. Our
                // CPFP child is the expected spender and can only confirm with its parent, so a
                // confirmed parent explains it; anything else is unexpected.
                if self
                    .rpc
                    .is_tx_on_chain(&parent_txid)
                    .await
                    .wrap_err("Failed to check whether the CPFP parent is on chain")?
                {
                    return Ok(None);
                }

                // Otherwise it is unexpectedly gone (reorg/evicted). Do not mutate DB here.
                return Err(SendTxError::Other(eyre!(
                    "Confirmed fee payer UTXO missing from gettxout: {txid}:{vout}"
                )));
            };

            let script_pubkey = utxo
                .script_pub_key
                .script()
                .wrap_err("Failed to parse script pubkey from gettxout")?;

            spendables.push(crate::SpendableUtxo {
                outpoint: OutPoint { txid, vout },
                txout: TxOut {
                    value: utxo.value,
                    script_pubkey,
                },
            });
        }

        Ok(Some(spendables))
    }

    /// Attempts to bump the fees of unconfirmed "fee payer" UTXOs using RBF.
    ///
    /// Fee payer UTXOs are created to fund CPFP child transactions. However, these
    /// fee payer creation transactions might themselves get stuck due to low fees.
    /// This function identifies such unconfirmed fee payer transactions and
    /// attempts to RBF them using the provided `fee_rate`.
    ///
    /// This ensures the fee payer UTXOs confirm quickly, making them available to be spent
    /// by the actual CPFP child transaction. A fee payer that has been in the mempool for
    /// `fee_bump_after_blocks` is bumped to at least the [`Self::stuck_fee_rate`].
    ///
    /// If `rebroadcast` is true, a transaction that is not bumped is re-submitted to trigger
    /// Bitcoin Core and the optional mempool API relay.
    ///
    /// A fee payer that fails is added to `self.failures` and does not stop the other fee payers.
    #[tracing::instrument(skip_all, fields(fee_rate))]
    pub(crate) async fn bump_fees_of_unconfirmed_fee_payer_txs(
        &mut self,
        fee_rate: FeeRateKvb,
        current_tip_height: u32,
        rebroadcast: bool,
    ) -> Result<()> {
        let bumpable_txs = self
            .db
            .get_all_unconfirmed_fee_payer_txs(None)
            .await
            .map_err(|e: BridgeError| SendTxError::Other(e.into()))?;
        let mut not_evicted_ids = HashSet::new();
        let mut all_parent_ids = HashSet::new();
        let hard_cap = FeeRateKvb::from_sat_per_vb(self.tx_sender_limits.fee_rate_hard_cap)
            .ok_or_else(|| SendTxError::Other(eyre!("Fee-rate hard cap overflow")))?;

        for fee_payer in bumpable_txs {
            let parent_id = fee_payer.parent_id();
            all_parent_ids.insert(parent_id);

            let is_present = match self
                .bump_fee_payer(
                    &fee_payer,
                    fee_rate,
                    hard_cap,
                    current_tip_height,
                    rebroadcast,
                )
                .await
            {
                Ok(is_present) => is_present,
                Err(error) => {
                    self.failures
                        .add(fee_payer.try_to_send_id, Some("FeePayer"), &error);
                    // The state of a fee payer that failed is unknown, so its family is not evicted.
                    true
                }
            };
            if is_present {
                not_evicted_ids.insert(parent_id);
            }
        }

        // Mark families with no mempool/confirmed member as evicted. Accepted rare
        // false positive: a fee payer mined then reorged between the mempool lookup
        // and gettransaction. It is recovered by creating a new fee-payer UTXO
        // (protocol tx delayed, not permanently blocked).
        for parent_id in all_parent_ids {
            if !not_evicted_ids.contains(&parent_id) {
                self.db
                    .mark_fee_payer_utxo_as_evicted(None, parent_id)
                    .await
                    .map_err(|e: BridgeError| SendTxError::Other(e.into()))?;
            }
        }
        Ok(())
    }

    /// Bumps the fee payer tx of `fee_payer` with RBF if it is in the mempool and can be bumped.
    ///
    /// Returns whether the fee payer tx is in the mempool or in a block, so its family is not
    /// evicted.
    async fn bump_fee_payer(
        &self,
        fee_payer: &UnconfirmedFeePayer,
        fee_rate: FeeRateKvb,
        hard_cap: FeeRateKvb,
        current_tip_height: u32,
        rebroadcast: bool,
    ) -> eyre::Result<bool> {
        let UnconfirmedFeePayer {
            try_to_send_id,
            txid: fee_payer_txid,
            amount,
            ..
        } = *fee_payer;

        let Some(info) = optional_mempool_entry(&self.rpc, &fee_payer_txid)
            .await
            .wrap_err_with(|| format!("Failed to get mempool entry for {fee_payer_txid}"))?
        else {
            // If not in mempool, it was either evicted or replaced by a bumped fee payer tx.
            // get_transaction only returns if tx is wallet owned, it should not be an issue here as if it is not wallet owned,
            // for example if wallet was changed and txsender restarted, it cannot be bumped anyway
            let is_confirmed = optional_wallet_transaction(&self.rpc, &fee_payer_txid)
                .await
                .wrap_err_with(|| format!("Failed to get wallet transaction {fee_payer_txid}"))?
                .is_some_and(|tx_info| {
                    tx_info.info.blockhash.is_some() && tx_info.info.confirmations > 0
                });
            return Ok(is_confirmed);
        };

        // if it has descendants, it cannot be bumped, or if it was bumped recently, we should not bump it again
        if info.descendant_count > 1
            || std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .saturating_sub(info.time)
                < self.tx_sender_limits.cpfp_fee_payer_bump_wait_time_seconds
        {
            if rebroadcast {
                self.rebroadcast_existing_tx(fee_payer_txid).await;
            }
            return Ok(true);
        }

        let blocks_waited = u64::from(current_tip_height).saturating_sub(info.height);
        let fee_rate = if blocks_waited < u64::from(self.tx_sender_limits.fee_bump_after_blocks) {
            fee_rate
        } else {
            let current_rate = FeeRateKvb::from_sat_per_kvb(
                info.fees.base.to_sat().saturating_mul(1000) / info.vsize.max(1),
            );
            let stuck_rate =
                std::cmp::min(self.stuck_fee_rate(current_rate, fee_rate).await, hard_cap);
            if rebroadcast {
                tracing::warn!(
                    try_to_send_id,
                    "Fee payer tx {fee_payer_txid} is unconfirmed after {blocks_waited} blocks at {current_rate}, bumping it to {stuck_rate}"
                );
            }
            stuck_rate
        };
        tracing::debug!(
            "Bumping fee for fee payer tx {} for try to send id {} for fee rate {}",
            fee_payer_txid,
            try_to_send_id,
            fee_rate
        );

        let Some(bumped_tx) = (match self.rpc.create_bump_fee_tx(fee_payer_txid, fee_rate).await {
            Ok(bumped_tx) => bumped_tx,
            Err(BitcoinRPCError::TransactionAlreadyInBlock(block_hash)) => {
                tracing::debug!(
                    "Fee payer tx {} is already in block {}, skipping",
                    fee_payer_txid,
                    block_hash
                );
                return Ok(true);
            }
            Err(e) => {
                return Err(eyre::Report::new(e)
                    .wrap_err(format!("Failed to bump fee payer tx {fee_payer_txid}")))
            }
        }) else {
            tracing::trace!(
                "Fee payer tx {} has enough fee, no need to bump",
                fee_payer_txid
            );
            if rebroadcast {
                self.rebroadcast_existing_tx(fee_payer_txid).await;
            }
            return Ok(true);
        };

        self.save_and_broadcast_fee_payer(
            try_to_send_id,
            &bumped_tx,
            amount,
            Some(fee_payer.parent_id()),
        )
        .await
        .wrap_err_with(|| format!("Failed to replace fee payer tx {fee_payer_txid}"))?;
        Ok(true)
    }

    /// Returns the mempool transaction that spends the parent's P2A anchor.
    async fn anchor_spender(&self, parent: &Transaction) -> Result<Option<Txid>> {
        let anchor_vout =
            self.find_p2a_vout(parent)
                .map_err(|e: BridgeError| SendTxError::Other(e.into()))? as u32;
        let spenders = self
            .rpc
            .get_tx_spending_prevouts(
                &[OutPoint::new(parent.compute_txid(), anchor_vout)],
                Some(&GetTxSpendingPrevoutOptions {
                    mempool_only: Some(true),
                    return_spending_tx: Some(false),
                }),
            )
            .await
            .wrap_err("Failed to query the anchor spender of the CPFP parent")?;
        let spender = spenders
            .into_iter()
            .next()
            .ok_or_else(|| SendTxError::Other(eyre!("Missing anchor-spender RPC result")))?;
        Ok(spender.spending_txid)
    }

    /// Returns the parent's current mempool child with its descendants.
    ///
    /// The child can spend any parent output, not only the anchor. A TRUC parent normally has at
    /// most one unconfirmed child, so ours must replace it whichever output it spends. After a
    /// reorg, Core can leave the parent with several children and then evicts no sibling, so ours
    /// can only replace the child that spends the anchor. If none does, the first child is
    /// returned and Core rejects ours. A reorg also skips the TRUC checks, so the child can be
    /// larger than 1,000 vB and have descendants.
    async fn current_cpfp_child(&self, parent: &Transaction) -> Result<Option<CurrentCpfpChild>> {
        let parent_txid = parent.compute_txid();
        let Some(parent_entry) = optional_mempool_entry(&self.rpc, &parent_txid)
            .await
            .wrap_err_with(|| {
                format!("Failed to get mempool entry of CPFP parent {parent_txid}")
            })?
        else {
            return Ok(None);
        };
        let child_txid = match parent_entry.spent_by.as_slice() {
            [] => return Ok(None),
            [child_txid] => *child_txid,
            [first_child, ..] => self.anchor_spender(parent).await?.unwrap_or(*first_child),
        };
        let Some(entry) = optional_mempool_entry(&self.rpc, &child_txid)
            .await
            .wrap_err_with(|| format!("Failed to query current CPFP child {child_txid}"))?
        else {
            return Ok(None);
        };

        Ok(Some(CurrentCpfpChild {
            txid: child_txid,
            parent_chunk_fee_rate: Self::chunk_fee_rate(&parent_entry, parent_txid)?,
            descendant_fee: entry.fees.descendant,
            descendant_vsize: entry.descendant_size,
        }))
    }

    /// Returns the fee rate of the cluster chunk that Core mines a mempool transaction in.
    fn chunk_fee_rate(entry: &GetMempoolEntryResult, txid: Txid) -> Result<FeeRateKvb> {
        entry
            .fees
            .chunk
            .zip(entry.chunk_weight)
            .and_then(|(fee, weight)| fee.to_sat().checked_mul(4_000)?.checked_div(weight))
            .map(FeeRateKvb::from_sat_per_kvb)
            .ok_or_else(|| SendTxError::Other(eyre!("Missing or invalid mempool chunk of {txid}")))
    }

    /// Calculates Core's fee requirement for replacing a CPFP child and its descendants.
    ///
    /// Covers the evicted transactions' fees plus Core's incremental relay fee. If the
    /// replacement child is larger than the evicted transactions, also adds the parent chunk's
    /// fee rate for the extra vbytes so surviving low-fee ancestors crowded out in the feerate
    /// diagram cannot cause Core to reject the replacement.
    fn minimum_cpfp_replacement_fee(
        old_modified_fee: Amount,
        evicted_vsize: u64,
        parent_chunk_fee_rate: FeeRateKvb,
        replacement_weight: Weight,
        incremental_fee_rate: FeeRateKvb,
    ) -> Result<Amount> {
        let incremental_fee = incremental_fee_rate
            .fee_wu(replacement_weight)
            .ok_or_else(|| SendTxError::Other(eyre!("CPFP replacement fee overflow")))?;
        let crowded_out_vbytes = replacement_weight
            .to_vbytes_ceil()
            .saturating_sub(evicted_vsize);
        let crowded_out_fee = parent_chunk_fee_rate
            .fee_vb(crowded_out_vbytes)
            .ok_or_else(|| SendTxError::Other(eyre!("CPFP replacement fee overflow")))?;
        old_modified_fee
            .checked_add(incremental_fee)
            .and_then(|fee| fee.checked_add(crowded_out_fee))
            .ok_or_else(|| SendTxError::Other(eyre!("CPFP replacement fee overflow")))
    }

    /// Returns true if `input` carries a Taproot key-path signature with
    /// `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`.
    ///
    /// User-funded withdrawal inputs (`WithdrawalUtxo` in `Payout` and `OptimisticPayout`) use
    /// this witness shape, whereas script-path spends (such as `ReplacementDeposit`) have
    /// multiple witness items and return false.
    fn is_single_plus_anyonecanpay_key_path_input(input: &TxIn) -> bool {
        let mut items = input.witness.iter();
        let (Some(sig_bytes), None) = (items.next(), items.next()) else {
            return false;
        };
        taproot::Signature::from_slice(sig_bytes)
            .is_ok_and(|sig| sig.sighash_type == TapSighashType::SinglePlusAnyoneCanPay)
    }

    /// Returns the foreign mempool transactions that spend an input of `parent`, with their
    /// descendants.
    ///
    /// Transactions queued in this tx-sender are left out, so two of our own transactions do not
    /// outbid each other. A descendant of two conflicts is counted twice, which only overpays.
    async fn conflicting_txs(&self, parent: &Transaction) -> Result<Option<ConflictingTxs>> {
        let parent_txid = parent.compute_txid();
        let outpoints: Vec<OutPoint> = parent
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let single_anyonecanpay_outpoints: HashSet<OutPoint> = parent
            .input
            .iter()
            .filter(|input| Self::is_single_plus_anyonecanpay_key_path_input(input))
            .map(|input| input.previous_output)
            .collect();
        let spenders = self
            .rpc
            .get_tx_spending_prevouts(
                &outpoints,
                Some(&GetTxSpendingPrevoutOptions {
                    mempool_only: Some(true),
                    return_spending_tx: Some(false),
                }),
            )
            .await
            .wrap_err("Failed to query mempool spenders of the CPFP parent inputs")?;
        let mut conflict_txids: HashMap<Txid, bool> = HashMap::new();
        for spender in spenders {
            let Some(txid) = spender.spending_txid.filter(|txid| *txid != parent_txid) else {
                continue;
            };
            let is_single_acp = single_anyonecanpay_outpoints.contains(&spender.outpoint());
            conflict_txids
                .entry(txid)
                .and_modify(|flag| *flag |= is_single_acp)
                .or_insert(is_single_acp);
        }

        let mut conflicts: Option<ConflictingTxs> = None;
        for (txid, is_single_acp) in conflict_txids {
            if self
                .db
                .check_if_tx_exists_on_txsender(None, txid)
                .await
                .map_err(|e: BridgeError| SendTxError::Other(e.into()))?
                .is_some()
            {
                continue;
            }
            let Some(entry) = optional_mempool_entry(&self.rpc, &txid)
                .await
                .wrap_err_with(|| format!("Failed to get mempool entry for conflict {txid}"))?
            else {
                continue;
            };
            let chunk_fee_rate = Self::chunk_fee_rate(&entry, txid)?;
            let total = conflicts.get_or_insert(ConflictingTxs {
                modified_fee: Amount::ZERO,
                max_chunk_fee_rate: chunk_fee_rate,
                spends_single_plus_anyonecanpay_key_path: false,
            });
            total.modified_fee = total
                .modified_fee
                .checked_add(entry.fees.descendant)
                .ok_or_else(|| SendTxError::Other(eyre!("Conflicting fee overflow")))?;
            total.max_chunk_fee_rate = total.max_chunk_fee_rate.max(chunk_fee_rate);
            total.spends_single_plus_anyonecanpay_key_path |= is_single_acp;
        }
        Ok(conflicts)
    }

    /// Calculates the child fee for a package that replaces `conflicts`.
    ///
    /// Core's absolute-fee rules need the conflicts' fees plus the incremental relay fee for the
    /// package size. Its feerate diagram check needs more if a conflict has low-fee ancestors:
    /// they stay in the mempool and our package crowds part of them out. They pay at most the
    /// conflict's chunk fee rate, so the package also pays that rate for its size. The caller
    /// still pays at least the target fee rate. A large conflict with a low fee rate can need far
    /// more than our target fee rate.
    fn minimum_conflict_replacement_child_fee(
        conflicts: &ConflictingTxs,
        parent_tx_weight: Weight,
        parent_tx_fee: Amount,
        child_weight: Weight,
        incremental_fee_rate: FeeRateKvb,
    ) -> Result<Amount> {
        let package_vbytes = parent_tx_weight
            .to_vbytes_ceil()
            .checked_add(child_weight.to_vbytes_ceil())
            .ok_or_else(|| SendTxError::Other(eyre!("CPFP package size overflow")))?;
        let package_fee = conflicts
            .max_chunk_fee_rate
            .to_sat_per_kvb()
            .checked_add(incremental_fee_rate.to_sat_per_kvb())
            .and_then(|sat_per_kvb| {
                FeeRateKvb::from_sat_per_kvb(sat_per_kvb).fee_vb(package_vbytes)
            })
            .and_then(|own_fee| conflicts.modified_fee.checked_add(own_fee))
            .ok_or_else(|| SendTxError::Other(eyre!("Conflict replacement fee overflow")))?;
        Ok(package_fee
            .checked_sub(parent_tx_fee)
            .unwrap_or(Amount::ZERO))
    }

    /// Records `fee_rate` as the last attempted target, which schedules the stuck-tx bump.
    ///
    /// Also call this when leaving a tx as it is. The target can come from the untrusted mempool
    /// API, and the stuck-tx bump only raises it after an attempt is recorded.
    async fn record_target_fee_rate(
        &self,
        try_to_send_id: u32,
        fee_rate: FeeRateKvb,
        current_tip_height: u32,
    ) -> Result<()> {
        self.db
            .update_effective_fee_rate(None, try_to_send_id, fee_rate, current_tip_height)
            .await
            .wrap_err("Failed to update effective fee rate")?;
        Ok(())
    }

    /// Returns Core's incremental relay fee rate, which a replacement pays for its own size.
    async fn incremental_relay_fee_rate(&self) -> Result<FeeRateKvb> {
        Ok(FeeRateKvb::from_sat_per_kvb(
            self.rpc
                .get_network_info()
                .await
                .wrap_err("Failed to query incremental relay fee")?
                .incremental_fee
                .to_sat(),
        ))
    }

    /// Submits a CPFP package and ignores Core's already-known errors.
    ///
    /// Also ignores insufficient-replacement errors if `ignore_rejected_replacement` is true.
    async fn submit_cpfp_package(
        &self,
        try_to_send_id: u32,
        package: &[&Transaction],
        ignore_rejected_replacement: bool,
    ) -> Result<()> {
        let submit_result = self
            .rpc
            .submit_package(package, Some(Amount::ZERO), None)
            .await
            .wrap_err("Failed to submit package")?;

        // Bitcoin Core v31 returns one result per submitted wtxid, including
        // transactions already in the mempool. An empty map violates that contract.
        if submit_result.tx_results.is_empty() {
            return Err(SendTxError::Other(eyre!(
                "submitpackage returned no transaction results"
            )));
        }

        for result in submit_result.tx_results.into_values() {
            if let PackageTransactionResult::Failure { error, .. } = result {
                // An existing package can reject a resubmission as an insufficient-fee
                // replacement, or report that the txs are already in the mempool.
                let is_expected = if ignore_rejected_replacement {
                    crate::rpc_errors::is_expected_cpfp_resubmit_error(&error)
                } else {
                    is_already_known_error(&error)
                };
                if is_expected {
                    tracing::debug!(try_to_send_id, "Package resubmission ignored: {error}");
                    continue;
                }

                tracing::debug!(
                    try_to_send_id,
                    "Rejected package: {:?}",
                    package
                        .iter()
                        .map(|tx| hex::encode(bitcoin::consensus::serialize(tx)))
                        .collect::<Vec<_>>()
                );
                return Err(SendTxError::PackageRejected(error));
            }
        }

        Ok(())
    }

    /// Sends a transaction using the Child-Pays-For-Parent (CPFP) strategy.
    ///
    /// # Logic:
    /// 1.  **Check Unconfirmed Fee Payers:** Ensures no unconfirmed fee payer UTXOs exist
    ///     for this `try_to_send_id`. If they do, skips this transaction for now
    ///     as they need to confirm before being spendable by the child.
    /// 2.  **Get Confirmed Fee Payers:** Retrieves the available confirmed fee payer UTXOs.
    /// 3.  **Create Package:** Calls `create_package` to build the `vec![parent_tx, child_tx]`.
    ///     The `child_tx` spends the parent's anchor output and the fee payer UTXOs, paying
    ///     a fee calculated for the whole package.
    /// 4.  **Test Mempool Accept (Not implemented right now as testmempoolaccept didn't support TRUC package submission #1011):**
    ///     Uses `testmempoolaccept` RPC to check if the package is likely to be accepted by the network before submitting.
    /// 5.  **Submit Package:** Uses the `submitpackage` RPC to atomically submit the parent
    ///     and child transactions. Bitcoin Core evaluates the fee rate of the package together.
    /// 6.  **Handle Results:** Returns an error for missing or failed results, except the expected
    ///     insufficient-fee replacement response when periodically resubmitting a CPFP package.
    ///     Core rejecting an explicit replacement is an error.
    ///
    /// # Arguments
    /// * `try_to_send_id` - The database ID tracking this send attempt.
    /// * `tx` - The parent transaction requiring the fee bump.
    /// * `tx_metadata` - Optional metadata associated with the transaction.
    /// * `fee_rate` - The target fee rate for the CPFP package.
    /// * `current_tip_height` - The current height of the tip of the chain.
    /// * `rebroadcast` - If true, resubmit an already-sufficient package to trigger a Core re-relay.
    #[tracing::instrument(skip_all, fields(try_to_send_id, tx_meta=?tx_metadata))]
    pub async fn send_cpfp_tx(
        &self,
        try_to_send_id: u32,
        tx: Transaction,
        tx_metadata: Option<TxMetadata>,
        fee_rate: FeeRateKvb,
        current_tip_height: u32,
        rebroadcast: bool,
    ) -> Result<()> {
        let unconfirmed = self
            .db
            .get_unconfirmed_fee_payer_txs(None, try_to_send_id)
            .await
            .map_err(|e: BridgeError| SendTxError::Other(e.into()))?;
        if !unconfirmed.is_empty() {
            // Log that we're waiting for unconfirmed UTXOs
            tracing::debug!(
                try_to_send_id,
                "Waiting for {} UTXOs to confirm",
                unconfirmed.len()
            );
            return Ok(());
        }

        let Some(confirmed) = self
            .get_confirmed_fee_payer_utxos(try_to_send_id, tx.compute_txid())
            .await?
        else {
            tracing::debug!(
                try_to_send_id,
                "CPFP package already confirmed, fee payer UTXOs are spent"
            );
            return Ok(());
        };

        // Core validates replacements using absolute integer fees, not only fee rates. Since
        // the old fee and incremental relay fee are rounded separately, merely increasing the
        // rate can still leave the replacement one satoshi short. Read the accepted child from
        // Core so this calculation uses the transactions that are actually being replaced. Check
        // the parent's chunk fee rate against our target first: an already-sufficient (possibly
        // third-party) child should be left alone rather than forcing us to match its potentially
        // high fee. Only an insufficient child needs Core's absolute replacement floor below. A
        // foreign transaction that spends an input of the parent is handled the same way: left
        // alone if Core mines it at our target fee rate, otherwise outbid with its descendants.
        let current_child = self.current_cpfp_child(&tx).await?;
        let (minimum_child_fee, is_single_acp_conflict) = if let Some(current_child) = current_child
        {
            if current_child.parent_chunk_fee_rate >= fee_rate {
                self.record_target_fee_rate(try_to_send_id, fee_rate, current_tip_height)
                    .await?;
                if rebroadcast {
                    let child = self
                        .rpc
                        .get_tx_of_txid(&current_child.txid)
                        .await
                        .map_err(|e| SendTxError::Other(eyre!(e)))?;
                    self.submit_cpfp_package(try_to_send_id, &[&tx, &child], true)
                        .await?;
                }
                return Ok(());
            }

            let incremental_fee_rate = self.incremental_relay_fee_rate().await?;
            let child_weight = Self::estimate_cpfp_child_weight(confirmed.len().max(1))?;
            let minimum_child_fee = Self::minimum_cpfp_replacement_fee(
                current_child.descendant_fee,
                current_child.descendant_vsize,
                current_child.parent_chunk_fee_rate,
                child_weight,
                incremental_fee_rate,
            )?;
            (Some(minimum_child_fee), false)
        } else if let Some(conflicts) = self.conflicting_txs(&tx).await? {
            // Core mines a conflict at its chunk fee rate, which also counts low-fee ancestors. A
            // conflict at our target fee rate confirms no later than our package would.
            if conflicts.max_chunk_fee_rate >= fee_rate {
                if rebroadcast {
                    tracing::info!(
                        try_to_send_id,
                        txid = %tx.compute_txid(),
                        conflict_fee_rate = conflicts.max_chunk_fee_rate.to_sat_per_kvb(),
                        target_fee_rate = fee_rate.to_sat_per_kvb(),
                        "A conflicting transaction pays at least our target fee rate (sat/kvB), not outbidding it"
                    );
                }
                if !conflicts.spends_single_plus_anyonecanpay_key_path {
                    self.record_target_fee_rate(try_to_send_id, fee_rate, current_tip_height)
                        .await?;
                }
                return Ok(());
            }
            if conflicts.spends_single_plus_anyonecanpay_key_path {
                // Never pay above our normal target fee for a key-path SinglePlusAnyoneCanPay
                // conflict (Payout / OptimisticPayout): submit at the normal fee and let Core
                // decide whether it replaces the conflict.
                (None, true)
            } else {
                let minimum_child_fee = Self::minimum_conflict_replacement_child_fee(
                    &conflicts,
                    tx.weight(),
                    self.get_tx_fee(&tx).await?,
                    Self::estimate_cpfp_child_weight(confirmed.len().max(1))?,
                    self.incremental_relay_fee_rate().await?,
                )?;
                (Some(minimum_child_fee), false)
            }
        } else {
            (None, false)
        };
        let total_amount: Amount = confirmed.iter().map(|u| u.txout.value).sum();

        let package = match self
            .create_package(tx.clone(), fee_rate, confirmed.clone(), minimum_child_fee)
            .await
        {
            Ok(package) => package,
            Err(SendTxError::InsufficientFeePayerAmount) => {
                self.create_fee_payer_utxo(
                    try_to_send_id,
                    &tx,
                    fee_rate,
                    total_amount,
                    confirmed.len(),
                    minimum_child_fee,
                )
                .await?;
                return Ok(());
            }
            Err(e) => {
                return Err(eyre::Report::new(e)
                    .wrap_err("Failed to create CPFP package")
                    .into())
            }
        };

        let package_refs: Vec<&Transaction> = package.iter().collect();

        tracing::debug!(
            try_to_send_id,
            "Submitting package\n Pkg tx hexs: {:?}",
            if env::var("DBG_PACKAGE_HEX").is_ok() {
                package
                    .iter()
                    .map(|tx| hex::encode(bitcoin::consensus::serialize(tx)))
                    .collect::<Vec<_>>()
            } else {
                vec!["use DBG_PACKAGE_HEX=1 to print the package as hex".into()]
            }
        );

        if is_single_acp_conflict {
            self.submit_cpfp_package(try_to_send_id, &package_refs, true)
                .await?;
            self.record_target_fee_rate(try_to_send_id, fee_rate, current_tip_height)
                .await?;
            Ok(())
        } else {
            // This DB value is the last attempted target, used for bump scheduling; Core's mempool
            // remains the source of truth for the fee that was actually accepted. Record it before
            // submission so failed or ambiguously timed-out attempts are still throttled.
            self.record_target_fee_rate(try_to_send_id, fee_rate, current_tip_height)
                .await?;

            self.submit_cpfp_package(try_to_send_id, &package_refs, minimum_child_fee.is_none())
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bitcoin::absolute::LockTime;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::{OutPoint, Txid};
    use bitcoincore_rpc::RpcApi;
    use clementine_extended_rpc::package_is_held_by_core;
    use tx_sender_types::FeePayingType;

    use crate::test_utils::{
        create_test_environment, lock_wallet_utxos, setup_failing_once_mempool_relay,
        wait_for_mempool_relay_requests, wait_for_mempool_verification,
    };
    use crate::DEFAULT_SEQUENCE;

    const CPFP_TEST_FEE_RATE_SAT_KVB: u64 = 2_500;
    const CPFP_BUMP_FEE_RATE_SAT_KVB: u64 = 4_000;
    const FEE_RATE_TOLERANCE_PERCENT: u64 = 1;

    struct QueuedCpfpParent {
        try_to_send_id: u32,
        tx: Transaction,
        txid: Txid,
        anchor_vout: u32,
    }

    #[derive(Debug, Clone)]
    struct FeePayerRow {
        id: u32,
        txid: Txid,
        vout: u32,
        amount: Amount,
    }

    #[test]
    fn cpfp_child_fee_accounts_for_parent_fee_and_child_floor() {
        let fee_rate = FeeRateKvb::from_sat_per_vb(10).unwrap();
        let parent_weight = Weight::from_wu(400);
        let child_weight = TxSender::estimate_cpfp_child_weight(1).unwrap();
        let package_target_fee = fee_rate
            .fee_vb(parent_weight.to_vbytes_ceil() + child_weight.to_vbytes_ceil())
            .unwrap();
        let child_target_fee = fee_rate.fee_wu(child_weight).unwrap();

        let parent_fee = Amount::from_sat(600);
        assert_eq!(
            TxSender::calculate_cpfp_child_fee(parent_weight, parent_fee, 1, fee_rate).unwrap(),
            package_target_fee.checked_sub(parent_fee).unwrap()
        );

        assert_eq!(
            TxSender::calculate_cpfp_child_fee(parent_weight, package_target_fee, 1, fee_rate)
                .unwrap(),
            child_target_fee
        );
    }

    #[test]
    fn cpfp_replacement_uses_core_absolute_fee_requirement() {
        let child_weight = TxSender::estimate_cpfp_child_weight(1).unwrap();
        let child_vbytes = child_weight.to_vbytes_ceil();
        let old_fee = FeeRateKvb::from_sat_per_kvb(2_500)
            .fee_wu(child_weight)
            .unwrap();
        let target_fee = FeeRateKvb::from_sat_per_kvb(2_600)
            .fee_wu(child_weight)
            .unwrap();
        let minimum_replacement_fee = TxSender::minimum_cpfp_replacement_fee(
            old_fee,
            child_vbytes,
            FeeRateKvb::from_sat_per_kvb(2_500),
            child_weight,
            FeeRateKvb::from_sat_per_kvb(100),
        )
        .unwrap();

        assert_eq!(old_fee, Amount::from_sat(383));
        assert_eq!(target_fee, Amount::from_sat(398));
        assert_eq!(minimum_replacement_fee, Amount::from_sat(399));
        assert!(target_fee < minimum_replacement_fee);
    }

    #[test]
    fn high_fee_existing_child_already_meets_lower_target() {
        let parent_weight = Weight::from_wu(500);
        let child_vbytes = TxSender::estimate_cpfp_child_weight(1)
            .unwrap()
            .to_vbytes_ceil();
        let target_fee = TxSender::calculate_cpfp_child_fee_for_vbytes(
            parent_weight,
            Amount::ZERO,
            child_vbytes,
            FeeRateKvb::from_sat_per_kvb(4_000),
        )
        .unwrap();
        let existing_fee = TxSender::calculate_cpfp_child_fee_for_vbytes(
            parent_weight,
            Amount::ZERO,
            child_vbytes,
            FeeRateKvb::from_sat_per_kvb(99_000),
        )
        .unwrap();

        assert!(existing_fee >= target_fee);
    }

    #[test]
    fn cpfp_replacement_covers_crowded_out_ancestors_when_larger() {
        let smaller_evicted_vsize = 120;
        let replacement_weight = TxSender::estimate_cpfp_child_weight(2).unwrap();
        let replacement_vbytes = replacement_weight.to_vbytes_ceil();
        let old_fee = Amount::from_sat(15_000);
        let parent_chunk_fee_rate = FeeRateKvb::from_sat_per_kvb(6_000);
        let incremental_fee_rate = FeeRateKvb::from_sat_per_kvb(100);

        let same_size_fee = TxSender::minimum_cpfp_replacement_fee(
            old_fee,
            replacement_vbytes,
            parent_chunk_fee_rate,
            replacement_weight,
            incremental_fee_rate,
        )
        .unwrap();
        let larger_replacement_fee = TxSender::minimum_cpfp_replacement_fee(
            old_fee,
            smaller_evicted_vsize,
            parent_chunk_fee_rate,
            replacement_weight,
            incremental_fee_rate,
        )
        .unwrap();

        let expected_extra = parent_chunk_fee_rate
            .fee_vb(replacement_vbytes - smaller_evicted_vsize)
            .unwrap();
        assert_eq!(larger_replacement_fee, same_size_fee + expected_extra);
    }

    fn build_zero_fee_parent_tx(
        tx_sender: &TxSender,
        funding_outpoint: OutPoint,
        funding_txout: TxOut,
        anchor_value: Amount,
    ) -> Transaction {
        let anchor = TxSender::anchor_prevout(anchor_value);
        let change_value = funding_txout
            .value
            .checked_sub(anchor.value)
            .expect("funding amount must cover anchor");

        let mut parent_tx = Transaction {
            version: V3,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: funding_outpoint,
                script_sig: ScriptBuf::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: change_value,
                    script_pubkey: tx_sender.address().script_pubkey(),
                },
                anchor,
            ],
        };

        tx_sender
            .signer
            .sign_key_path_inputs(&mut parent_tx, &[funding_txout], [(0, None)])
            .expect("parent input must be signable");

        parent_tx
    }

    async fn queue_cpfp_parent(tx_sender: &TxSender) -> QueuedCpfpParent {
        queue_cpfp_parent_with_anchor(tx_sender, Amount::ZERO).await
    }

    async fn queue_cpfp_parent_with_anchor(
        tx_sender: &TxSender,
        anchor_value: Amount,
    ) -> QueuedCpfpParent {
        let funding_outpoint = tx_sender
            .rpc
            .send_to_address(tx_sender.address(), Amount::from_sat(400_000))
            .await
            .expect("parent funding tx should be sent");
        tx_sender
            .rpc
            .mine_blocks(1)
            .await
            .expect("parent funding tx should confirm");

        let funding_txout = tx_sender
            .rpc
            .get_txout_from_outpoint(&funding_outpoint)
            .await
            .expect("parent funding txout should be available");
        let parent_tx =
            build_zero_fee_parent_tx(tx_sender, funding_outpoint, funding_txout, anchor_value);
        let parent_txid = parent_tx.compute_txid();
        let anchor_vout = tx_sender.find_p2a_vout(&parent_tx).unwrap() as u32;

        let mut dbtx = tx_sender.db.begin_transaction().await.unwrap();
        let try_to_send_id = tx_sender
            .client()
            .insert_try_to_send(&mut dbtx, None, &parent_tx, FeePayingType::CPFP, None, &[])
            .await
            .unwrap();
        tx_sender.db.commit_transaction(dbtx).await.unwrap();
        tx_sender
            .sync_transaction_confirmations_via_rpc(None)
            .await
            .unwrap();

        QueuedCpfpParent {
            try_to_send_id,
            tx: parent_tx,
            txid: parent_txid,
            anchor_vout,
        }
    }

    async fn run_txsender_with_fee_rate(tx_sender: &mut TxSender, fee_rate: FeeRateKvb) {
        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .sync_transaction_confirmations_via_rpc(None)
            .await
            .unwrap();
        tx_sender.failures.clear();
        tx_sender
            .try_to_send_unconfirmed_txs(fee_rate, current_tip_height, false)
            .await
            .unwrap();
        tx_sender.failures.clear();
    }

    async fn latest_unconfirmed_fee_payer(
        tx_sender: &TxSender,
        try_to_send_id: u32,
    ) -> FeePayerRow {
        let rows = tx_sender
            .db
            .get_unconfirmed_fee_payer_txs(None, try_to_send_id)
            .await
            .unwrap();

        let (id, txid, vout, amount) = rows
            .into_iter()
            .max_by_key(|(id, _, _, _)| *id)
            .expect("expected an unconfirmed fee payer tx");

        FeePayerRow {
            id,
            txid,
            vout,
            amount,
        }
    }

    async fn tx_is_in_mempool(tx_sender: &TxSender, txid: Txid) -> bool {
        tx_sender
            .rpc
            .get_raw_mempool()
            .await
            .expect("getrawmempool must work")
            .contains(&txid)
    }

    async fn get_child_spending_anchor(
        tx_sender: &TxSender,
        parent_txid: Txid,
        anchor_vout: u32,
    ) -> Transaction {
        let txids = tx_sender
            .rpc
            .get_raw_mempool()
            .await
            .expect("getrawmempool must work");

        for txid in txids {
            if txid == parent_txid {
                continue;
            }

            let tx = tx_sender
                .rpc
                .get_tx_of_txid(&txid)
                .await
                .expect("getrawtransaction must work");
            if tx.input.iter().any(|input| {
                input.previous_output.txid == parent_txid
                    && input.previous_output.vout == anchor_vout
            }) {
                return tx;
            }
        }

        panic!("expected a child tx spending {parent_txid}:{anchor_vout}");
    }

    async fn calculate_feerate_sat_per_kvb(tx_sender: &TxSender, tx: &Transaction) -> u64 {
        let fee = tx_sender.get_tx_fee(tx).await.unwrap();
        fee.to_sat()
            .saturating_mul(1000)
            .div_ceil(tx.weight().to_vbytes_ceil())
    }

    async fn calculate_package_feerate_sat_per_kvb(
        tx_sender: &TxSender,
        parent: &Transaction,
        child: &Transaction,
    ) -> u64 {
        let parent_fee = tx_sender.get_tx_fee(parent).await.unwrap();
        let child_fee = tx_sender.get_tx_fee(child).await.unwrap();
        let total_fee_sat = parent_fee.to_sat().saturating_add(child_fee.to_sat());
        let total_vbytes = (parent.weight() + child.weight()).to_vbytes_ceil();

        total_fee_sat.saturating_mul(1000).div_ceil(total_vbytes)
    }

    fn assert_feerate_near_target(context: &str, actual: u64, target: FeeRateKvb) {
        let target = target.to_sat_per_kvb();
        let max = target
            .saturating_mul(100 + FEE_RATE_TOLERANCE_PERCENT)
            .saturating_div(100);
        assert!(
            actual >= target && actual <= max,
            "expected {context} feerate between {target} and {max} sat/kvB, got {actual}"
        );
    }

    fn expected_child_fee(
        parent: &Transaction,
        parent_fee: Amount,
        fee_rate: FeeRateKvb,
    ) -> Amount {
        TxSender::calculate_cpfp_child_fee(parent.weight(), parent_fee, 1, fee_rate).unwrap()
    }

    fn expected_fee_payer_amount(parent: &Transaction, fee_rate: FeeRateKvb) -> Amount {
        TxSender::calculate_fee_payer_total_amount(expected_child_fee(
            parent,
            Amount::ZERO,
            fee_rate,
        ))
        .unwrap()
    }

    async fn assert_fee_payer_creation_tx(
        tx_sender: &TxSender,
        parent: &Transaction,
        row: &FeePayerRow,
        fee_rate: FeeRateKvb,
        context: &str,
    ) {
        let fee_payer_tx = tx_sender.rpc.get_tx_of_txid(&row.txid).await.unwrap();
        assert_eq!(
            fee_payer_tx.output[row.vout as usize].value, row.amount,
            "fee payer DB amount should match the created output"
        );
        assert_eq!(
            row.amount,
            expected_fee_payer_amount(parent, fee_rate),
            "unexpected fee payer output amount for {context}"
        );

        let fee_payer_feerate = calculate_feerate_sat_per_kvb(tx_sender, &fee_payer_tx).await;
        assert_feerate_near_target(context, fee_payer_feerate, fee_rate);
    }

    async fn assert_cpfp_package_fees(
        tx_sender: &TxSender,
        parent: &Transaction,
        child: &Transaction,
        fee_rate: FeeRateKvb,
        context: &str,
    ) {
        let parent_fee = tx_sender.get_tx_fee(parent).await.unwrap();
        let child_fee = tx_sender.get_tx_fee(child).await.unwrap();
        assert_eq!(
            parent_fee,
            Amount::ZERO,
            "expected zero-fee CPFP parent tx for {context}"
        );
        assert_eq!(
            child_fee,
            expected_child_fee(parent, parent_fee, fee_rate),
            "unexpected CPFP child fee for {context}"
        );

        let package_feerate = calculate_package_feerate_sat_per_kvb(tx_sender, parent, child).await;
        assert_feerate_near_target(context, package_feerate, fee_rate);
    }

    /// This test verifies that the 1p1c TRUC CPFP package is rejected if the fee payer input is unconfirmed.
    /// If this test failed, depending on the reason it could mean we do not have to wait for fee-payer confirmation anymore.
    #[tokio::test]
    async fn cpfp_package_rejects_unconfirmed_fee_payer_input() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent(&tx_sender).await;
        assert_eq!(
            parent.tx.output[parent.anchor_vout as usize].value,
            Amount::ZERO
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;
        let fee_payer = latest_unconfirmed_fee_payer(&tx_sender, parent.try_to_send_id).await;
        assert!(tx_is_in_mempool(&tx_sender, fee_payer.txid).await);

        let fee_payer_tx = tx_sender.rpc.get_tx_of_txid(&fee_payer.txid).await.unwrap();
        let package = tx_sender
            .create_package(
                parent.tx,
                fee_rate,
                vec![crate::SpendableUtxo {
                    outpoint: OutPoint {
                        txid: fee_payer.txid,
                        vout: fee_payer.vout,
                    },
                    txout: fee_payer_tx.output[fee_payer.vout as usize].clone(),
                }],
                None,
            )
            .await
            .unwrap();
        assert_eq!(package.len(), 2, "expected 1-parent/1-child package");
        let child_txid = package[1].compute_txid();
        let package_refs: Vec<&Transaction> = package.iter().collect();

        let submit_result = tx_sender
            .rpc
            .submit_package(&package_refs, Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(
            submit_result
                .tx_results
                .values()
                .any(|result| matches!(result, PackageTransactionResult::Failure { .. })),
            "expected package to be rejected with unconfirmed fee payer input, got {submit_result:?}"
        );
        assert!(
            !package_is_held_by_core(&submit_result),
            "a genuinely rejected package must not be forwarded, got {submit_result:?}"
        );
        assert!(!tx_is_in_mempool(&tx_sender, child_txid).await);

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        let submit_result = tx_sender
            .rpc
            .submit_package(&package_refs, Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(
            submit_result
                .tx_results
                .values()
                .all(|result| !matches!(result, PackageTransactionResult::Failure { .. })),
            "expected package to be accepted after fee payer confirms, got {submit_result:?}"
        );
        assert!(tx_is_in_mempool(&tx_sender, child_txid).await);
        assert!(
            package_is_held_by_core(&submit_result),
            "an accepted package must be forwarded, got {submit_result:?}"
        );

        // The forwarding gate reads Core's per-transaction reject strings, so pin it against what
        // this Core build actually returns for a resubmit instead of a hand-written error.
        let resubmit = tx_sender
            .rpc
            .submit_package(&package_refs, Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(
            package_is_held_by_core(&resubmit),
            "resubmitting a package Core already has must stay forwardable, got {resubmit:?}"
        );

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        let confirmed_resubmit = tx_sender
            .rpc
            .submit_package(&package_refs, Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(
            package_is_held_by_core(&confirmed_resubmit),
            "resubmitting a confirmed package must stay forwardable, got {confirmed_resubmit:?}"
        );
    }

    #[tokio::test]
    async fn cpfp_package_and_fee_payer_creation_use_fixed_fee_rate() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);

        let parent = queue_cpfp_parent(&tx_sender).await;

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;
        let fee_payer = latest_unconfirmed_fee_payer(&tx_sender, parent.try_to_send_id).await;
        assert_fee_payer_creation_tx(
            &tx_sender,
            &parent.tx,
            &fee_payer,
            fee_rate,
            "initial fee payer creation tx",
        )
        .await;

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        let child = get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_cpfp_package_fees(
            &tx_sender,
            &parent.tx,
            &child,
            fee_rate,
            "initial CPFP package",
        )
        .await;

        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .send_cpfp_tx(
                parent.try_to_send_id,
                parent.tx.clone(),
                None,
                fee_rate,
                current_tip_height,
                true,
            )
            .await
            .unwrap();
        let rebroadcast_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_eq!(
            (
                rebroadcast_child.compute_txid(),
                rebroadcast_child.compute_wtxid()
            ),
            (child.compute_txid(), child.compute_wtxid()),
            "rebroadcast should resubmit the same child without re-signing"
        );

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        let parent_confirmations = tx_sender
            .rpc
            .confirmation_blocks(&parent.txid)
            .await
            .unwrap();
        let child_confirmations = tx_sender
            .rpc
            .confirmation_blocks(&child.compute_txid())
            .await
            .unwrap();
        assert!(parent_confirmations >= 1, "expected CPFP parent to confirm");
        assert!(child_confirmations >= 1, "expected CPFP child to confirm");
    }

    /// A CPFP parent whose fee payer the wallet cannot fund is reported as an insufficient wallet
    /// funds failure, with the wallet error as its last error.
    #[tokio::test]
    async fn unfunded_fee_payer_is_reported() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let parent = queue_cpfp_parent(&tx_sender).await;
        lock_wallet_utxos(&tx_sender).await;

        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .try_to_send_unconfirmed_txs(
                FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB),
                current_tip_height,
                false,
            )
            .await
            .unwrap();

        let error = tx_sender
            .finish_pass(Ok(()))
            .expect_err("the parent must fail")
            .to_string();
        assert!(
            error.contains(&format!(
                "insufficient wallet funds: {}",
                parent.try_to_send_id
            )),
            "unexpected error: {error}"
        );
        let last_error = tx_sender.last_errors.get(parent.try_to_send_id);
        assert!(
            last_error
                .as_ref()
                .is_some_and(|error| error.contains("code: -4")),
            "unexpected last error: {last_error:?}"
        );
    }

    #[tokio::test]
    async fn fee_payer_retries_failed_mempool_relay_on_rebroadcast() {
        let (mut config, _db, _rpc_env) = create_test_environment(true, true).await;
        let (_mempool_server, relay_requests) = setup_failing_once_mempool_relay(&mut config).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        wait_for_mempool_verification(&tx_sender).await;

        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent(&tx_sender).await;
        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;
        let _fee_payer = latest_unconfirmed_fee_payer(&tx_sender, parent.try_to_send_id).await;
        wait_for_mempool_relay_requests(&relay_requests, 1).await;

        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .bump_fees_of_unconfirmed_fee_payer_txs(fee_rate, current_tip_height, true)
            .await
            .unwrap();
        tx_sender.finish_pass(Ok(())).unwrap();
        wait_for_mempool_relay_requests(&relay_requests, 2).await;
        assert_eq!(relay_requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cpfp_fee_bump_updates_fee_payer_and_package_fees() {
        let (mut config, _db, _rpc_env) = create_test_environment(true, true).await;
        config.limits.cpfp_fee_payer_bump_wait_time_seconds = 0;
        config.limits.min_bump_kvb = 300;

        let mut tx_sender = TxSender::new(config).await.unwrap();
        let initial_fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let bumped_fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_BUMP_FEE_RATE_SAT_KVB);

        let parent = queue_cpfp_parent(&tx_sender).await;

        run_txsender_with_fee_rate(&mut tx_sender, initial_fee_rate).await;
        let initial_fee_payer =
            latest_unconfirmed_fee_payer(&tx_sender, parent.try_to_send_id).await;
        assert_fee_payer_creation_tx(
            &tx_sender,
            &parent.tx,
            &initial_fee_payer,
            initial_fee_rate,
            "initial fee payer creation tx before bump",
        )
        .await;

        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .bump_fees_of_unconfirmed_fee_payer_txs(bumped_fee_rate, current_tip_height, false)
            .await
            .unwrap();
        tx_sender.finish_pass(Ok(())).unwrap();
        let bumped_fee_payer =
            latest_unconfirmed_fee_payer(&tx_sender, parent.try_to_send_id).await;
        assert_ne!(
            bumped_fee_payer.txid, initial_fee_payer.txid,
            "expected fee payer creation tx to be RBF-bumped"
        );
        assert!(
            bumped_fee_payer.id > initial_fee_payer.id,
            "expected bumped fee payer row to be newer"
        );
        let bumped_fee_payer_tx = tx_sender
            .rpc
            .get_tx_of_txid(&bumped_fee_payer.txid)
            .await
            .unwrap();
        assert_eq!(
            bumped_fee_payer.amount,
            expected_fee_payer_amount(&parent.tx, initial_fee_rate),
            "fee payer bump should preserve the CPFP funding output amount"
        );
        assert_eq!(
            bumped_fee_payer_tx.output[bumped_fee_payer.vout as usize].value,
            bumped_fee_payer.amount,
            "bumped fee payer DB vout should point to the preserved funding output"
        );
        assert_eq!(
            bumped_fee_payer_tx.output[bumped_fee_payer.vout as usize].script_pubkey,
            tx_sender.address().script_pubkey(),
            "bumped fee payer DB vout should remain spendable by txsender"
        );
        let bumped_fee_payer_feerate =
            calculate_feerate_sat_per_kvb(&tx_sender, &bumped_fee_payer_tx).await;
        assert_feerate_near_target(
            "bumped fee payer creation tx",
            bumped_fee_payer_feerate,
            bumped_fee_rate,
        );

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        run_txsender_with_fee_rate(&mut tx_sender, initial_fee_rate).await;
        let initial_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        let initial_child_txid = initial_child.compute_txid();
        assert_cpfp_package_fees(
            &tx_sender,
            &parent.tx,
            &initial_child,
            initial_fee_rate,
            "initial CPFP package before bump",
        )
        .await;

        let below_min_bump = FeeRateKvb::from_sat_per_kvb(
            initial_fee_rate
                .to_sat_per_kvb()
                .saturating_add(tx_sender.tx_sender_limits.min_bump_kvb)
                .saturating_sub(1),
        );
        run_txsender_with_fee_rate(&mut tx_sender, below_min_bump).await;
        let not_bumped_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_eq!(
            not_bumped_child.compute_txid(),
            initial_child_txid,
            "expected CPFP package to keep the same child below min_bump_kvb"
        );

        run_txsender_with_fee_rate(&mut tx_sender, bumped_fee_rate).await;
        let bumped_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_ne!(
            bumped_child.compute_txid(),
            initial_child_txid,
            "expected CPFP package bump to create a replacement child"
        );
        assert!(
            !tx_is_in_mempool(&tx_sender, initial_child_txid).await,
            "expected initial CPFP child to be replaced"
        );
        assert_cpfp_package_fees(
            &tx_sender,
            &parent.tx,
            &bumped_child,
            bumped_fee_rate,
            "bumped CPFP package",
        )
        .await;

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        let parent_confirmations = tx_sender
            .rpc
            .confirmation_blocks(&parent.txid)
            .await
            .unwrap();
        let child_confirmations = tx_sender
            .rpc
            .confirmation_blocks(&bumped_child.compute_txid())
            .await
            .unwrap();
        assert!(
            parent_confirmations >= 1,
            "expected bumped CPFP parent to confirm"
        );
        assert!(
            child_confirmations >= 1,
            "expected bumped CPFP child to confirm"
        );
    }

    /// Builds a transaction that spends `prevouts` to `output_count` small outputs and a change
    /// output at index `output_count`, paying `fee`.
    async fn build_spend(
        tx_sender: &TxSender,
        prevouts: &[OutPoint],
        output_count: u64,
        fee: Amount,
    ) -> Transaction {
        let mut prevout_txouts = Vec::new();
        for prevout in prevouts {
            prevout_txouts.push(
                tx_sender
                    .rpc
                    .get_txout_from_outpoint(prevout)
                    .await
                    .unwrap(),
            );
        }
        build_spend_of_txouts(
            tx_sender,
            Version::TWO,
            prevouts,
            &prevout_txouts,
            output_count,
            fee,
        )
    }

    /// Like [`build_spend`], with the given version and prevout txouts, so it can spend outputs
    /// that are not broadcast yet.
    fn build_spend_of_txouts(
        tx_sender: &TxSender,
        version: Version,
        prevouts: &[OutPoint],
        prevout_txouts: &[TxOut],
        output_count: u64,
        fee: Amount,
    ) -> Transaction {
        const OUTPUT_VALUE: Amount = Amount::from_sat(1_000);

        let input_value: Amount = prevout_txouts.iter().map(|txout| txout.value).sum();
        let change_value = input_value - OUTPUT_VALUE * output_count - fee;
        let script_pubkey = tx_sender.address().script_pubkey();
        let mut tx = Transaction {
            version,
            lock_time: LockTime::ZERO,
            input: prevouts
                .iter()
                .map(|&previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: DEFAULT_SEQUENCE,
                    witness: Witness::new(),
                })
                .collect(),
            output: (0..output_count)
                .map(|_| TxOut {
                    value: OUTPUT_VALUE,
                    script_pubkey: script_pubkey.clone(),
                })
                .chain([TxOut {
                    value: change_value,
                    script_pubkey: script_pubkey.clone(),
                }])
                .collect(),
        };
        tx_sender
            .signer
            .sign_key_path_inputs(
                &mut tx,
                prevout_txouts,
                (0..prevouts.len()).map(|index| (index, None)),
            )
            .unwrap();
        tx
    }

    #[tokio::test]
    async fn cpfp_package_leaves_conflict_paying_target_fee_rate() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent(&tx_sender).await;

        let conflict = build_spend(
            &tx_sender,
            &[parent.tx.input[0].previous_output],
            100,
            Amount::from_sat(20_000),
        )
        .await;
        let conflict_txid = tx_sender.rpc.send_raw_transaction(&conflict).await.unwrap();
        assert!(
            calculate_feerate_sat_per_kvb(&tx_sender, &conflict).await > fee_rate.to_sat_per_kvb(),
            "the conflict must pay more than the package target"
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        assert!(tx_is_in_mempool(&tx_sender, conflict_txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, parent.txid).await);
        let (effective_fee_rate, _) = tx_sender
            .db
            .get_effective_fee_rate(None, parent.try_to_send_id)
            .await
            .unwrap();
        assert_eq!(
            effective_fee_rate,
            Some(fee_rate),
            "leaving the conflict alone must still record the target for the stuck-tx bump"
        );
    }

    #[tokio::test]
    async fn cpfp_package_outbids_conflict_with_low_fee_ancestor() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent(&tx_sender).await;
        let ancestor_funding = tx_sender
            .rpc
            .send_to_address(tx_sender.address(), Amount::from_sat(400_000))
            .await
            .unwrap();

        // Funds the fee payer generously, so it covers the conflict without another block, which
        // would mine the conflict.
        run_txsender_with_fee_rate(&mut tx_sender, FeeRateKvb::from_sat_per_vb(50).unwrap()).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        // The conflict pays more than the target itself, but Core mines it in one chunk with its
        // large low-fee ancestor, below the target.
        let ancestor = build_spend(
            &tx_sender,
            &[ancestor_funding],
            100,
            Amount::from_sat(6_000),
        )
        .await;
        let ancestor_txid = tx_sender.rpc.send_raw_transaction(&ancestor).await.unwrap();
        let conflict = build_spend(
            &tx_sender,
            &[
                parent.tx.input[0].previous_output,
                OutPoint::new(ancestor_txid, 100),
            ],
            0,
            Amount::from_sat(3_000),
        )
        .await;
        let conflict_txid = tx_sender.rpc.send_raw_transaction(&conflict).await.unwrap();
        assert!(
            calculate_feerate_sat_per_kvb(&tx_sender, &conflict).await > fee_rate.to_sat_per_kvb(),
            "the conflict itself must pay more than the package target"
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        assert!(tx_is_in_mempool(&tx_sender, parent.txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, conflict_txid).await);
        assert!(tx_is_in_mempool(&tx_sender, ancestor_txid).await);
    }

    #[tokio::test]
    async fn cpfp_package_outbids_large_low_feerate_conflict() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent(&tx_sender).await;

        // Funds the fee payer generously, so it covers the conflict without another block, which
        // would mine the conflict.
        run_txsender_with_fee_rate(&mut tx_sender, FeeRateKvb::from_sat_per_vb(50).unwrap()).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        let conflict_fee = Amount::from_sat(6_000);
        let conflict = build_spend(
            &tx_sender,
            &[parent.tx.input[0].previous_output],
            100,
            conflict_fee,
        )
        .await;
        let conflict_txid = tx_sender.rpc.send_raw_transaction(&conflict).await.unwrap();
        assert!(
            calculate_feerate_sat_per_kvb(&tx_sender, &conflict).await < fee_rate.to_sat_per_kvb(),
            "the conflict must have a lower fee rate than the package target"
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        assert!(tx_is_in_mempool(&tx_sender, parent.txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, conflict_txid).await);
        let child = get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert!(tx_sender.get_tx_fee(&child).await.unwrap() > conflict_fee);
    }

    #[tokio::test]
    async fn cpfp_package_replaces_large_low_feerate_sibling_child() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        // A non-dust anchor lets a child spend another parent output and leave the anchor.
        let parent = queue_cpfp_parent_with_anchor(
            &tx_sender,
            clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT,
        )
        .await;

        // Funds the fee payer generously, so it covers the sibling without another block, which
        // would mine the sibling.
        run_txsender_with_fee_rate(&mut tx_sender, FeeRateKvb::from_sat_per_vb(50).unwrap()).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        let sibling_fee = Amount::from_sat(2_000);
        let sibling = build_spend_of_txouts(
            &tx_sender,
            V3,
            &[OutPoint::new(parent.txid, 0)],
            &[parent.tx.output[0].clone()],
            19,
            sibling_fee,
        );
        let submitted = tx_sender
            .rpc
            .submit_package(&[&parent.tx, &sibling], Some(Amount::ZERO), None)
            .await
            .unwrap();
        assert!(package_is_held_by_core(&submitted), "{submitted:?}");
        assert!(
            calculate_package_feerate_sat_per_kvb(&tx_sender, &parent.tx, &sibling).await
                < fee_rate.to_sat_per_kvb(),
            "the sibling package must have a lower fee rate than the target"
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        assert!(tx_is_in_mempool(&tx_sender, parent.txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, sibling.compute_txid()).await);
        let child = get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert!(tx_sender.get_tx_fee(&child).await.unwrap() > sibling_fee);
    }

    #[tokio::test]
    async fn cpfp_replaces_anchor_child_when_reorg_leaves_two_children() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);
        let parent = queue_cpfp_parent_with_anchor(
            &tx_sender,
            clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT,
        )
        .await;

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();
        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;
        let child = get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        let child_txid = child.compute_txid();
        let package_block = tx_sender.rpc.mine_blocks(1).await.unwrap()[0];

        // Core lists children by txid. The sibling must come first, so that taking the first
        // child picks it instead of ours. It pays a lower fee rate than our package, so Core
        // mines it in a later chunk than the parent.
        let sibling = (100..)
            .map(|fee| {
                build_spend_of_txouts(
                    &tx_sender,
                    V3,
                    &[OutPoint::new(parent.txid, 0)],
                    &[parent.tx.output[0].clone()],
                    0,
                    Amount::from_sat(fee),
                )
            })
            .find(|sibling| sibling.compute_txid() < child_txid)
            .unwrap();
        tx_sender.rpc.send_raw_transaction(&sibling).await.unwrap();

        // The reorg returns the parent and our child to the mempool without TRUC checks.
        tx_sender
            .rpc
            .invalidate_block(&package_block)
            .await
            .unwrap();
        let parent_entry = tx_sender.rpc.get_mempool_entry(&parent.txid).await.unwrap();
        assert_eq!(
            parent_entry.spent_by,
            vec![sibling.compute_txid(), child_txid]
        );

        // Just above our child's fee rate, the target fee is below Core's replacement floor for
        // our child, so only a floor computed from our child gets the replacement accepted.
        let bump_fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB + 20);
        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .send_cpfp_tx(
                parent.try_to_send_id,
                parent.tx.clone(),
                None,
                bump_fee_rate,
                current_tip_height,
                false,
            )
            .await
            .unwrap();

        assert!(tx_is_in_mempool(&tx_sender, sibling.compute_txid()).await);
        let new_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_ne!(new_child.compute_txid(), child_txid);
    }

    #[tokio::test]
    async fn cpfp_replaces_anchor_child_with_large_descendant_after_reorg() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let parent = queue_cpfp_parent_with_anchor(
            &tx_sender,
            clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT,
        )
        .await;

        // Funds the fee payer generously, so it covers the descendant without another block,
        // which would mine the parent.
        run_txsender_with_fee_rate(&mut tx_sender, FeeRateKvb::from_sat_per_vb(50).unwrap()).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();
        run_txsender_with_fee_rate(
            &mut tx_sender,
            FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB),
        )
        .await;
        let child = get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        let package_block = tx_sender.rpc.mine_blocks(1).await.unwrap()[0];

        // TRUC rules forbid a descendant of the child while the parent is unconfirmed, so it is
        // mined after the package. Its fee rate is below the package's, so Core mines it in a
        // later chunk than the parent.
        let descendant_fee = Amount::from_sat(15_000);
        let change = &child.output[0];
        let descendant = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(child.compute_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(vec![0; 10_000]).unwrap(),
                    ),
                },
                TxOut {
                    value: change.value - descendant_fee,
                    script_pubkey: change.script_pubkey.clone(),
                },
            ],
        };
        let descendant = tx_sender
            .rpc
            .sign_raw_transaction_with_wallet(&descendant, None, None)
            .await
            .unwrap()
            .transaction()
            .unwrap();
        let descendant_txid = tx_sender
            .rpc
            .send_raw_transaction(&descendant)
            .await
            .unwrap();
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        // The reorg returns all three to the mempool without TRUC checks.
        tx_sender
            .rpc
            .invalidate_block(&package_block)
            .await
            .unwrap();
        assert!(tx_is_in_mempool(&tx_sender, descendant_txid).await);

        // At this hard cap, a budget sized for a 1,000 vB child is below the descendant's fee.
        tx_sender.tx_sender_limits.fee_rate_hard_cap = 10;
        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .send_cpfp_tx(
                parent.try_to_send_id,
                parent.tx.clone(),
                None,
                FeeRateKvb::from_sat_per_vb(5).unwrap(),
                current_tip_height,
                false,
            )
            .await
            .unwrap();

        assert!(!tx_is_in_mempool(&tx_sender, descendant_txid).await);
        let new_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_ne!(new_child.compute_txid(), child.compute_txid());
    }

    #[tokio::test]
    async fn cpfp_replaces_anchor_child_with_large_external_ancestor_after_reorg() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let tx_sender = TxSender::new(config).await.unwrap();
        let parent = queue_cpfp_parent_with_anchor(
            &tx_sender,
            clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT,
        )
        .await;

        // Confirm two fee-payer UTXOs before the reorged blocks, so our replacement child has
        // two fee-payer inputs and is larger than the 1-input anchor child it replaces.
        let low_rate = FeeRateKvb::from_sat_per_vb(2).unwrap();
        tx_sender
            .create_fee_payer_utxo(
                parent.try_to_send_id,
                &parent.tx,
                low_rate,
                Amount::ZERO,
                0,
                Some(Amount::from_sat(10_000)),
            )
            .await
            .unwrap();
        tx_sender
            .create_fee_payer_utxo(
                parent.try_to_send_id,
                &parent.tx,
                low_rate,
                Amount::ZERO,
                1,
                Some(Amount::from_sat(25_000)),
            )
            .await
            .unwrap();
        tx_sender.rpc.mine_blocks(1).await.unwrap();
        tx_sender
            .sync_transaction_confirmations_via_rpc(None)
            .await
            .unwrap();

        // Mine a large external ancestor at 5 sat/vB first, then spend it with the anchor child
        // in the next block (legal under TRUC while the ancestor is confirmed).
        let ancestor_output_amount = Amount::from_sat(100_000);
        let signer_script = tx_sender.signer.address().script_pubkey();
        let ancestor_template = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(vec![0; 10_000]).unwrap(),
                    ),
                },
                TxOut {
                    value: ancestor_output_amount,
                    script_pubkey: signer_script.clone(),
                },
            ],
        };
        let ancestor = tx_sender
            .fund_and_sign_with_wallet(&ancestor_template, FeeRateKvb::from_sat_per_vb(5).unwrap())
            .await
            .unwrap();
        let ancestor_txid = tx_sender.rpc.send_raw_transaction(&ancestor).await.unwrap();
        let ancestor_block = tx_sender.rpc.mine_blocks(1).await.unwrap()[0];

        let ancestor_spendable = crate::SpendableUtxo {
            outpoint: OutPoint::new(ancestor_txid, 1),
            txout: ancestor.output[1].clone(),
        };
        let existing_child = tx_sender
            .build_and_sign_child_tx(
                OutPoint::new(parent.txid, parent.anchor_vout),
                parent.tx.output[parent.anchor_vout as usize].value,
                vec![ancestor_spendable],
                tx_sender.change_script_pubkey.clone(),
                Amount::from_sat(15_000),
            )
            .unwrap();
        tx_sender
            .rpc
            .submit_package(&[&parent.tx, &existing_child], Some(Amount::ZERO), None)
            .await
            .unwrap();
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        // Reorg both blocks: ancestor, parent, and existing_child all return to the mempool,
        // forming one chunk (~6.2 sat/vB) where the surviving ancestor is excluded from
        // existing_child's descendant_vsize and crowded out by our larger 2-input replacement.
        tx_sender
            .rpc
            .invalidate_block(&ancestor_block)
            .await
            .unwrap();
        assert!(tx_is_in_mempool(&tx_sender, ancestor_txid).await);

        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        tx_sender
            .send_cpfp_tx(
                parent.try_to_send_id,
                parent.tx.clone(),
                None,
                FeeRateKvb::from_sat_per_vb(7).unwrap(),
                current_tip_height,
                false,
            )
            .await
            .unwrap();

        assert!(tx_is_in_mempool(&tx_sender, ancestor_txid).await);
        let new_child =
            get_child_spending_anchor(&tx_sender, parent.txid, parent.anchor_vout).await;
        assert_ne!(new_child.compute_txid(), existing_child.compute_txid());
        assert!(new_child.vsize() > existing_child.vsize());
    }

    async fn build_single_plus_anyonecanpay_payout_tx(
        tx_sender: &TxSender,
        parent_fee: Amount,
    ) -> Transaction {
        let funding_outpoint = tx_sender
            .rpc
            .send_to_address(tx_sender.address(), Amount::from_sat(400_000))
            .await
            .unwrap();
        tx_sender.rpc.mine_blocks(1).await.unwrap();
        let funding_txout = tx_sender
            .rpc
            .get_txout_from_outpoint(&funding_outpoint)
            .await
            .unwrap();
        let mut payout_tx = build_zero_fee_parent_tx(
            tx_sender,
            funding_outpoint,
            funding_txout.clone(),
            Amount::ZERO,
        );
        payout_tx.output[0].value -= parent_fee;
        // Re-sign input 0 with SinglePlusAnyoneCanPay, matching WithdrawalUtxo in Payout and
        // OptimisticPayout.
        let mut cache = bitcoin::sighash::SighashCache::new(&mut payout_tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(
                0,
                &bitcoin::sighash::Prevouts::One(0, &funding_txout),
                TapSighashType::SinglePlusAnyoneCanPay,
            )
            .unwrap();
        let signature = tx_sender
            .signer
            .sign_with_tweak_data(sighash, clementine_primitives::TapTweakData::KeyPath(None))
            .unwrap();
        *cache.witness_mut(0).unwrap() = Witness::p2tr_key_spend(&taproot::Signature {
            signature,
            sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
        });
        payout_tx
    }

    #[tokio::test]
    async fn cpfp_single_plus_anyonecanpay_conflict_pauses_above_target_fee_and_replaces_within() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let mut tx_sender = TxSender::new(config).await.unwrap();
        let fee_rate = FeeRateKvb::from_sat_per_kvb(CPFP_TEST_FEE_RATE_SAT_KVB);

        let payout_tx = build_single_plus_anyonecanpay_payout_tx(&tx_sender, Amount::ZERO).await;
        assert!(TxSender::is_single_plus_anyonecanpay_key_path_input(
            &payout_tx.input[0]
        ));

        // Script-path witnesses with SinglePlusAnyoneCanPay (e.g. ReplacementDeposit) must not
        // match the key-path guard.
        let mut script_path_input = payout_tx.input[0].clone();
        script_path_input.witness.push([0x51]);
        assert!(!TxSender::is_single_plus_anyonecanpay_key_path_input(
            &script_path_input
        ));

        let payout_txid = payout_tx.compute_txid();

        let mut dbtx = tx_sender.db.begin_transaction().await.unwrap();
        let try_to_send_id = tx_sender
            .client()
            .insert_try_to_send(&mut dbtx, None, &payout_tx, FeePayingType::CPFP, None, &[])
            .await
            .unwrap();
        tx_sender.db.commit_transaction(dbtx).await.unwrap();

        // Pre-confirm a generous fee-payer UTXO so CPFP would outbid if allowed.
        run_txsender_with_fee_rate(&mut tx_sender, FeeRateKvb::from_sat_per_vb(50).unwrap()).await;
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        // User broadcasts a large low-feerate self-spend on the SinglePlusAnyoneCanPay input.
        let user_conflict = build_spend(
            &tx_sender,
            &[payout_tx.input[0].previous_output],
            100,
            Amount::from_sat(6_000),
        )
        .await;
        let conflict_txid = tx_sender
            .rpc
            .send_raw_transaction(&user_conflict)
            .await
            .unwrap();
        let conflict_fee_rate = calculate_feerate_sat_per_kvb(&tx_sender, &user_conflict).await;
        let below_conflict_fee_rate = FeeRateKvb::from_sat_per_vb(1).unwrap();
        assert!(conflict_fee_rate >= below_conflict_fee_rate.to_sat_per_kvb());
        assert!(conflict_fee_rate < fee_rate.to_sat_per_kvb());

        // When the conflict meets or exceeds our target fee rate, we also pause without recording
        // the target fee rate so stuck-tx bumps cannot ratchet it up.
        run_txsender_with_fee_rate(&mut tx_sender, below_conflict_fee_rate).await;
        let (effective_fee_rate, _) = tx_sender
            .db
            .get_effective_fee_rate(None, try_to_send_id)
            .await
            .unwrap();
        assert_eq!(
            effective_fee_rate, None,
            "above-target SinglePlusAnyoneCanPay conflict must not schedule stuck-tx bumps"
        );

        run_txsender_with_fee_rate(&mut tx_sender, fee_rate).await;

        assert!(
            tx_is_in_mempool(&tx_sender, conflict_txid).await,
            "user self-conflict must remain untouched rather than being outbid"
        );
        assert!(!tx_is_in_mempool(&tx_sender, payout_txid).await);
        let (effective_fee_rate, _) = tx_sender
            .db
            .get_effective_fee_rate(None, try_to_send_id)
            .await
            .unwrap();
        assert_eq!(
            effective_fee_rate,
            None,
            "pausing on a SinglePlusAnyoneCanPay input conflict must not record or ratchet the target fee rate"
        );

        // 21 sat/vB (~5,838 sat) is still below Core's ~6,028 sat PaysForRBF floor: Core rejects
        // the normal-fee replacement and we do not record or ratchet the target fee rate.
        let current_tip_height = tx_sender.rpc.get_current_chain_height().await.unwrap();
        let err = tx_sender
            .send_cpfp_tx(
                try_to_send_id,
                payout_tx.clone(),
                None,
                FeeRateKvb::from_sat_per_vb(21).unwrap(),
                current_tip_height,
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, SendTxError::PackageRejected(_)));
        assert!(tx_is_in_mempool(&tx_sender, conflict_txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, payout_txid).await);
        let (effective_fee_rate, _) = tx_sender
            .db
            .get_effective_fee_rate(None, try_to_send_id)
            .await
            .unwrap();
        assert_eq!(
            effective_fee_rate, None,
            "rejected SinglePlusAnyoneCanPay conflict replacement must not record or ratchet the target fee rate"
        );

        // 22 sat/vB (~6,116 sat) clears Core's ~6,028 sat PaysForRBF floor and improves the
        // diagram, even though the conservative upper bound (~6,406 sat) is higher.
        let replacement_rate = FeeRateKvb::from_sat_per_vb(22).unwrap();
        run_txsender_with_fee_rate(&mut tx_sender, replacement_rate).await;
        assert!(tx_is_in_mempool(&tx_sender, payout_txid).await);
        assert!(!tx_is_in_mempool(&tx_sender, conflict_txid).await);
        let (effective_fee_rate, _) = tx_sender
            .db
            .get_effective_fee_rate(None, try_to_send_id)
            .await
            .unwrap();
        assert_eq!(effective_fee_rate, Some(replacement_rate));
    }
}
