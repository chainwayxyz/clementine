use crate::rpc_errors::{optional_mempool_entry, optional_wallet_transaction};
use crate::TxSender;
use bitcoin::hashes::Hash;
use bitcoin::script::Instruction;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{self, LeafVersion};
use bitcoin::{Address, Amount, ScriptBuf, TapLeafHash, TapSighash, Transaction};
use bitcoin::{Psbt, TxOut, Txid, Witness};
use bitcoincore_rpc::json::{
    BumpFeeOptions, BumpFeeResult, CreateRawTransactionInput, WalletCreateFundedPsbtOutput,
    WalletCreateFundedPsbtOutputs, WalletCreateFundedPsbtResult,
};
use bitcoincore_rpc::RpcApi;
use clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT;
use clementine_errors::SendTxError;
use clementine_primitives::FeeRateKvb;
use clementine_primitives::TapTweakData;
use eyre::Context;
use eyre::{eyre, OptionExt};
use std::str::FromStr;
use tx_sender_types::{RbfSigningInfo, RbfSigningSpendPath, TxMetadata};

use super::Result;

impl TxSender {
    /// Calculates the appropriate fee rate for a Replace-By-Fee (RBF) transaction.
    ///
    /// This method determines the effective fee rate needed to successfully replace
    /// an existing transaction in the mempool. It follows Bitcoin's RBF rules by:
    ///
    /// 1. Retrieving the original transaction and calculating its current fee rate
    /// 2. Ensuring the new fee rate is higher than the original by at least the minimum
    ///    required incremental relay fee
    /// 3. Comparing the calculated minimum bump fee rate with the requested target fee rate
    ///    and selecting the higher of the two
    ///
    /// # Arguments
    /// * `txid` - The transaction ID of the original transaction to be replaced
    /// * `new_feerate` - The target fee rate requested for the replacement transaction
    ///
    /// # Returns
    /// * `Ok(Some(FeeRateKvb))` - The effective fee rate (in satoshis per kvB) to use for the replacement
    /// * `Ok(None)` - If the original transaction already has a higher fee rate than requested
    /// * `Err(...)` - If there was an error retrieving or analyzing the original transaction
    pub async fn calculate_bump_feerate_if_needed(
        &self,
        txid: &Txid,
        new_feerate: FeeRateKvb,
    ) -> Result<Option<FeeRateKvb>> {
        let original_tx = self.rpc.get_tx_of_txid(txid).await.map_err(|e| eyre!(e))?;

        // Calculate original tx fee
        let original_tx_fee = self.get_tx_fee(&original_tx).await.map_err(|e| eyre!(e))?;

        let original_tx_weight = original_tx.weight();

        // Original fee rate calculation according to Bitcoin Core
        // Use sat/kvB to retain precision when converting to sat/vB.
        let original_feerate_sat_per_kvb = FeeRateKvb::from_sat_per_kvb(
            original_tx_fee
                .to_sat()
                .saturating_mul(1000)
                .div_ceil(original_tx_weight.to_vbytes_ceil() as u64),
        );

        // If original feerate is already higher than target, avoid bumping
        if original_feerate_sat_per_kvb >= new_feerate {
            return Ok(None);
        }

        // Get minimum fee increment rate from node for BIP125 compliance. Returned value is in BTC/kvB
        let incremental_fee_rate = self
            .rpc
            .get_network_info()
            .await
            .map_err(|e| eyre!(e))?
            .incremental_fee;
        let incremental_fee_rate_sat_per_kvb = incremental_fee_rate.to_sat();
        let incremental_fee_rate = FeeRateKvb::from_sat_per_kvb(incremental_fee_rate_sat_per_kvb);

        // Use max of target fee rate and original + minimum fee increment rate.
        let min_bump_feerate =
            original_feerate_sat_per_kvb.to_sat_per_kvb() + incremental_fee_rate.to_sat_per_kvb();

        let effective_feerate_sat_per_kvb =
            std::cmp::max(new_feerate.to_sat_per_kvb(), min_bump_feerate);

        Ok(Some(FeeRateKvb::from_sat_per_kvb(
            effective_feerate_sat_per_kvb,
        )))
    }

    /// Whether the node's wallet records `txid`, which `psbtbumpfee` requires.
    ///
    /// When a transaction's own inputs already cover the target fee, and the leftover is below
    /// the dust threshold, Core funds it without adding a wallet input or a change output. The
    /// wallet then never records the transaction, so it can only be replaced by funding its
    /// template again.
    async fn wallet_records_tx(&self, txid: &Txid) -> Result<bool> {
        Ok(optional_wallet_transaction(&self.rpc, txid)
            .await
            .wrap_err_with(|| format!("Failed to look up wallet transaction {txid}"))?
            .is_some())
    }

    pub async fn fill_in_utxo_info(&self, psbt: &mut String) -> Result<()> {
        let mut decoded_psbt = Psbt::from_str(psbt).map_err(|e| eyre!(e))?;
        let tx = decoded_psbt.unsigned_tx.clone();

        for (idx, input) in tx.input.iter().enumerate() {
            let utxo = self
                .rpc
                .get_tx_out(
                    &input.previous_output.txid,
                    input.previous_output.vout,
                    Some(false),
                )
                .await
                .wrap_err("Failed to get UTXO info")?;

            if let Some(utxo) = utxo {
                decoded_psbt.inputs[idx].witness_utxo = Some(TxOut {
                    value: utxo.value,
                    script_pubkey: utxo
                        .script_pub_key
                        .script()
                        .wrap_err("Failed to get script pubkey")?,
                });
            }
        }

        *psbt = decoded_psbt.to_string();

        Ok(())
    }

    fn total_psbt_input_amount(psbt: &Psbt) -> Result<Amount> {
        psbt.inputs
            .iter()
            .enumerate()
            .try_fold(Amount::from_sat(0), |total, (idx, input)| {
                let txout = if let Some(witness_utxo) = &input.witness_utxo {
                    witness_utxo.clone()
                } else if let Some(non_witness_tx) = &input.non_witness_utxo {
                    non_witness_tx
                        .output
                        .get(
                            psbt.unsigned_tx
                                .input
                                .get(idx)
                                .ok_or_eyre("PSBT input index out of bounds")?
                                .previous_output
                                .vout as usize,
                        )
                        .cloned()
                        .ok_or_eyre("Missing prevout for PSBT non-witness input")?
                } else {
                    return Err(eyre!(
                        "Neither witness_utxo nor non_witness_utxo found for PSBT input"
                    )
                    .into());
                };

                total
                    .checked_add(txout.value)
                    .ok_or_eyre("PSBT input amount overflow")
                    .map_err(Into::into)
            })
    }

    /// Given a PSBT with inputs, fill in the existing witnesses from the original tx
    /// This allows us to create a finalized PSBT if
    /// the original tx had SinglePlusAnyoneCanPay signatures.  If the original
    /// tx did not have S+AP, these signatures will be added. The expected behavior is for them to be replaced using RbfSigningInfo.
    ///
    /// # Returns
    /// The PSBT as a base64-encoded string.
    pub async fn copy_witnesses(&self, psbt: String, initial_tx: &Transaction) -> Result<String> {
        let mut decoded_psbt = Psbt::from_str(&psbt).map_err(|e| eyre!(e))?;

        for (idx, input) in initial_tx.input.iter().enumerate() {
            if let Some(sig) = input.witness.nth(0) {
                if sig.len() == 65 && sig[64] == 0x83 {
                    // This is a S+AP signature, copy it over
                    decoded_psbt.inputs[idx].final_script_witness = Some(input.witness.clone());
                }
            }
        }

        Ok(decoded_psbt.to_string())
    }

    pub async fn create_funded_psbt(
        &self,
        tx: &Transaction,
        fee_rate: FeeRateKvb,
    ) -> Result<WalletCreateFundedPsbtResult> {
        // 1. Create a funded PSBT using the wallet
        let create_psbt_opts = bitcoincore_rpc::json::WalletCreateFundedPsbtOptions {
            add_inputs: Some(true), // Let the wallet add its inputs
            include_unsafe: Some(false),
            change_address: None,
            change_position: Some(tx.output.len() as u16), // Add change output at last index (so that SinglePlusAnyoneCanPay signatures stay valid)
            change_type: None,
            include_watching: None,
            lock_unspent: None,
            // Bitcoincore expects BTC/kvbyte for fee_rate
            fee_rate: Some(Amount::from_sat(fee_rate.to_sat_per_kvb())),
            subtract_fee_from_outputs: vec![],
            replaceable: Some(true), // Mark as RBF enabled
            conf_target: None,
            estimate_mode: None,
        };

        let filtered_outputs = tx
            .output
            .iter()
            .map(|out| -> Result<WalletCreateFundedPsbtOutput> {
                if out.script_pubkey.is_op_return() {
                    if let Some(Ok(Instruction::PushBytes(data))) =
                        out.script_pubkey.instructions().last()
                    {
                        return Ok(WalletCreateFundedPsbtOutput::OpReturn(
                            data.as_bytes().to_vec(),
                        ));
                    }
                }
                let address = Address::from_script(&out.script_pubkey, self.network)
                    .wrap_err_with(|| {
                        format!(
                            "Failed to get address for output script {} of tx {}",
                            out.script_pubkey,
                            tx.compute_txid()
                        )
                    })?;
                Ok(WalletCreateFundedPsbtOutput::Spendable(
                    address.to_string(),
                    out.value,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let outputs = WalletCreateFundedPsbtOutputs(filtered_outputs);

        self.rpc
            .wallet_create_funded_psbt(
                &tx.input
                    .iter()
                    .map(|inp| CreateRawTransactionInput {
                        txid: inp.previous_output.txid,
                        vout: inp.previous_output.vout,
                        sequence: Some(inp.sequence.to_consensus_u32()),
                        // give a specific weight if witness is not empty
                        weight: if inp.witness.is_empty() {
                            None
                        } else {
                            Some(inp.segwit_weight().to_wu())
                        },
                    })
                    .collect::<Vec<_>>(),
                outputs,
                Some(i64::from(tx.lock_time.to_consensus_u32())),
                Some(create_psbt_opts),
                None,
            )
            .await
            .wrap_err("Failed to create funded PSBT")
            .map_err(Into::into)
    }
    /// Given a PSBT with inputs that've been signed by the wallet except for our new input,
    /// we have to sign the input with our secret key.
    ///
    /// # Arguments
    /// * `psbt` - The PSBT to sign.
    /// * `rbf_signing_info` - The RBF signing info.
    /// * `cached_leaf_hash` - The cached leaf hash for script path spends.
    ///
    /// # Returns
    /// The signed PSBT as a base64-encoded string.
    pub async fn attempt_sign_psbt(
        &self,
        psbt: String,
        rbf_signing_info: &RbfSigningInfo,
        cached_leaf_hash: Option<TapLeafHash>,
    ) -> Result<String> {
        // Parse the PSBT from string
        let mut decoded_psbt = Psbt::from_str(&psbt).map_err(|e| eyre!(e))?;

        // Ensure we have inputs to sign
        if decoded_psbt.inputs.is_empty() {
            return Err(eyre!("PSBT has no inputs to sign").into());
        }

        let input_index = rbf_signing_info.vout as usize;

        // Get the transaction to calculate the sighash
        let tx = decoded_psbt.unsigned_tx.clone();
        let mut sighash_cache = SighashCache::new(&tx);

        let tap_sighash_type = rbf_signing_info.tap_sighash_type;

        // Calculate the sighash for this input
        // Extract previous outputs from the PSBT
        let prevouts: Vec<bitcoin::TxOut> = decoded_psbt
            .inputs
            .iter()
            .zip(tx.input.iter())
            .map(|(psbt_input, tx_input)| {
                // Try witness_utxo first (for segwit inputs)
                if let Some(witness_utxo) = psbt_input.witness_utxo.clone() {
                    Ok(witness_utxo)
                } else if let Some(ref non_witness_tx) = psbt_input.non_witness_utxo {
                    // For non-segwit inputs, extract the output from the previous transaction
                    let vout = tx_input.previous_output.vout as usize;
                    non_witness_tx
                        .output
                        .get(vout)
                        .cloned()
                        .ok_or_eyre(format!(
                            "Output index {vout} out of bounds in previous transaction",
                        ))
                        .map_err(SendTxError::Other)
                } else {
                    Err(eyre!(
                        "Neither witness_utxo nor non_witness_utxo found for input"
                    ))
                    .map_err(SendTxError::Other)
                }
            })
            .collect::<Result<Vec<_>>>()?;

        let sighash = match &rbf_signing_info.spend_path {
            RbfSigningSpendPath::KeyPath { .. } => sighash_cache
                .taproot_key_spend_signature_hash(
                    input_index,
                    &Prevouts::All(&prevouts),
                    tap_sighash_type,
                )
                .map_err(|e| eyre!("Failed to calculate sighash: {}", e))?,
            RbfSigningSpendPath::ScriptPath { .. } => sighash_cache
                .taproot_script_spend_signature_hash(
                    input_index,
                    &Prevouts::All(&prevouts),
                    match cached_leaf_hash {
                        Some(leaf_hash) => leaf_hash,
                        None => {
                            return Err(eyre!(
                                "Cached leaf hash expected but not found for RBF script spend"
                            )
                            .into())
                        }
                    },
                    tap_sighash_type,
                )
                .map_err(|e| eyre!("Failed to calculate sighash: {}", e))?,
        };

        // Sign the sighash with our signer
        let tweak_data = match &rbf_signing_info.spend_path {
            RbfSigningSpendPath::KeyPath { tweak_merkle_root } => {
                TapTweakData::KeyPath(*tweak_merkle_root)
            }
            RbfSigningSpendPath::ScriptPath { .. } => TapTweakData::ScriptPath,
        };

        let signature = self
            .signer
            .sign_with_tweak_data(sighash, tweak_data)
            .map_err(|e| eyre!("Failed to sign input: {}", e))?;

        let mut witness = Witness::new();
        let taproot_signature = taproot::Signature {
            signature,
            sighash_type: tap_sighash_type,
        };

        match &rbf_signing_info.spend_path {
            RbfSigningSpendPath::KeyPath { .. } => {
                witness.push(taproot_signature.serialize());
                // Add the signature to the PSBT
                decoded_psbt.inputs[input_index].tap_key_sig = Some(taproot_signature);
            }
            RbfSigningSpendPath::ScriptPath {
                control_block,
                script,
            } => {
                witness.push(taproot_signature.serialize());
                witness.push(script.clone());
                witness.push(control_block.clone());
            }
        }

        decoded_psbt.inputs[input_index].final_script_witness = Some(witness);
        // Serialize the signed PSBT back to base64
        Ok(decoded_psbt.to_string())
    }

    fn tx_from_processed_psbt(processed_psbt: &str) -> Result<Transaction> {
        let psbt = Psbt::from_str(processed_psbt).map_err(|e| eyre!(e))?;
        if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
            return Err(eyre!("PSBT input count mismatch").into());
        }

        let mut tx = psbt.unsigned_tx.clone();
        for (idx, input) in tx.input.iter_mut().enumerate() {
            let psbt_input = &psbt.inputs[idx];
            if psbt_input.final_script_witness.is_none() && psbt_input.final_script_sig.is_none() {
                return Err(eyre!("PSBT input {idx} is not finalized").into());
            }
            if let Some(witness) = psbt_input.final_script_witness.clone() {
                input.witness = witness;
            }
            if let Some(sig) = psbt_input.final_script_sig.clone() {
                input.script_sig = sig;
            }
        }

        Ok(tx)
    }

    async fn collect_prevouts(&self, tx: &Transaction) -> Result<Vec<TxOut>> {
        let mut prevouts = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            let txout = self
                .rpc
                .get_txout_from_outpoint(&input.previous_output)
                .await
                .map_err(|e| eyre!(e))?;
            prevouts.push(txout);
        }
        Ok(prevouts)
    }

    fn script_path_sighash(
        &self,
        tx: &Transaction,
        input_index: usize,
        tapscript_hash: TapLeafHash,
        tap_sighash_type: bitcoin::sighash::TapSighashType,
        prevouts: &[TxOut],
    ) -> Result<TapSighash> {
        let mut sighash_cache = SighashCache::new(tx);
        sighash_cache
            .taproot_script_spend_signature_hash(
                input_index,
                &Prevouts::All(prevouts),
                tapscript_hash,
                tap_sighash_type,
            )
            .map_err(|e| eyre!("Failed to calculate script-path sighash: {e}").into())
    }

    fn update_witness_signature(
        &self,
        tx: &mut Transaction,
        input_index: usize,
        sighash: TapSighash,
        tap_sighash_type: bitcoin::sighash::TapSighashType,
    ) -> Result<()> {
        let signature = self
            .signer
            .sign_with_tweak_data(sighash, TapTweakData::ScriptPath)
            .map_err(|e| eyre!("Failed to sign witness for grinding: {e}"))?;

        let input = tx
            .input
            .get_mut(input_index)
            .ok_or_eyre("Input index out of bounds while grinding witness signature")?;

        let reveal_script = input
            .witness
            .nth(1)
            .ok_or_eyre("Reveal witness missing script item at index 1")?
            .to_vec();
        let control_block = input
            .witness
            .nth(2)
            .ok_or_eyre("Reveal witness missing control block item at index 2")?
            .to_vec();

        let mut new_witness = Witness::new();
        new_witness.push(
            taproot::Signature {
                signature,
                sighash_type: tap_sighash_type,
            }
            .serialize(),
        );
        new_witness.push(reveal_script);
        new_witness.push(control_block);
        input.witness = new_witness;

        Ok(())
    }

    /// Re-signs the script-path input of a reveal transaction until its wtxid starts with the
    /// configured prefix.
    async fn grind_reveal_wtxid(
        &self,
        tx: &mut Transaction,
        rbf_signing_info: Option<&RbfSigningInfo>,
        cached_leaf_hash: Option<TapLeafHash>,
        try_to_send_id: u32,
    ) -> Result<()> {
        let Some(RbfSigningInfo {
            vout,
            tap_sighash_type,
            spend_path: RbfSigningSpendPath::ScriptPath { .. },
            ..
        }) = rbf_signing_info
        else {
            return Err(eyre!(
                "wtxid grinding requires script-path RBF signing info to re-sign witness"
            )
            .into());
        };
        let Some(leaf_hash) = cached_leaf_hash else {
            return Err(
                eyre!("Missing cached tapleaf hash for script-path witness grinding").into(),
            );
        };

        let input_index = *vout as usize;
        let prevouts = self.collect_prevouts(tx).await?;
        let sighash =
            self.script_path_sighash(tx, input_index, leaf_hash, *tap_sighash_type, &prevouts)?;
        let mut grind_iterations: u64 = 0;
        while !tx
            .compute_wtxid()
            .as_raw_hash()
            .to_byte_array()
            .starts_with(&self.wtxid_grind_prefix)
        {
            self.update_witness_signature(tx, input_index, sighash, *tap_sighash_type)?;
            grind_iterations = grind_iterations.saturating_add(1);
            if grind_iterations.is_multiple_of(10_000) {
                tracing::debug!(
                    ?try_to_send_id,
                    grind_iterations,
                    "Still grinding wtxid for reveal tx"
                );
            }
        }
        Ok(())
    }

    /// Saves the txid of `tx` as the RBF txid of `try_to_send_id`, then broadcasts `tx`.
    ///
    /// The txid is saved first: a failed broadcast is retried on the next pass, but a broadcast
    /// whose save failed would lose track of the transaction.
    async fn save_and_broadcast_rbf(
        &self,
        try_to_send_id: u32,
        tx: &Transaction,
        initial: bool,
    ) -> Result<Txid> {
        let kind = if initial { "initial" } else { "bumped" };
        let txid = tx.compute_txid();
        self.db
            .save_rbf_txid(None, try_to_send_id, txid)
            .await
            .wrap_err_with(|| format!("Failed to save {kind} RBF txid before broadcast"))?;

        match self.rpc.send_raw_transaction(tx).await {
            Ok(sent_txid) if sent_txid == txid => Ok(txid),
            Ok(sent_txid) => Err(eyre!(
                "send_raw_transaction returned unexpected txid {sent_txid} (expected {txid}) for {kind} RBF tx"
            )
            .into()),
            Err(e) => {
                tracing::debug!(try_to_send_id, "Failed to broadcast RBF tx: {tx:?}");
                Err(eyre::Report::new(e)
                    .wrap_err(format!("send_raw_transaction failed for {kind} RBF tx"))
                    .into())
            }
        }
    }

    /// Reorders PSBT outputs so that the original transaction outputs appear first
    /// in the same order, followed by any newly added outputs (e.g., change outputs).
    ///
    /// This is important for watchtower challenge transactions where the OP_RETURN
    /// output is expected to remain at a specific index.
    pub fn reorder_psbt_outputs(&self, psbt: &mut Psbt, original_tx: &Transaction) -> Result<()> {
        if psbt.unsigned_tx.output.len() != psbt.outputs.len() {
            return Err(SendTxError::Other(eyre!(
                "PSBT outputs length mismatch: unsigned_tx outputs={} psbt outputs={}",
                psbt.unsigned_tx.output.len(),
                psbt.outputs.len()
            )));
        }

        let mut used = vec![false; psbt.unsigned_tx.output.len()];
        let mut new_outputs = Vec::with_capacity(psbt.unsigned_tx.output.len());
        let mut new_psbt_outputs = Vec::with_capacity(psbt.outputs.len());

        for original_out in &original_tx.output {
            let mut found_idx = None;
            for (idx, out) in psbt.unsigned_tx.output.iter().enumerate() {
                if !used[idx]
                    && out.value == original_out.value
                    && out.script_pubkey == original_out.script_pubkey
                {
                    found_idx = Some(idx);
                    break;
                }
            }

            let Some(idx) = found_idx else {
                return Err(SendTxError::Other(eyre!(
                    "Failed to find original output in PSBT"
                )));
            };

            used[idx] = true;
            new_outputs.push(psbt.unsigned_tx.output[idx].clone());
            new_psbt_outputs.push(psbt.outputs[idx].clone());
        }

        for (idx, out) in psbt.unsigned_tx.output.iter().enumerate() {
            if !used[idx] {
                new_outputs.push(out.clone());
                new_psbt_outputs.push(psbt.outputs[idx].clone());
            }
        }

        psbt.unsigned_tx.output = new_outputs;
        psbt.outputs = new_psbt_outputs;

        Ok(())
    }

    /// Restores the template's consensus fields (`version`, `lock_time`, and each template
    /// input's `sequence`) onto `psbt` before signing.
    ///
    /// Bitcoin Core's `psbtbumpfee` creates a fresh v2 transaction with anti-fee-sniping
    /// `nLockTime` and `0xfffffffd` input sequences, which breaks copied
    /// `SIGHASH_SINGLE|ANYONECANPAY` witnesses, CSV sequences, and v3 templates.
    fn restore_template_fields(psbt: &mut Psbt, template_tx: &Transaction) -> Result<()> {
        psbt.unsigned_tx.version = template_tx.version;
        psbt.unsigned_tx.lock_time = template_tx.lock_time;

        for (idx, template_input) in template_tx.input.iter().enumerate() {
            let psbt_input = psbt.unsigned_tx.input.get_mut(idx).ok_or_else(|| {
                SendTxError::Other(eyre!(
                    "PSBT is missing template input {idx} ({})",
                    template_input.previous_output
                ))
            })?;
            if psbt_input.previous_output != template_input.previous_output {
                return Err(SendTxError::Other(eyre!(
                    "PSBT input {idx} ({}) does not match template input ({})",
                    psbt_input.previous_output,
                    template_input.previous_output
                )));
            }
            psbt_input.sequence = template_input.sequence;
        }

        Ok(())
    }

    /// Calculates a transaction fee without panicking on malformed amount totals.
    fn calculate_tx_fee(
        input_values: impl IntoIterator<Item = Amount>,
        output_values: impl IntoIterator<Item = Amount>,
    ) -> Result<Amount> {
        let inputs = input_values
            .into_iter()
            .try_fold(Amount::ZERO, |total, value| {
                total
                    .checked_add(value)
                    .ok_or(SendTxError::TransactionInputValueOverflow)
            })?;
        let outputs = output_values
            .into_iter()
            .try_fold(Amount::ZERO, |total, value| {
                total
                    .checked_add(value)
                    .ok_or(SendTxError::TransactionOutputValueOverflow)
            })?;

        inputs
            .checked_sub(outputs)
            .ok_or(SendTxError::TransactionOutputsExceedInputs { inputs, outputs })
    }

    pub async fn get_tx_fee(&self, tx: &Transaction) -> Result<Amount> {
        let mut input_values = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            input_values.push(
                self.rpc
                    .get_txout_from_outpoint(&input.previous_output)
                    .await
                    .map_err(|e| eyre!(e))?
                    .value,
            );
        }

        Self::calculate_tx_fee(input_values, tx.output.iter().map(|output| output.value))
    }

    /// Sends or bumps a transaction using the Replace-By-Fee (RBF) strategy.
    ///
    /// It interacts with the database to track the latest RBF attempt (`last_rbf_txid`).
    ///
    /// # Logic:
    /// 1.  **Check for Existing RBF Tx:** Retrieves RBF txids for the `try_to_send_id` and
    ///     selects the most recent one still in the mempool.
    /// 2.  **Bump Existing Tx:** If a mempool tx exists, it calls `rpc.psbt_bump_fee`.
    ///     - This internally uses the Bitcoin Core `psbtbumpfee` RPC.
    ///     - We then sign the inputs that we can using our Actor and have the wallet sign the rest.
    ///
    /// 3.  **Send Initial RBF Tx:** If no RBF tx is found in the mempool:
    ///     - `create_funded_psbt` (Bitcoin Core `walletcreatefundedpsbt`) lets the wallet add
    ///       inputs and change, sets the fee from `fee_rate`, and marks the transaction replaceable.
    ///     - We sign the inputs that we can using our Actor and have the wallet sign the rest.
    /// 4.  **Save, then broadcast:** A reveal transaction is first re-signed until its wtxid has
    ///     the required prefix. Then `save_and_broadcast_rbf` saves the txid as the latest RBF
    ///     txid and broadcasts it with `send_raw_transaction`.
    ///
    /// # Arguments
    /// * `try_to_send_id` - The database ID tracking this send attempt.
    /// * `tx` - The original transaction intended for RBF (used only on the first attempt).
    /// * `tx_metadata` - Optional metadata associated with the transaction.
    /// * `fee_rate` - The target fee rate for the RBF replacement.
    /// * `rebroadcast` - If true, resubmit an already-sufficient mempool tx to trigger a Core re-relay.
    #[tracing::instrument(skip_all, fields(try_to_send_id, tx_meta=?tx_metadata))]
    #[allow(clippy::too_many_arguments)]
    pub async fn send_rbf_tx(
        &self,
        try_to_send_id: u32,
        mut tx: Transaction,
        tx_metadata: Option<TxMetadata>,
        mut fee_rate: FeeRateKvb,
        rbf_signing_info: Option<RbfSigningInfo>,
        current_tip_height: u32,
        needs_wtxid_grind: bool,
        rebroadcast: bool,
    ) -> Result<()> {
        tracing::debug!(?tx_metadata, "Sending RBF tx",);

        tracing::debug!(?try_to_send_id, "Attempting to send.");

        let rbf_txids = self
            .db
            .list_rbf_txids_for_id(None, try_to_send_id)
            .await
            .wrap_err("Failed to list RBF txids")?;

        // We check all bumps here but technically as wallet bumpfee rpcs do not use unsafe utxos, if the last rbf txid is
        // evicted all should be evicted as well. Only while funding the first rbf tx can unsafe outputs be used.
        let mut bump_from_txid = None;
        for txid in rbf_txids {
            if optional_mempool_entry(&self.rpc, &txid)
                .await
                .wrap_err_with(|| format!("Failed to get mempool entry for {txid}"))?
                .is_some()
            {
                bump_from_txid = Some(txid);
                break;
            }

            if let Some(tx_info) = optional_wallet_transaction(&self.rpc, &txid)
                .await
                .wrap_err_with(|| format!("Failed to get wallet transaction {txid}"))?
            {
                if tx_info.info.blockhash.is_some() && tx_info.info.confirmations > 0 {
                    tracing::debug!(
                        ?try_to_send_id,
                        "RBF tx {txid} already confirmed, skipping bump"
                    );
                    return Ok(());
                }
            }
        }

        // A transaction the wallet does not record cannot be bumped with psbtbumpfee, so fund its template again
        // at the replacement fee rate. That funding needs more input value than the target the
        // transaction was first funded for, so Core has to attach a wallet UTXO this time, and
        // every later bump can use `psbtbumpfee`.
        if let Some(txid) = bump_from_txid {
            if !self.wallet_records_tx(&txid).await? {
                let Some(replacement_fee_rate) = self
                    .calculate_bump_feerate_if_needed(&txid, fee_rate)
                    .await?
                else {
                    if rebroadcast {
                        self.rebroadcast_existing_tx(txid).await;
                    }
                    return Ok(());
                };
                tracing::debug!(
                    ?try_to_send_id,
                    "RBF tx {txid} is not in the wallet; re-funding its template to replace it"
                );
                fee_rate = replacement_fee_rate;
                bump_from_txid = None;
            }
        }

        // cache the leaf hash for script path spends
        let cached_leaf_hash = match &rbf_signing_info {
            Some(rbf_signing_info) => match &rbf_signing_info.spend_path {
                RbfSigningSpendPath::ScriptPath { script, .. } => Some(TapLeafHash::from_script(
                    ScriptBuf::from_bytes(script.clone()).as_script(),
                    LeafVersion::TapScript,
                )),
                _ => None,
            },
            None => None,
        };

        let effective_feerate = if let Some(bump_from_txid) = bump_from_txid {
            tracing::debug!(
                ?try_to_send_id,
                "Attempting to bump fee for txid {bump_from_txid} using psbt_bump_fee"
            );

            let effective_feerate = self
                .calculate_bump_feerate_if_needed(&bump_from_txid, fee_rate)
                .await?;

            let Some(effective_feerate) = effective_feerate else {
                tracing::debug!(
                    ?try_to_send_id,
                    "Original tx feerate already higher than target ({} sat/vB), skipping bump",
                    fee_rate.to_sat_per_vb_ceil()
                );
                if rebroadcast {
                    self.rebroadcast_existing_tx(bump_from_txid).await;
                }
                return Ok(());
            };

            let psbt_bump_opts = BumpFeeOptions {
                conf_target: None, // Use fee_rate instead
                fee_rate: Some(bitcoincore_rpc::json::FeeRate::per_kvbyte(
                    Amount::from_sat(effective_feerate.to_sat_per_kvb()),
                )),
                replaceable: Some(true), // Ensure the bumped tx is also replaceable
                estimate_mode: None,
                // Our rust-bitcoincore-rpc fork requests version 0 when this is None on Core 32+,
                // and omits it on older Core, which rejects this option.
                psbt_version: None,
            };

            let bump_result = self
                .rpc
                .psbt_bump_fee(&bump_from_txid, Some(&psbt_bump_opts))
                .await;

            let mut bumped_psbt = match bump_result {
                Err(e) => {
                    // Check for common errors indicating the tx is already confirmed or spent
                    if e.to_string().contains("Transaction already in block chain") {
                        tracing::debug!(
                            ?try_to_send_id,
                            "RBF bump failed for {bump_from_txid}, likely confirmed or spent: {e}"
                        );
                        // No need to return error, just log and proceed
                        return Ok(());
                    }
                    return Err(eyre::Report::new(e).wrap_err("psbt_bump_fee failed").into());
                }
                Ok(BumpFeeResult {
                    psbt: Some(psbt), ..
                }) => psbt,
                Ok(BumpFeeResult { errors, .. }) if !errors.is_empty() => {
                    return Err(eyre!("psbt_bump_fee failed: {}", errors.join(", ")).into());
                }
                Ok(BumpFeeResult { psbt: None, .. }) => {
                    return Err(eyre!("psbt_bump_fee returned no psbt").into());
                }
            };

            self.fill_in_utxo_info(&mut bumped_psbt)
                .await
                .wrap_err("Failed to fill in utxo info")?;

            let bumped_psbt = self
                .copy_witnesses(bumped_psbt, &tx)
                .await
                .wrap_err("Failed to fill SAP signatures")?;

            let mut unsigned_psbt = Psbt::from_str(&bumped_psbt).map_err(|e| eyre!(e))?;

            self.reorder_psbt_outputs(&mut unsigned_psbt, &tx)
                .wrap_err("Failed to reorder bumped PSBT outputs")?;
            Self::restore_template_fields(&mut unsigned_psbt, &tx)
                .wrap_err("Failed to restore template fields on bumped PSBT")?;
            let bumped_psbt = unsigned_psbt.to_string();

            // Wallet first pass only once. We rely on the node's wallet here because psbt_bump_fee may add wallet inputs.
            let process_result = self
                .rpc
                .wallet_process_psbt(&bumped_psbt, Some(true), None, None)
                .await;

            let processed_psbt = match process_result {
                Ok(res) if res.complete => res.psbt,
                Ok(res) => {
                    let Some(rbf_signing_info) = &rbf_signing_info else {
                        return Err(eyre!(
                            "RBF signing info is required for non SighashSingle RBF txs"
                        )
                        .into());
                    };
                    self.attempt_sign_psbt(res.psbt, rbf_signing_info, cached_leaf_hash)
                        .await?
                }
                Err(e) => {
                    return Err(eyre::Report::new(e)
                        .wrap_err("Failed to process bumped RBF PSBT")
                        .into());
                }
            };

            let mut final_tx = Self::tx_from_processed_psbt(&processed_psbt)
                .wrap_err("Failed to deserialize bumped RBF PSBT")?;

            if needs_wtxid_grind {
                self.grind_reveal_wtxid(
                    &mut final_tx,
                    rbf_signing_info.as_ref(),
                    cached_leaf_hash,
                    try_to_send_id,
                )
                .await?;
            }

            let sent_txid = self
                .save_and_broadcast_rbf(try_to_send_id, &final_tx, false)
                .await?;
            tracing::debug!(
                ?try_to_send_id,
                "RBF tx {bump_from_txid} successfully bumped and sent as {sent_txid}"
            );

            effective_feerate
        } else {
            tracing::debug!(
                ?try_to_send_id,
                "Funding initial RBF tx using PSBT workflow"
            );

            // for accurate fee calculation, fill in the witness with dummy data if its empty
            if let Some(rbf_signing_info) = &rbf_signing_info {
                let vout = rbf_signing_info.vout as usize;
                let input_count = tx.input.len();
                let input = tx.input.get_mut(vout).ok_or_else(|| {
                    SendTxError::from(eyre!(
                        "Input at vout {} given in RBF signing info does not exist in transaction (has {} inputs)",
                        vout,
                        input_count
                    ))
                })?;
                if input.witness.is_empty() {
                    match &rbf_signing_info.spend_path {
                        RbfSigningSpendPath::KeyPath { .. } => {
                            input.witness = Witness::from_slice(&[&[0u8; 65]]);
                        }
                        RbfSigningSpendPath::ScriptPath {
                            script,
                            control_block,
                        } => {
                            let mut witness = Witness::new();
                            witness.push([0u8; 65]);
                            witness.push(script.clone());
                            witness.push(control_block.clone());
                            input.witness = witness;
                        }
                    }
                }
            }

            let mut added_dummy_output = false;
            // if the tx has no outputs, btc core wallet fund transaction will fail, so we add a dummy output
            // which we will remove later to save on fees.
            if tx.output.is_empty() {
                tx.output.push(TxOut {
                    value: NON_EPHEMERAL_ANCHOR_AMOUNT,
                    script_pubkey: clementine_utils::address::p2a_anchor_script(),
                });
                added_dummy_output = true;
            }

            let create_result = self.create_funded_psbt(&tx, fee_rate).await?;

            let mut funded_psbt_str = create_result.psbt;

            self.fill_in_utxo_info(&mut funded_psbt_str)
                .await
                .wrap_err("Failed to fill in utxo info")?;

            funded_psbt_str = self
                .copy_witnesses(funded_psbt_str, &tx)
                .await
                .wrap_err("Failed to copy witnesses")?;

            let mut funded_psbt = Psbt::from_str(&funded_psbt_str).map_err(|e| eyre!(e))?;
            if added_dummy_output {
                if funded_psbt.unsigned_tx.output.len() == 1 {
                    // When the existing non-wallet inputs already cover the tx, Core may keep the
                    // temporary dummy output and skip creating change. Convert that dummy output
                    // into the real wallet-owned change output instead of requiring wallet inputs.
                    let total_input_amount = Self::total_psbt_input_amount(&funded_psbt)?;
                    let mut self_funded_tx = tx.clone();
                    self_funded_tx.output = vec![TxOut {
                        value: Amount::from_sat(0),
                        script_pubkey: self.change_script_pubkey.clone(),
                    }];
                    funded_psbt.unsigned_tx.output[0].script_pubkey =
                        self.change_script_pubkey.clone();
                    funded_psbt.unsigned_tx.output[0].value = Amount::from_sat(0);

                    let required_fee = fee_rate
                        .fee_wu(self_funded_tx.weight())
                        .ok_or_eyre(format!(
                            "Fee overflow occurred for self-funded reveal: current fee rate: {fee_rate}",
                        ))?;
                    let change_value = total_input_amount
                        .checked_sub(required_fee)
                        .ok_or_eyre(format!(
                            "Self-funded reveal input amount {total_input_amount} is insufficient for required fee {required_fee}",
                        ))?;

                    if change_value < self.change_script_pubkey.minimal_non_dust() {
                        return Err(eyre!(
                            "Self-funded reveal change output {change_value} is below dust threshold {}",
                            self.change_script_pubkey.minimal_non_dust()
                        )
                        .into());
                    }

                    funded_psbt.unsigned_tx.output[0].value = change_value;
                } else {
                    // we delete the first output which is the dummy output we added earlier
                    // we also adjust the amount of the change output to compensate for removal of the dummy output.
                    let dummy_output_weight = funded_psbt.unsigned_tx.output[0].weight();
                    let dummy_output_value = funded_psbt.unsigned_tx.output[0].value;
                    let needed_fee_for_dummy_output = fee_rate.fee_wu(dummy_output_weight).ok_or_eyre(format!("Fee overflow occurred for dummy output: current fee rate: {fee_rate}, dummy_output_weight: {dummy_output_weight}"))?;
                    funded_psbt.unsigned_tx.output.remove(0);
                    funded_psbt.outputs.remove(0);
                    funded_psbt
                        .unsigned_tx
                        .output
                        .last_mut()
                        .expect("Change output should exist")
                        .value += needed_fee_for_dummy_output + dummy_output_value;
                }
            } else {
                // fund transaction shouldn't reorder but keep it here in case it does
                self.reorder_psbt_outputs(&mut funded_psbt, &tx)
                    .wrap_err("Failed to reorder initial PSBT outputs")?;
            }
            // Preserve consensus fields from the caller's template before signing.
            Self::restore_template_fields(&mut funded_psbt, &tx)
                .wrap_err("Failed to restore template fields on initial PSBT")?;
            tracing::debug!(
                try_to_send_id,
                "Successfully created initial RBF PSBT with fee {}",
                create_result.fee
            );

            let mut psbt = funded_psbt.to_string();

            // 2. Process the PSBT once (wallet signs its own inputs)
            let process_result = self
                .rpc
                .wallet_process_psbt(&psbt, Some(true), None, None)
                .await
                .wrap_err("Failed to process initial RBF PSBT")?;

            if let Some(rbf_signing_info) = &rbf_signing_info {
                psbt = self
                    .attempt_sign_psbt(process_result.psbt, rbf_signing_info, cached_leaf_hash)
                    .await
                    .wrap_err("Failed to sign initial RBF PSBT")?;
            } else {
                psbt = process_result.psbt;
            }

            tracing::debug!(try_to_send_id, "Successfully processed initial RBF PSBT");

            let mut final_tx = Self::tx_from_processed_psbt(&psbt)
                .wrap_err("Failed to deserialize initial RBF PSBT")?;

            if needs_wtxid_grind {
                self.grind_reveal_wtxid(
                    &mut final_tx,
                    rbf_signing_info.as_ref(),
                    cached_leaf_hash,
                    try_to_send_id,
                )
                .await?;
            }

            let sent_txid = self
                .save_and_broadcast_rbf(try_to_send_id, &final_tx, true)
                .await?;
            tracing::debug!(
                try_to_send_id,
                "Successfully sent initial RBF tx with txid {sent_txid}"
            );

            fee_rate
        };

        self.db
            .update_effective_fee_rate(None, try_to_send_id, effective_feerate, current_tip_height)
            .await
            .wrap_err("Failed to update effective fee rate")?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, Sequence, TapSighashType, TxIn};
    use tx_sender_types::FeePayingType;

    use crate::task::TxSenderTaskInternal;
    use crate::test_utils::{create_test_environment, lock_wallet_utxos, WithProcessCleanup};

    #[test]
    fn transaction_fee_arithmetic_rejects_invalid_amounts() {
        assert_eq!(
            TxSender::calculate_tx_fee(
                [Amount::from_sat(100)],
                [Amount::from_sat(40), Amount::from_sat(10)],
            )
            .unwrap(),
            Amount::from_sat(50)
        );
        assert!(matches!(
            TxSender::calculate_tx_fee([Amount::from_sat(100)], [Amount::from_sat(101)]),
            Err(SendTxError::TransactionOutputsExceedInputs { .. })
        ));
        assert!(matches!(
            TxSender::calculate_tx_fee([Amount::MAX, Amount::ONE_SAT], std::iter::empty()),
            Err(SendTxError::TransactionInputValueOverflow)
        ));
        assert!(matches!(
            TxSender::calculate_tx_fee(std::iter::empty(), [Amount::MAX, Amount::ONE_SAT]),
            Err(SendTxError::TransactionOutputValueOverflow)
        ));
    }

    #[test]
    fn rejects_partially_finalized_psbt() {
        let unsigned_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![],
        };
        let psbt = Psbt::from_unsigned_tx(unsigned_tx).expect("valid unsigned PSBT");

        let err = TxSender::tx_from_processed_psbt(&psbt.to_string())
            .expect_err("PSBT with an unfinalized input must be rejected");

        assert!(err.to_string().contains("PSBT input 0 is not finalized"));
    }

    fn key_path_rbf_info() -> RbfSigningInfo {
        RbfSigningInfo::new(
            0,
            RbfSigningSpendPath::KeyPath {
                tweak_merkle_root: None,
            },
            TapSighashType::Default,
        )
    }

    async fn setup_rbf_sender() -> (TxSender, WithProcessCleanup) {
        let (config, _db, node) = create_test_environment(true, true).await;
        let sender = TxSender::new(config).await.unwrap();
        (sender, node.unwrap())
    }

    async fn create_rbf_tx(sender: &TxSender, requires_funding: bool) -> Transaction {
        create_rbf_tx_with_fields(
            sender,
            requires_funding,
            Version::TWO,
            LockTime::ZERO,
            Sequence::ENABLE_RBF_NO_LOCKTIME,
        )
        .await
    }

    async fn create_rbf_tx_with_fields(
        sender: &TxSender,
        requires_funding: bool,
        version: Version,
        lock_time: LockTime,
        sequence: Sequence,
    ) -> Transaction {
        let amount = Amount::from_sat(100_000);
        let outpoint = sender
            .rpc
            .send_to_address(sender.address(), amount)
            .await
            .unwrap();
        sender.rpc.mine_blocks(1).await.unwrap();
        let prevout = sender.rpc.get_txout_from_outpoint(&outpoint).await.unwrap();
        let sighash_type = if requires_funding {
            TapSighashType::Default
        } else {
            TapSighashType::SinglePlusAnyoneCanPay
        };
        let mut tx = Transaction {
            version,
            lock_time,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: if requires_funding {
                    amount
                } else {
                    amount - Amount::from_sat(1_000)
                },
                script_pubkey: sender.address().script_pubkey(),
            }],
        };
        let sighash = SighashCache::new(&tx)
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&[prevout]), sighash_type)
            .unwrap();
        let signature = sender
            .signer
            .sign_with_tweak_data(sighash, TapTweakData::KeyPath(None))
            .unwrap();
        tx.input[0].witness = Witness::p2tr_key_spend(&taproot::Signature {
            signature,
            sighash_type,
        });
        tx
    }

    async fn enqueue(
        sender: &TxSender,
        tx: &Transaction,
        fee_type: FeePayingType,
        rbf_info: Option<RbfSigningInfo>,
    ) -> u32 {
        let mut dbtx = sender.db.begin_transaction().await.unwrap();
        let id = sender
            .client()
            .insert_try_to_send(&mut dbtx, None, tx, fee_type, rbf_info, &[])
            .await
            .unwrap();
        sender.db.commit_transaction(dbtx).await.unwrap();
        id
    }

    async fn send_rbf(
        sender: &TxSender,
        id: u32,
        tx: &Transaction,
        fee_rate: FeeRateKvb,
        rbf_info: Option<RbfSigningInfo>,
    ) -> Transaction {
        let tip = sender.rpc.get_current_chain_height().await.unwrap();
        sender
            .send_rbf_tx(id, tx.clone(), None, fee_rate, rbf_info, tip, false, false)
            .await
            .unwrap();
        let txid = sender
            .db
            .get_last_rbf_txid(None, id)
            .await
            .unwrap()
            .unwrap();
        sender.rpc.get_tx_of_txid(&txid).await.unwrap()
    }

    #[tokio::test]
    async fn rbf_resigns_owned_input_when_adding_funding() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx(&sender, true).await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, Some(key_path_rbf_info())).await;

        let sent = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(10).unwrap(),
            Some(key_path_rbf_info()),
        )
        .await;

        assert_eq!(sent.input.len(), 2);
    }

    #[tokio::test]
    async fn rbf_preserves_anyone_can_pay_signature_without_signing_info() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx_with_fields(
            &sender,
            false,
            Version(3),
            LockTime::from_consensus(1),
            Sequence::from_height(1),
        )
        .await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, None).await;

        let initial = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(10).unwrap(),
            None,
        )
        .await;
        assert_eq!(initial.version, tx.version);
        assert_eq!(initial.lock_time, tx.lock_time);
        assert_eq!(initial.input[0].sequence, tx.input[0].sequence);
        assert!(sender
            .wallet_records_tx(&initial.compute_txid())
            .await
            .unwrap());

        let bumped = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(20).unwrap(),
            None,
        )
        .await;
        assert_ne!(bumped.compute_txid(), initial.compute_txid());
        assert_eq!(bumped.version, tx.version);
        assert_eq!(bumped.lock_time, tx.lock_time);
        assert_eq!(bumped.input[0].sequence, tx.input[0].sequence);
    }

    #[tokio::test]
    async fn rbf_bumps_sent_transaction() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx(&sender, true).await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, Some(key_path_rbf_info())).await;
        let initial = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(10).unwrap(),
            Some(key_path_rbf_info()),
        )
        .await;

        let bumped = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(20).unwrap(),
            Some(key_path_rbf_info()),
        )
        .await;

        assert_ne!(initial.compute_txid(), bumped.compute_txid());
    }

    /// A transaction that pays its fee from its own inputs leaves the node's wallet with no input
    /// or output in it, so the wallet does not record it and `psbtbumpfee` cannot replace it. It
    /// must still be replaced by funding its template again, and must be left alone for as long
    /// as it already pays the target fee rate.
    #[tokio::test]
    async fn rbf_replaces_tx_the_wallet_does_not_record() {
        let (sender, _node) = setup_rbf_sender().await;
        // Pays a 1000 sat fee out of its own input, about 9 sat/vB over the 1-in 1-out template.
        let tx = create_rbf_tx(&sender, false).await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, None).await;

        let self_paid_txid = sender.rpc.send_raw_transaction(&tx).await.unwrap();
        sender
            .db
            .save_rbf_txid(None, id, self_paid_txid)
            .await
            .unwrap();
        assert!(
            !sender.wallet_records_tx(&self_paid_txid).await.unwrap(),
            "the wallet must not record a transaction it has no input or output in"
        );

        let unchanged = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(5).unwrap(),
            None,
        )
        .await;
        assert_eq!(
            unchanged.compute_txid(),
            self_paid_txid,
            "a transaction already paying the target fee rate must be left in the mempool"
        );

        let replacement = send_rbf(
            &sender,
            id,
            &tx,
            FeeRateKvb::from_sat_per_vb(30).unwrap(),
            None,
        )
        .await;
        assert_ne!(
            replacement.compute_txid(),
            self_paid_txid,
            "a transaction below the target fee rate must be replaced"
        );
        assert!(
            replacement.input.len() > tx.input.len(),
            "the replacement must spend a wallet UTXO so later bumps can use psbtbumpfee"
        );
        assert!(
            sender
                .wallet_records_tx(&replacement.compute_txid())
                .await
                .unwrap(),
            "the wallet must record the replacement"
        );
    }

    #[tokio::test]
    async fn no_funding_send_is_idempotent() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx(&sender, false).await;
        let id = enqueue(&sender, &tx, FeePayingType::NoFunding, None).await;

        sender
            .send_no_funding_tx(id, tx.clone(), None)
            .await
            .unwrap();
        sender
            .send_no_funding_tx(id, tx.clone(), None)
            .await
            .unwrap();
        sender.rpc.get_tx_of_txid(&tx.compute_txid()).await.unwrap();
    }

    #[tokio::test]
    async fn task_sends_queued_rbf() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx(&sender, false).await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, Some(key_path_rbf_info())).await;

        TxSenderTaskInternal::new(sender.clone())
            .run_once()
            .await
            .unwrap();

        let txid = sender
            .db
            .get_last_rbf_txid(None, id)
            .await
            .unwrap()
            .unwrap();
        sender.rpc.get_tx_of_txid(&txid).await.unwrap();
    }

    /// A tx that the wallet cannot fund fails the pass at its end, grouped under insufficient
    /// wallet funds, and keeps the wallet error as its last error.
    #[tokio::test]
    async fn task_reports_insufficient_wallet_funds() {
        let (sender, _node) = setup_rbf_sender().await;
        let tx = create_rbf_tx(&sender, true).await;
        let id = enqueue(&sender, &tx, FeePayingType::RBF, Some(key_path_rbf_info())).await;
        lock_wallet_utxos(&sender).await;

        let err = TxSenderTaskInternal::new(sender.clone())
            .run_once()
            .await
            .expect_err("a tx the wallet cannot fund must fail the pass");

        assert!(
            err.to_string()
                .contains(&format!("insufficient wallet funds: {id}")),
            "unexpected error: {err}"
        );
        let last_error = sender.last_errors.get(id);
        assert!(
            last_error
                .as_ref()
                .is_some_and(|error| error.contains("code: -4")
                    && error.contains(r#"{"method":"walletcreatefundedpsbt"}"#)),
            "unexpected last error: {last_error:?}"
        );
    }

    #[tokio::test]
    async fn target_fee_rate_enforces_increment_and_cap() {
        let (mut config, _db, _node) = create_test_environment(true, true).await;
        config.limits.min_bump_kvb = 0;
        let hard_cap = FeeRateKvb::from_sat_per_vb(config.limits.fee_rate_hard_cap).unwrap();
        let sender = TxSender::new(config).await.unwrap();
        let previous = FeeRateKvb::from_sat_per_vb(10).unwrap();
        let incremental = sender
            .rpc
            .get_network_info()
            .await
            .unwrap()
            .incremental_fee
            .to_sat();

        let requested = FeeRateKvb::from_sat_per_kvb(previous.to_sat_per_kvb() + 1);
        assert_eq!(
            sender
                .calculate_target_fee_rate(Some(previous), requested, Some(100), 100)
                .await
                .unwrap(),
            FeeRateKvb::from_sat_per_kvb(previous.to_sat_per_kvb() + incremental)
        );
        assert_eq!(
            sender
                .calculate_target_fee_rate(Some(previous), previous, Some(90), 100)
                .await
                .unwrap(),
            FeeRateKvb::from_sat_per_kvb(previous.to_sat_per_kvb() * 5 / 4)
        );
        assert_eq!(
            sender
                .calculate_target_fee_rate(
                    Some(FeeRateKvb::from_sat_per_vb(90).unwrap()),
                    FeeRateKvb::from_sat_per_vb(200).unwrap(),
                    Some(90),
                    100,
                )
                .await
                .unwrap(),
            hard_cap
        );
    }
}
