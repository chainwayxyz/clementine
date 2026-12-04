//! Sweeps released outputs back to the wallet.
//!
//! Fee payers of finalized rows and dropped Citrea commit outputs are locked to the tx-sender
//! key, but nothing will spend them any more. Once per block, the sweep spends the confirmed
//! ones that are worth their input fee to the wallet change script. It forgets an output once
//! its spend is final, or 14 days after release if Core still has no record of the output, as
//! happens with replaced or evicted transactions.

use crate::db::tx_sender::ReleasedOutput;
use crate::signer::SECP;
use crate::{TxSender, P2TR_KEY_SPEND_INPUT_WEIGHT};
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, TapNodeHash, Transaction, TxIn, TxOut, Witness,
};
use bitcoincore_rpc::json::GetTxSpendingPrevoutOptions;
use bitcoincore_rpc::RpcApi;
use clementine_primitives::FeeRateKvb;
use eyre::{Context, OptionExt};
use std::collections::HashMap;

/// An output is swept only when it is worth this many times the fee of spending it, so small
/// outputs wait for lower fee rates instead of paying mostly fees.
const MIN_VALUE_TO_INPUT_FEE_RATIO: u64 = 10;

/// Inputs per sweep tx, well below the about 1,700 inputs that reach Core's standard weight
/// limit. Later sweeps take the rest, since the outputs of a pending sweep are skipped.
const MAX_SWEEP_INPUTS: usize = 500;

/// A released output that is ready to be swept.
struct SweepInput {
    outpoint: OutPoint,
    txout: TxOut,
    merkle_root: Option<TapNodeHash>,
}

impl TxSender {
    /// Spends the released outputs that are worth their input fee to the wallet, and forgets
    /// the released outputs that no longer need sweeping.
    pub(crate) async fn sweep_released_outputs(&self, fee_rate: FeeRateKvb) -> eyre::Result<()> {
        let released = self.db.list_released_outputs(None).await?;
        if released.is_empty() {
            return Ok(());
        }

        let (sweepable, done) = self.check_released_outputs(&released).await?;
        self.db.delete_released_outputs(None, &done).await?;

        let min_value = fee_rate
            .fee_wu(P2TR_KEY_SPEND_INPUT_WEIGHT)
            .and_then(|input_fee| input_fee.checked_mul(MIN_VALUE_TO_INPUT_FEE_RATIO))
            .ok_or_eyre("Sweep minimum input value overflow")?;
        let inputs = sweepable
            .into_iter()
            .filter(|input| input.txout.value >= min_value)
            .take(MAX_SWEEP_INPUTS)
            .collect::<Vec<_>>();

        let Some(sweep_tx) = self.build_sweep_tx(&inputs, fee_rate)? else {
            return Ok(());
        };
        // A failed sweep is tried again on the next block.
        match self.rpc.send_raw_transaction(&sweep_tx).await {
            Ok(txid) => tracing::info!(
                %txid,
                input_count = inputs.len(),
                "Swept released tx-sender outputs to the wallet"
            ),
            Err(e) => tracing::warn!(error = %e, "Failed to broadcast sweep transaction"),
        }
        Ok(())
    }

    /// Splits `released` into outputs that are ready to sweep and outputs that no longer need
    /// tracking: those with a final spend, and expired ones whose creating tx is not known to
    /// Core. The other outputs wait for a later block.
    async fn check_released_outputs(
        &self,
        released: &[ReleasedOutput],
    ) -> eyre::Result<(Vec<SweepInput>, Vec<OutPoint>)> {
        let outpoints = released
            .iter()
            .map(|output| output.outpoint)
            .collect::<Vec<_>>();
        let options = GetTxSpendingPrevoutOptions {
            mempool_only: Some(false),
            return_spending_tx: Some(false),
        };
        // Maps each spent output to the block of its spender, `None` for a mempool spender.
        let spend_blocks: HashMap<_, _> = self
            .rpc
            .get_tx_spending_prevouts(&outpoints, Some(&options))
            .await
            .wrap_err("Failed to look up spenders of released outputs")?
            .into_iter()
            .filter(|spender| spender.spending_txid.is_some())
            .map(|spender| (spender.outpoint(), spender.blockhash))
            .collect();

        let mut block_cache = HashMap::new();
        let mut sweepable = Vec::new();
        let mut done = Vec::new();
        for output in released {
            let outpoint = output.outpoint;
            match spend_blocks.get(&outpoint) {
                Some(Some(blockhash)) => {
                    let block = self
                        .rpc
                        .active_block_info_cached(&mut block_cache, *blockhash)
                        .await?;
                    if block.is_some_and(|block| block.confirmations >= self.finality_depth) {
                        done.push(outpoint);
                    }
                    continue;
                }
                // Spent in the mempool, for example by an earlier sweep.
                Some(None) => continue,
                None => {}
            }

            let utxo = self
                .rpc
                .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
                .await
                .wrap_err_with(|| format!("Failed to look up released output {outpoint}"))?;
            let Some(utxo) = utxo else {
                if output.is_expired {
                    done.push(outpoint);
                }
                continue;
            };
            // An unconfirmed creating tx can still be replaced or dropped.
            if utxo.confirmations == 0 {
                continue;
            }

            let script_pubkey = utxo
                .script_pub_key
                .script()
                .wrap_err("Failed to parse script pubkey from gettxout")?;
            if script_pubkey != ScriptBuf::new_p2tr(&SECP, self.xonly_pk(), output.merkle_root) {
                tracing::warn!(
                    %outpoint,
                    "Released output is not locked to the tx-sender key, so it is not swept"
                );
                continue;
            }
            sweepable.push(SweepInput {
                outpoint,
                txout: TxOut {
                    value: utxo.value,
                    script_pubkey,
                },
                merkle_root: output.merkle_root,
            });
        }
        Ok((sweepable, done))
    }

    /// Builds and signs a tx that spends `inputs` to the wallet change script at `fee_rate`.
    /// Returns `None` when the inputs do not pay for the fee and a non-dust output.
    fn build_sweep_tx(
        &self,
        inputs: &[SweepInput],
        fee_rate: FeeRateKvb,
    ) -> eyre::Result<Option<Transaction>> {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|input| TxIn {
                    previous_output: input.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    // Same size as the key-spend signature, for the fee estimate.
                    witness: Witness::from_slice(&[[0u8; 64]]),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: self.change_script_pubkey.clone(),
            }],
        };

        let total_in: Amount = inputs.iter().map(|input| input.txout.value).sum();
        let fee = fee_rate
            .fee_wu(tx.weight())
            .ok_or_eyre("Sweep fee overflow")?;
        let Some(value) = total_in
            .checked_sub(fee)
            .filter(|value| *value >= self.change_script_pubkey.minimal_non_dust())
        else {
            return Ok(None);
        };
        tx.output[0].value = value;

        let prevouts = inputs
            .iter()
            .map(|input| input.txout.clone())
            .collect::<Vec<_>>();
        let merkle_roots = inputs.iter().map(|input| input.merkle_root).enumerate();
        self.signer
            .sign_key_path_inputs(&mut tx, &prevouts, merkle_roots)?;
        Ok(Some(tx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::create_test_environment;
    use bitcoin::hashes::Hash;
    use bitcoin::{Address, Txid};
    use tx_sender_types::FeePayingType;

    fn dummy_queued_tx() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1u8; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    async fn is_unspent(tx_sender: &TxSender, outpoint: OutPoint) -> bool {
        tx_sender
            .rpc
            .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn sweep_spends_released_outputs_worth_their_fee() {
        let (config, _db, _rpc_env) = create_test_environment(true, true).await;
        let tx_sender = TxSender::new(config).await.unwrap();
        // The minimum swept value is 10 * 58 vB * 10 sat/vB = 5,800 sats.
        let fee_rate = FeeRateKvb::from_sat_per_vb(10).unwrap();
        let merkle_root = TapNodeHash::from_byte_array([7u8; 32]);
        let tweaked_address = Address::p2tr(
            &SECP,
            tx_sender.xonly_pk(),
            Some(merkle_root),
            tx_sender.network,
        );

        let fee_payer = tx_sender
            .rpc
            .send_to_address(tx_sender.address(), Amount::from_sat(50_000))
            .await
            .unwrap();
        let tweaked = tx_sender
            .rpc
            .send_to_address(&tweaked_address, Amount::from_sat(50_000))
            .await
            .unwrap();
        let too_small = tx_sender
            .rpc
            .send_to_address(tx_sender.address(), Amount::from_sat(5_000))
            .await
            .unwrap();
        tx_sender.rpc.mine_blocks(1).await.unwrap();

        // The fee payer is released by finalizing its try-to-send row.
        let mut dbtx = tx_sender.db.begin_transaction().await.unwrap();
        let try_to_send_id = tx_sender
            .client()
            .insert_try_to_send(
                &mut dbtx,
                None,
                &dummy_queued_tx(),
                FeePayingType::CPFP,
                None,
                &[],
            )
            .await
            .unwrap();
        tx_sender
            .db
            .save_fee_payer_tx(
                Some(&mut dbtx),
                try_to_send_id,
                fee_payer.txid,
                fee_payer.vout,
                Amount::from_sat(50_000),
                None,
            )
            .await
            .unwrap();
        tx_sender.db.commit_transaction(dbtx).await.unwrap();
        tx_sender
            .db
            .set_try_to_send_finalized(None, try_to_send_id)
            .await
            .unwrap();
        tx_sender
            .db
            .release_outputs(None, &[(tweaked, Some(merkle_root)), (too_small, None)])
            .await
            .unwrap();

        tx_sender.sweep_released_outputs(fee_rate).await.unwrap();
        assert!(!is_unspent(&tx_sender, fee_payer).await);
        assert!(!is_unspent(&tx_sender, tweaked).await);
        assert!(is_unspent(&tx_sender, too_small).await);
        let released = tx_sender.db.list_released_outputs(None).await.unwrap();
        assert_eq!(
            released.len(),
            3,
            "outputs stay tracked until the sweep is final"
        );

        tx_sender.rpc.mine_blocks(1).await.unwrap();
        tx_sender.sweep_released_outputs(fee_rate).await.unwrap();
        let released = tx_sender.db.list_released_outputs(None).await.unwrap();
        let released = released
            .iter()
            .map(|output| output.outpoint)
            .collect::<Vec<_>>();
        assert_eq!(released, vec![too_small]);
    }
}
