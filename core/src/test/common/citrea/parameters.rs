//! # Parameter Builder For Citrea Requests

use crate::citrea::transaction_for_clementine_actors;
use crate::citrea::Bridge::MerkleProof as CitreaMerkleProof;
use crate::citrea::Bridge::Transaction as CitreaTransaction;
use crate::constants::V3;
use crate::protocol;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::payout::{PayoutInput, PayoutOutput};
use crate::test::common::citrea::bitcoin_merkle::BitcoinMerkleTree;
use alloy::primitives::{Bytes, FixedBytes, Uint};
use bitcoin::consensus::Encodable;
use bitcoin::hashes::sha256;
use bitcoin::hashes::Hash;
use bitcoin::taproot;
use bitcoin::{Block, Transaction, Txid};
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::UTXO;
use eyre::Context;
use tx_builder::witness::WitnessInput;
use tx_builder::witness_material::WitnessMaterialExt;

/// Returns merkle proof for a given transaction (via txid) in a block.
fn get_block_merkle_proof(
    block: &Block,
    target_txid: Txid,
    is_witness_merkle_proof: bool,
) -> Result<(usize, Vec<u8>), BridgeError> {
    let mut txid_index = 0;
    let txids = block
        .txdata
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            let txid = tx.compute_txid();
            if txid == target_txid {
                txid_index = i;
            }

            if is_witness_merkle_proof {
                if i == 0 {
                    [0; 32]
                } else {
                    let wtxid = tx.compute_wtxid();
                    wtxid.as_byte_array().to_owned()
                }
            } else {
                txid.as_byte_array().to_owned()
            }
        })
        .collect::<Vec<_>>();

    let merkle_tree = BitcoinMerkleTree::new(txids.clone());
    let witness_idx_path = merkle_tree.get_idx_path(txid_index.try_into().unwrap());

    Ok((txid_index, witness_idx_path.into_iter().flatten().collect()))
}

/// The Bridge contract's encoding of `transaction`, which matches ClementineActors'.
fn get_transaction_details_for_citrea(
    transaction: &Transaction,
) -> Result<CitreaTransaction, BridgeError> {
    let tx = transaction_for_clementine_actors(transaction)?;
    Ok(CitreaTransaction {
        version: tx.version,
        flag: tx.flag,
        vin: tx.vin,
        vout: tx.vout,
        witness: tx.witness,
        locktime: tx.locktime,
    })
}

fn get_transaction_merkle_proof_for_citrea(
    block_height: u32,
    block: &Block,
    txid: Txid,
    is_witness_merkle_proof: bool,
) -> Result<CitreaMerkleProof, BridgeError> {
    let (index, merkle_proof) = get_block_merkle_proof(block, txid, is_witness_merkle_proof)?;

    Ok(CitreaMerkleProof {
        intermediateNodes: Bytes::copy_from_slice(&merkle_proof),
        blockHeight: Uint::from(block_height),
        index: Uint::from(index),
    })
}

async fn get_transaction_sha_script_pubkeys_for_citrea(
    rpc: &ExtendedBitcoinRpc,
    transaction: Transaction,
) -> Result<FixedBytes<32>, BridgeError> {
    let mut enc_script_pubkeys = sha256::Hash::engine();
    for input in transaction.input {
        let prevout = rpc.get_txout_from_outpoint(&input.previous_output).await?;
        prevout
            .script_pubkey
            .consensus_encode(&mut enc_script_pubkeys)
            .unwrap();
    }
    let sha_script_pubkeys = sha256::Hash::from_engine(enc_script_pubkeys);

    let sha_script_pks: [u8; 32] = sha_script_pubkeys
        .as_byte_array()
        .to_vec()
        .try_into()
        .unwrap();

    let sha_script_pubkeys = FixedBytes::from(sha_script_pks);

    Ok(sha_script_pubkeys)
}

/// Returns [`CitreaTransaction`] for a given transaction, which can be later
/// used for deposit and withdrawal operations.
pub async fn get_citrea_deposit_params(
    rpc: &ExtendedBitcoinRpc,
    transaction: Transaction,
    block: Block,
    block_height: u32,
    txid: Txid,
) -> Result<(CitreaTransaction, CitreaMerkleProof, FixedBytes<32>), BridgeError> {
    let tp = get_transaction_details_for_citrea(&transaction)?;
    let mp = get_transaction_merkle_proof_for_citrea(block_height, &block, txid, true)?;
    let sha_script_pubkeys =
        get_transaction_sha_script_pubkeys_for_citrea(rpc, transaction).await?;
    Ok((tp, mp, sha_script_pubkeys))
}

pub async fn get_citrea_safe_withdraw_params(
    rpc: &ExtendedBitcoinRpc,
    withdrawal_dust_utxo: UTXO,
    payout_output: bitcoin::TxOut,
    sig: taproot::Signature,
) -> Result<
    (
        CitreaTransaction,
        CitreaMerkleProof,
        CitreaTransaction,
        Bytes,
        Bytes,
    ),
    BridgeError,
> {
    let prepare_tx = rpc
        .get_tx_of_txid(&withdrawal_dust_utxo.outpoint.txid)
        .await?;

    let prepare_tx_struct = get_transaction_details_for_citrea(&prepare_tx)?;

    let prepare_tx_blockhash = rpc
        .get_blockhash_of_tx(&withdrawal_dust_utxo.outpoint.txid)
        .await?;
    let prepare_tx_block_height = rpc
        .get_block_info(&prepare_tx_blockhash)
        .await
        .wrap_err("Failed to get prepare tx block height")?
        .height;
    let prepare_tx_block_header = rpc
        .get_block_header(&prepare_tx_blockhash)
        .await
        .wrap_err("Failed to get prepare tx block header")?;
    let prepare_tx_block = rpc
        .get_block(&prepare_tx_blockhash)
        .await
        .wrap_err("Failed to get prepare tx block")?;

    let prepare_tx_mp = get_transaction_merkle_proof_for_citrea(
        prepare_tx_block_height as u32,
        &prepare_tx_block,
        withdrawal_dust_utxo.outpoint.txid,
        false,
    )?;

    let txin = protocol::SpendableTxIn::new(
        withdrawal_dust_utxo.outpoint,
        withdrawal_dust_utxo.txout.clone(),
        vec![],
        None,
    );

    let unspent_txout = protocol::UnspentTxOut::from_partial(payout_output.clone());

    let mut tx = protocol::TxHandlerBuilder::new(TransactionType::Payout)
        .with_version(V3)
        .add_input(
            PayoutInput::WithdrawalUtxo,
            txin,
            protocol::DEFAULT_SEQUENCE,
            crate::protocol::spec::SpendSpec::key_spend(
                bitcoin::TapSighashType::SinglePlusAnyoneCanPay,
            ),
        )
        .add_output(PayoutOutput::User, unspent_txout.clone())
        .finalize();

    tx.fill_witness_entry(PayoutInput::WithdrawalUtxo.witness_input(WitnessInput::KeySpend(sig)))?;

    let payout_transaction = tx.transaction();

    let payout_tx_params = get_transaction_details_for_citrea(payout_transaction)?;

    let block_header_bytes =
        Bytes::copy_from_slice(&bitcoin::consensus::serialize(&prepare_tx_block_header));

    let output_script_pk_bytes = Bytes::copy_from_slice(
        &bitcoin::consensus::serialize(&payout_transaction.output[0].script_pubkey)
            .iter()
            .skip(1)
            .copied()
            .collect::<Vec<u8>>(),
    );

    Ok((
        prepare_tx_struct,
        prepare_tx_mp,
        payout_tx_params,
        block_header_bytes,
        output_script_pk_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoincore_rpc::RpcApi;
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use std::str::FromStr;

    #[ignore = "Manual testing utility"]
    #[tokio::test]
    async fn test_get_citrea_deposit_params() {
        let rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: "http://127.0.0.1:38332".to_string(),
                user: "bitcoin".to_string().into(),
                password: "bitcoin".to_string().into(),
            },
            clementine_config::FinalityDepth::MIN,
            None,
        )
        .await
        .unwrap();

        let txid_str = "95fe701dd1fab6677d23e550dd7b7af12c9288ec209acb84bcc06708b8181d6a";
        let txid = Txid::from_str(txid_str).unwrap();
        let get_raw_transaction_result = rpc.get_raw_transaction_info(&txid, None).await.unwrap();
        let block_hash = get_raw_transaction_result.blockhash.unwrap();
        let block = rpc.get_block(&block_hash).await.unwrap();
        let block_info = rpc.get_block_info(&block_hash).await.unwrap();
        let tx = rpc.get_raw_transaction(&txid, None).await.unwrap();
        println!(
            "Raw tx: {:?}",
            hex::encode(bitcoin::consensus::serialize(&tx))
        );
        let transaction_params =
            get_citrea_deposit_params(&rpc, tx, block, block_info.height as u32, txid)
                .await
                .unwrap();
        println!("{transaction_params:?}");
    }
}
