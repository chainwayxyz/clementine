//! Finalized Bitcoin spend discovery for one outpoint, such as a withdrawal payout.

use bitcoin::{OutPoint, Transaction, Txid};
use bitcoincore_rpc::RpcApi;
use circuits_lib::common::op_return::first_op_return_data;
use clementine_errors::BridgeError;
use eyre::{Context as _, OptionExt as _};

use clementine_extended_rpc::ExtendedBitcoinRpc;

/// Finalized transaction spending an outpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FinalizedSpend {
    pub(crate) txid: Txid,
    pub(crate) transaction: Transaction,
    pub(crate) input_index: u32,
    pub(crate) block_height: u32,
    pub(crate) op_return_data: Option<Vec<u8>>,
}

/// Finds the confirmed canonical spend of `outpoint` at or below `max_height`.
pub(crate) async fn find_finalized_spend(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
    max_height: u32,
) -> Result<Option<FinalizedSpend>, BridgeError> {
    let Some(spend) = rpc
        .confirmed_spender_refs(&[outpoint], Some(max_height))
        .await?
        .remove(&outpoint)
    else {
        return Ok(None);
    };

    let transaction = rpc
        .get_raw_transaction(&spend.txid, Some(&spend.blockhash))
        .await
        .wrap_err_with(|| {
            format!(
                "failed to fetch spender {} of {outpoint} in block {}",
                spend.txid, spend.blockhash
            )
        })?;
    let input_index = transaction
        .input
        .iter()
        .position(|input| input.previous_output == outpoint)
        .ok_or_eyre(format!(
            "Bitcoin Core reported {} as spender of {outpoint}, but its inputs do not match",
            spend.txid
        ))?;

    Ok(Some(FinalizedSpend {
        txid: spend.txid,
        input_index: u32::try_from(input_index).wrap_err("spending input index exceeds u32")?,
        block_height: spend.height,
        op_return_data: first_op_return_data(&transaction).map(|data| data.to_vec()),
        transaction,
    }))
}
