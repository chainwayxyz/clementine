use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;
use tonic::Status;

use crate::config::protocol::ProtocolParamset;
use crate::protocol::deposit::DepositData;

/// Checks that the deposit output is confirmed, holds the bridge amount and pays the spend tree
/// of `deposit_data`.
pub(crate) async fn check_deposit_output(
    rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    deposit_data: &DepositData,
) -> Result<(), BridgeError> {
    let expected_script_pubkey = deposit_data
        .spend_tree(paramset)?
        .script_pubkey(paramset.network)?;
    let deposit_outpoint = deposit_data.get_deposit_outpoint();
    let deposit_tx = rpc
        .get_tx_of_txid(&deposit_outpoint.txid)
        .await
        .wrap_err("Deposit tx could not be found on chain")?;
    let deposit_txout = deposit_tx
        .output
        .get(deposit_outpoint.vout as usize)
        .ok_or_else(|| {
            BridgeError::InvalidDeposit(format!(
                "Deposit vout not found in tx {}, vout: {}",
                deposit_outpoint.txid, deposit_outpoint.vout
            ))
        })?;
    if deposit_txout.value != paramset.bridge_amount {
        return Err(BridgeError::InvalidDeposit(format!(
            "Deposit amount is not correct, expected {}, got {}",
            paramset.bridge_amount, deposit_txout.value
        )));
    }
    if deposit_txout.script_pubkey != expected_script_pubkey {
        return Err(BridgeError::InvalidDeposit(format!(
            "Deposit script pubkey does not match the deposit data, expected {:?}, got {:?}",
            expected_script_pubkey, deposit_txout.script_pubkey
        )));
    }
    if rpc
        .confirmed_tx_heights(&[deposit_outpoint.txid])
        .await?
        .is_empty()
    {
        return Err(Status::unavailable("Deposit transaction is not confirmed").into());
    }
    Ok(())
}
