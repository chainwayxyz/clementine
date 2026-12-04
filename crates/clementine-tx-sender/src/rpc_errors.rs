pub(crate) use clementine_extended_rpc::{is_expected_cpfp_resubmit_error, is_not_found_error};

use bitcoin::Txid;
use bitcoincore_rpc::json::{GetMempoolEntryResult, GetTransactionResult};
use bitcoincore_rpc::{Error, RpcApi, RpcError};
use clementine_extended_rpc::{is_already_known_error, ExtendedBitcoinRpc};

/// Whether a Bitcoin Core wallet RPC failed because the wallet cannot pay for the transaction.
///
/// Core reports this with the generic `RPC_WALLET_ERROR`, so the message is checked too. Coin
/// selection says "Insufficient funds", or "The total exceeds your balance when the ...
/// transaction fee is included." when the inputs cover the outputs but not the fee.
pub(crate) fn is_insufficient_funds_error(err: &RpcError) -> bool {
    /// Bitcoin Core's `RPC_WALLET_ERROR`.
    const RPC_WALLET_ERROR: i32 = -4;

    matches!(
        err,
        RpcError::Rpc(rpc_error)
            if rpc_error.code == RPC_WALLET_ERROR
                && (rpc_error.message.contains("Insufficient funds")
                    || rpc_error.message.contains("exceeds your balance"))
    )
}

/// Whether Bitcoin Core rejected a txid because its wallet does not track that transaction.
///
/// Valid for `gettransaction` and `psbtbumpfee` only: each reports this one condition with
/// `RPC_INVALID_ADDRESS_OR_KEY`, and reports a malformed txid as `RPC_INVALID_PARAMETER`
/// instead. Other calls reuse this code for unrelated failures.
fn is_non_wallet_tx_error(err: &Error) -> bool {
    /// Bitcoin Core's `RPC_INVALID_ADDRESS_OR_KEY`.
    const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;

    matches!(
        err,
        Error::JsonRpc(RpcError::Rpc(rpc_error)) if rpc_error.code == RPC_INVALID_ADDRESS_OR_KEY
    )
}

fn is_mempool_not_found_error(err: &Error) -> bool {
    let s = err.to_string();
    s.contains("Transaction not in mempool")
}

/// Returns the mempool entry for `txid`, or `Ok(None)` if it is not in the mempool.
pub(crate) async fn optional_mempool_entry(
    rpc: &ExtendedBitcoinRpc,
    txid: &Txid,
) -> eyre::Result<Option<GetMempoolEntryResult>> {
    match rpc.get_mempool_entry(txid).await {
        Ok(entry) => Ok(Some(entry)),
        Err(e) if is_mempool_not_found_error(&e) => Ok(None),
        Err(e) => Err(eyre::Report::new(e)),
    }
}

/// Returns the wallet's transaction info for `txid`, or `Ok(None)` if the wallet does not track it.
pub(crate) async fn optional_wallet_transaction(
    rpc: &ExtendedBitcoinRpc,
    txid: &Txid,
) -> eyre::Result<Option<GetTransactionResult>> {
    match rpc.get_transaction(txid, None).await {
        Ok(info) => Ok(Some(info)),
        Err(e) if is_non_wallet_tx_error(&e) => Ok(None),
        Err(e) => Err(eyre::Report::new(e)),
    }
}

/// Whether Bitcoin Core rejected a broadcast because it already has this exact transaction.
pub(crate) fn is_already_known_rpc_error(err: &Error) -> bool {
    // Core returns -27 when tx is confirmed and at least one confirmed output remains in the UTXO set.
    const RPC_VERIFY_ALREADY_IN_UTXO_SET: i32 = -27;

    matches!(
        err,
        Error::JsonRpc(RpcError::Rpc(rpc_error)) if rpc_error.code == RPC_VERIFY_ALREADY_IN_UTXO_SET
    ) || is_already_known_error(&err.to_string())
}
