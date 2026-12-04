use bitcoin::{Txid, XOnlyPublicKey};
use tonic::Status;

use crate::config::BridgeConfig;
use crate::database::Database;
use crate::proto::{SendDepositSignaturesRequest, SendDepositSignaturesResponse};

/// Answers a `SendDepositSignatures` request from the stored deposit signatures, for the signer
/// and aggregator RPC handlers.
pub async fn build_send_deposit_signatures_response(
    db: &Database,
    config: &BridgeConfig,
    request: SendDepositSignaturesRequest,
) -> Result<SendDepositSignaturesResponse, Status> {
    let move_txid: Txid = request
        .move_txid
        .ok_or_else(|| Status::invalid_argument("move_txid missing"))?
        .try_into()
        .map_err(|err| Status::invalid_argument(format!("invalid move_txid: {err}")))?;
    let operator_xonly_pk: XOnlyPublicKey = request
        .operator_xonly_pk
        .ok_or_else(|| Status::invalid_argument("operator_xonly_pk missing"))?
        .try_into()?;

    let deposit_data = db
        .get_deposit_data_with_move_tx(None, move_txid)
        .await
        .map_err(|err| Status::internal(err.to_string()))?
        .ok_or_else(|| Status::not_found(format!("deposit not found for move tx {move_txid}")))?;

    let Some(bundle) = db
        .get_deposit_signature_bundle(None, move_txid, operator_xonly_pk)
        .await
        .map_err(|err| Status::internal(err.to_string()))?
    else {
        return Ok(SendDepositSignaturesResponse {
            deposit_params: Some(deposit_data.into()),
            signatures: None,
        });
    };
    let expected_signatures = config.get_num_required_total_signer_sigs_for_operator(&deposit_data);
    if bundle.signatures.len() != expected_signatures {
        return Err(Status::failed_precondition(format!(
            "stored signature bundle incomplete for move tx {move_txid}: expected {expected_signatures} signatures, got {}",
            bundle.signatures.len()
        )));
    }

    Ok(SendDepositSignaturesResponse {
        deposit_params: Some(deposit_data.into()),
        signatures: Some(bundle),
    })
}
