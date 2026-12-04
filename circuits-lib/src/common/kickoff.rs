use crate::common::{
    op_return::{kickoff_op_return_data, KickoffOpReturnData},
    taproot::p2tr_script_pubkey_tweaked_key,
    transaction::CircuitTransaction,
};

/// `Malformed` and `ParentKeyMismatch` mean the kickoff breaks the kickoff rules. The parent
/// variants mean the supplied parent is not the transaction the kickoff spends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KickoffVerificationError {
    Malformed,
    ParentTxidMismatch,
    ParentVoutOutOfBounds,
    ParentKeyMismatch,
}

/// Verifies the kickoff rules against its parent and returns the kickoff payload.
pub fn verify_kickoff(
    kickoff_tx: &CircuitTransaction,
    kickoff_parent_tx: &CircuitTransaction,
    operator_tweaked_xonly_pk: [u8; 32],
) -> Result<KickoffOpReturnData, KickoffVerificationError> {
    if kickoff_tx.input.len() != 1 || kickoff_tx.output.len() != 3 {
        return Err(KickoffVerificationError::Malformed);
    }
    let payload = kickoff_op_return_data(kickoff_tx).ok_or(KickoffVerificationError::Malformed)?;
    let previous_output = kickoff_tx.input[0].previous_output;
    if previous_output.is_null() {
        return Err(KickoffVerificationError::Malformed);
    }
    if previous_output.txid != kickoff_parent_tx.compute_txid() {
        return Err(KickoffVerificationError::ParentTxidMismatch);
    }
    let parent_output = kickoff_parent_tx
        .output
        .get(previous_output.vout as usize)
        .ok_or(KickoffVerificationError::ParentVoutOutOfBounds)?;
    let key = p2tr_script_pubkey_tweaked_key(&parent_output.script_pubkey)
        .ok_or(KickoffVerificationError::Malformed)?;
    if key != operator_tweaked_xonly_pk {
        return Err(KickoffVerificationError::ParentKeyMismatch);
    }
    Ok(payload)
}
