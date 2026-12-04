use bitcoin::hashes::Hash;

use crate::common::{op_return::first_op_return_data, transaction::CircuitTransaction};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorPayoutVerificationError {
    InputIndexOverflow,
    InputIndexOutOfBounds,
    CoinbaseInput,
    InputTxidMismatch,
    InputVoutMismatch,
    MissingOperatorPkOpReturn,
}

pub fn verify_operator_payout_tx(
    payout_tx: &CircuitTransaction,
    payout_input_index: u32,
    withdrawal_outpoint_txid: [u8; 32],
    withdrawal_vout: u32,
    expected_operator_pk: [u8; 32],
) -> Result<(), OperatorPayoutVerificationError> {
    let input_index = usize::try_from(payout_input_index)
        .map_err(|_| OperatorPayoutVerificationError::InputIndexOverflow)?;
    let input = payout_tx
        .input
        .get(input_index)
        .ok_or(OperatorPayoutVerificationError::InputIndexOutOfBounds)?;

    // Only a coinbase spends the null outpoint, and a withdrawal can name that outpoint.
    if input.previous_output.is_null() {
        return Err(OperatorPayoutVerificationError::CoinbaseInput);
    }
    if input.previous_output.txid.to_byte_array() != withdrawal_outpoint_txid {
        return Err(OperatorPayoutVerificationError::InputTxidMismatch);
    }
    if input.previous_output.vout != withdrawal_vout {
        return Err(OperatorPayoutVerificationError::InputVoutMismatch);
    }
    let payout_operator_pk: [u8; 32] = first_op_return_data(payout_tx)
        .and_then(|data| data.try_into().ok())
        .ok_or(OperatorPayoutVerificationError::MissingOperatorPkOpReturn)?;
    if payout_operator_pk != expected_operator_pk {
        return Err(OperatorPayoutVerificationError::MissingOperatorPkOpReturn);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, hashes::Hash, script::PushBytesBuf, transaction::Version, Amount,
        OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };

    use super::{verify_operator_payout_tx, OperatorPayoutVerificationError};
    use crate::common::transaction::CircuitTransaction;

    const OPERATOR_PK: [u8; 32] = [0x11; 32];

    #[test]
    fn rejects_coinbase_for_null_withdrawal_outpoint() {
        let coinbase = CircuitTransaction(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(
                    PushBytesBuf::try_from(OPERATOR_PK.to_vec()).expect("32-byte push is valid"),
                ),
            }],
        });
        let null = OutPoint::null();

        assert_eq!(
            verify_operator_payout_tx(
                &coinbase,
                0,
                null.txid.to_byte_array(),
                null.vout,
                OPERATOR_PK
            ),
            Err(OperatorPayoutVerificationError::CoinbaseInput)
        );
    }
}
