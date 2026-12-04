use crate::common::{
    kickoff::{verify_kickoff, KickoffVerificationError},
    transaction::CircuitTransaction,
};

/// Whether `kickoff_tx` breaks the kickoff rules. An error means `kickoff_parent_tx` is not the
/// transaction the kickoff spends, so the evidence proves nothing.
pub(crate) fn claimed_kickoff_tx_is_malformed(
    kickoff_tx: &CircuitTransaction,
    kickoff_parent_tx: &CircuitTransaction,
    operator_tweaked_xonly_pk: [u8; 32],
) -> Result<bool, KickoffVerificationError> {
    match verify_kickoff(kickoff_tx, kickoff_parent_tx, operator_tweaked_xonly_pk) {
        Ok(_) => Ok(false),
        Err(KickoffVerificationError::Malformed | KickoffVerificationError::ParentKeyMismatch) => {
            Ok(true)
        }
        Err(
            error @ (KickoffVerificationError::ParentTxidMismatch
            | KickoffVerificationError::ParentVoutOutOfBounds),
        ) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, script::PushBytesBuf, transaction::Version, Amount, OutPoint,
        ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };

    use super::claimed_kickoff_tx_is_malformed;
    use crate::common::kickoff::KickoffVerificationError;
    use crate::common::{op_return::KICKOFF_OP_RETURN_DATA_LEN, transaction::CircuitTransaction};

    const OPERATOR_TWEAKED_PK: [u8; 32] = [
        0xf9, 0x30, 0x8a, 0x01, 0x92, 0x58, 0xc3, 0x10, 0x49, 0x34, 0x4f, 0x85, 0xf8, 0x9d, 0x52,
        0x29, 0xb5, 0x31, 0xc8, 0x45, 0x83, 0x6f, 0x99, 0xb0, 0x86, 0x01, 0xf1, 0x13, 0xbc, 0xe0,
        0x36, 0xf9,
    ];
    const OTHER_TWEAKED_PK: [u8; 32] = [0x77; 32];

    #[test]
    fn accepts_malformed_kickoff_with_wrong_input_count() {
        let parent_tx = parent_tx_for_operator();
        let mut kickoff_tx = valid_kickoff_tx(&parent_tx);
        kickoff_tx.input.clear();

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn accepts_malformed_kickoff_with_wrong_output_count() {
        let parent_tx = parent_tx_for_operator();
        let mut kickoff_tx = valid_kickoff_tx(&parent_tx);
        kickoff_tx.output.pop();

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn accepts_malformed_kickoff_with_bad_op_return_output() {
        let parent_tx = parent_tx_for_operator();
        let mut kickoff_tx = valid_kickoff_tx(&parent_tx);
        kickoff_tx.output[1] = anyone_can_spend_output();

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn accepts_malformed_kickoff_with_wrong_parent_output_key() {
        let mut parent_tx = parent_tx_for_operator();
        parent_tx.output[0] = anyone_can_spend_output();
        let kickoff_tx = valid_kickoff_tx(&parent_tx);

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn accepts_malformed_kickoff_with_different_parent_output_key() {
        let mut parent_tx = parent_tx_for_operator();
        parent_tx.output[0] = operator_key_path_output_for(OTHER_TWEAKED_PK);
        let kickoff_tx = valid_kickoff_tx(&parent_tx);

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn accepts_malformed_coinbase_kickoff_with_valid_shape() {
        let parent_tx = parent_tx_for_operator();
        let kickoff_tx = tx(
            vec![OutPoint::null()],
            vec![
                anyone_can_spend_output(),
                kickoff_op_return_output(),
                anyone_can_spend_output(),
            ],
        );

        assert!(claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn rejects_valid_kickoff_shape() {
        let parent_tx = parent_tx_for_operator();
        let kickoff_tx = valid_kickoff_tx(&parent_tx);

        assert!(!claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    #[test]
    fn rejects_valid_kickoff_shape_with_decoy_first_op_return() {
        let parent_tx = parent_tx_for_operator();
        let mut kickoff_tx = valid_kickoff_tx(&parent_tx);
        kickoff_tx.output[0] = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(
                PushBytesBuf::try_from(vec![0xff; 64]).expect("small OP_RETURN push is valid"),
            ),
        };

        assert!(!claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }

    fn parent_tx_for_operator() -> Transaction {
        tx(
            vec![],
            vec![operator_key_path_output(), anyone_can_spend_output()],
        )
    }

    fn valid_kickoff_tx(parent_tx: &Transaction) -> Transaction {
        tx(
            vec![OutPoint {
                txid: parent_tx.compute_txid(),
                vout: 0,
            }],
            vec![
                anyone_can_spend_output(),
                kickoff_op_return_output(),
                anyone_can_spend_output(),
            ],
        )
    }

    fn tx(input_outpoints: Vec<OutPoint>, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: input_outpoints
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs,
        }
    }

    fn operator_key_path_output() -> TxOut {
        operator_key_path_output_for(OPERATOR_TWEAKED_PK)
    }

    fn operator_key_path_output_for(tweaked_pk: [u8; 32]) -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: p2tr_script_pubkey(tweaked_pk),
        }
    }

    fn p2tr_script_pubkey(tweaked_pk: [u8; 32]) -> ScriptBuf {
        let mut script = Vec::with_capacity(34);
        script.push(0x51);
        script.push(0x20);
        script.extend_from_slice(&tweaked_pk);
        ScriptBuf::from_bytes(script)
    }

    fn anyone_can_spend_output() -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }
    }

    fn kickoff_op_return_output() -> TxOut {
        let mut data = [0u8; KICKOFF_OP_RETURN_DATA_LEN];
        data[32..].copy_from_slice(&OPERATOR_TWEAKED_PK);

        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(
                PushBytesBuf::try_from(data.to_vec()).expect("small OP_RETURN push is valid"),
            ),
        }
    }

    #[test]
    fn rejects_unverified_parent_transaction() {
        let parent_tx = parent_tx_for_operator();
        let wrong_parent_tx = tx(vec![], vec![operator_key_path_output()]);
        let kickoff_tx = valid_kickoff_tx(&parent_tx);

        assert_eq!(
            claimed_kickoff_tx_is_malformed(
                &CircuitTransaction(kickoff_tx),
                &CircuitTransaction(wrong_parent_tx),
                OPERATOR_TWEAKED_PK,
            ),
            Err(KickoffVerificationError::ParentTxidMismatch)
        );
    }

    #[test]
    fn rejects_out_of_bounds_parent_vout() {
        let parent_tx = parent_tx_for_operator();
        let kickoff_tx = tx(
            vec![OutPoint {
                txid: parent_tx.compute_txid(),
                vout: 9,
            }],
            vec![
                anyone_can_spend_output(),
                kickoff_op_return_output(),
                anyone_can_spend_output(),
            ],
        );

        assert_eq!(
            claimed_kickoff_tx_is_malformed(
                &CircuitTransaction(kickoff_tx),
                &CircuitTransaction(parent_tx),
                OPERATOR_TWEAKED_PK,
            ),
            Err(KickoffVerificationError::ParentVoutOutOfBounds)
        );
    }

    #[test]
    fn does_not_require_op_return_key_to_match_operator_key() {
        let parent_tx = parent_tx_for_operator();
        let kickoff_tx = tx(
            vec![OutPoint {
                txid: parent_tx.compute_txid(),
                vout: 0,
            }],
            vec![
                anyone_can_spend_output(),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(vec![0xff; 64])
                            .expect("small OP_RETURN push is valid"),
                    ),
                },
                anyone_can_spend_output(),
            ],
        );

        assert!(!claimed_kickoff_tx_is_malformed(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap());
    }
}
