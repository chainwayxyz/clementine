use bitcoin::{opcodes, script::Instruction, Script, Transaction};

pub const KICKOFF_OP_RETURN_DATA_LEN: usize = 64;
pub const KICKOFF_OPERATOR_PK_OFFSET: usize = 32;
pub const KICKOFF_OP_RETURN_OUTPUT_INDEX: usize = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KickoffOpReturnData {
    pub move_txid: [u8; 32],
    pub operator_pk: [u8; 32],
}

pub fn has_op_return_output(tx: &Transaction) -> bool {
    tx.output.iter().any(|out| out.script_pubkey.is_op_return())
}

pub fn first_op_return_data(tx: &Transaction) -> Option<&[u8]> {
    tx.output
        .iter()
        .find(|out| out.script_pubkey.is_op_return())
        .and_then(|out| parse_op_return_data(&out.script_pubkey))
}

pub fn parse_op_return_data(script: &Script) -> Option<&[u8]> {
    let mut instructions = script.instructions();
    if let Some(Ok(Instruction::Op(opcodes::all::OP_RETURN))) = instructions.next() {
        if let Some(Ok(Instruction::PushBytes(data))) = instructions.next() {
            return Some(data.as_bytes());
        }
    }
    None
}

pub fn parse_kickoff_op_return_data(data: &[u8]) -> Option<KickoffOpReturnData> {
    if data.len() != KICKOFF_OP_RETURN_DATA_LEN {
        return None;
    }

    Some(KickoffOpReturnData {
        move_txid: data[..KICKOFF_OPERATOR_PK_OFFSET]
            .try_into()
            .expect("slice length checked"),
        operator_pk: data[KICKOFF_OPERATOR_PK_OFFSET..]
            .try_into()
            .expect("slice length checked"),
    })
}

pub fn kickoff_op_return_data(tx: &Transaction) -> Option<KickoffOpReturnData> {
    parse_kickoff_op_return_data(parse_op_return_data(
        &tx.output.get(KICKOFF_OP_RETURN_OUTPUT_INDEX)?.script_pubkey,
    )?)
}

#[cfg(test)]
mod tests {
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, ScriptBuf, TxOut};

    use super::*;

    fn tx_with_outputs(outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![],
            output: outputs,
        }
    }

    #[test]
    fn extracts_pushdata_op_return() {
        let script = ScriptBuf::from(hex::decode("6a4c500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap());
        let tx = tx_with_outputs(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: script,
        }]);

        assert!(has_op_return_output(&tx));
        assert_eq!(first_op_return_data(&tx), Some([0u8; 80].as_slice()));
    }

    #[test]
    fn extracts_short_op_return() {
        let script = ScriptBuf::from(hex::decode("6a09000000000000000000").unwrap());
        let tx = tx_with_outputs(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: script,
        }]);

        assert_eq!(first_op_return_data(&tx), Some([0u8; 9].as_slice()));
    }

    #[test]
    fn returns_first_op_return_output() {
        let first = ScriptBuf::from(hex::decode("6a0101").unwrap());
        let second = ScriptBuf::from(hex::decode("6a0102").unwrap());
        let tx = tx_with_outputs(vec![
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new(),
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: first,
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: second,
            },
        ]);

        assert_eq!(first_op_return_data(&tx), Some([1u8].as_slice()));
    }

    #[test]
    fn extracts_kickoff_op_return_payload() {
        let mut payload = [0u8; KICKOFF_OP_RETURN_DATA_LEN];
        payload[..KICKOFF_OPERATOR_PK_OFFSET].copy_from_slice(&[1; 32]);
        payload[KICKOFF_OPERATOR_PK_OFFSET..].copy_from_slice(&[2; 32]);

        let parsed = parse_kickoff_op_return_data(&payload).unwrap();

        assert_eq!(parsed.move_txid, [1; 32]);
        assert_eq!(parsed.operator_pk, [2; 32]);
    }

    #[test]
    fn extracts_kickoff_op_return_from_canonical_output() {
        let mut payload = [0u8; KICKOFF_OP_RETURN_DATA_LEN];
        payload[..KICKOFF_OPERATOR_PK_OFFSET].copy_from_slice(&[1; 32]);
        payload[KICKOFF_OPERATOR_PK_OFFSET..].copy_from_slice(&[2; 32]);
        let decoy = ScriptBuf::from(
            hex::decode("6a20ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                .unwrap(),
        );
        let canonical = ScriptBuf::new_op_return(
            bitcoin::script::PushBytesBuf::try_from(payload.to_vec())
                .expect("small OP_RETURN push is valid"),
        );
        let tx = tx_with_outputs(vec![
            TxOut {
                value: Amount::ZERO,
                script_pubkey: decoy,
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: canonical,
            },
        ]);

        let parsed = kickoff_op_return_data(&tx).unwrap();

        assert_eq!(parsed.move_txid, [1; 32]);
        assert_eq!(parsed.operator_pk, [2; 32]);
    }

    #[test]
    fn rejects_wrong_kickoff_op_return_payload_length() {
        assert_eq!(parse_kickoff_op_return_data(&[0u8; 63]), None);
        assert_eq!(parse_kickoff_op_return_data(&[0u8; 65]), None);
    }

    #[test]
    fn rejects_non_op_return_outputs() {
        let tx = tx_with_outputs(vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        }]);

        assert!(!has_op_return_output(&tx));
        assert_eq!(first_op_return_data(&tx), None);
    }
}
