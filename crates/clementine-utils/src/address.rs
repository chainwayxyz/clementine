use bitcoin::{ScriptBuf, Transaction, TxOut};
use clementine_errors::BridgeError;

/// P2A (anyone-can-spend) anchor script: `OP_1 OP_PUSHBYTES_2 0x4e73`.
pub fn p2a_anchor_script() -> ScriptBuf {
    ScriptBuf::from_hex("51024e73").expect("valid anchor script")
}

/// Helper function to check if a TxOut is a P2A anchor.
pub fn is_p2a_anchor(output: &TxOut) -> bool {
    output.script_pubkey == p2a_anchor_script()
}

/// Standard relayable payment scripts accepted as a user withdrawal destination.
/// P2A is excluded; payouts reject it rather than teaching TxSender to
/// distinguish a user P2A from the protocol anchor.
pub fn is_standard_payment_script(script: &ScriptBuf) -> bool {
    script.is_p2tr()
        || script.is_p2pkh()
        || script.is_p2sh()
        || script.is_p2wpkh()
        || script.is_p2wsh()
}

/// Index of the first P2A output, used as the CPFP child input.
///
/// Does not disambiguate multiple P2As (0-sat vs 240-sat vs a value-bearing
/// user P2A). That is technically possible (pick by amount, or spend every
/// P2A in the child) but is not handled here: payouts reject P2A withdrawal
/// scripts, so protocol parents have a single P2A anchor.
pub fn find_cpfp_p2a_vout(tx: &Transaction) -> Result<usize, BridgeError> {
    tx.output
        .iter()
        .position(is_p2a_anchor)
        .ok_or_else(|| eyre::eyre!("P2A anchor output not found in transaction").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::ScriptBuf;
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, Transaction, TxIn};
    use clementine_primitives::{SECP, UNSPENDABLE_XONLY_PUBKEY};

    fn p2a_output(value: Amount) -> TxOut {
        TxOut {
            value,
            script_pubkey: p2a_anchor_script(),
        }
    }

    fn tx_with_outputs(outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: outputs,
        }
    }

    fn taproot_output(value: Amount) -> TxOut {
        TxOut {
            value,
            script_pubkey: ScriptBuf::new_p2tr(&SECP, *UNSPENDABLE_XONLY_PUBKEY, None),
        }
    }

    #[test]
    fn find_cpfp_p2a_vout_returns_first_p2a() {
        let tx = tx_with_outputs(vec![
            taproot_output(Amount::from_sat(50_000)),
            p2a_output(Amount::from_sat(240)),
        ]);
        assert_eq!(find_cpfp_p2a_vout(&tx).unwrap(), 1);
    }

    #[test]
    fn find_cpfp_p2a_vout_errors_when_missing() {
        let tx = tx_with_outputs(vec![taproot_output(Amount::from_sat(50_000))]);
        assert!(find_cpfp_p2a_vout(&tx).is_err());
    }

    #[test]
    fn standard_payment_scripts_exclude_p2a_and_op_return() {
        let p2tr = ScriptBuf::new_p2tr(&SECP, *UNSPENDABLE_XONLY_PUBKEY, None);
        assert!(is_standard_payment_script(&p2tr));
        assert!(!is_standard_payment_script(&p2a_anchor_script()));
        assert!(!is_standard_payment_script(&ScriptBuf::new_op_return([])));
    }
}
