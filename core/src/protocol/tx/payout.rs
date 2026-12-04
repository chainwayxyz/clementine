//! Payout transaction.
//!
//! This transaction fronts the user withdrawal on Bitcoin. The operator later
//! follows up with kickoff to get reimbursed.
//!
//! The operator adds one exact-`bridge_amount` UTXO controlled by a
//! domain-separated payout key and sends the remaining value to the configured
//! fee collector. The parent pays zero fee; TxSender CPFP pays fees via a child.

use crate::constants::{NON_EPHEMERAL_ANCHOR_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{ExternalInput, InputSpec, TxSpec};
use crate::protocol::{
    anchor_output, op_return_txout, BuildContextView, SpendableTxIn, TxCache, UnspentTxOut,
};
use bitcoin::script::PushBytesBuf;
use bitcoin::{Amount, ScriptBuf, TapSighashType, TxOut};
use clementine_errors::BridgeError;
use eyre::eyre;
use std::sync::Arc;
use tx_builder::output::create_taproot_address;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayoutInput {
    WithdrawalUtxo,
    OperatorLiquidity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayoutOutput {
    User,
    Anchor,
    OperatorMarker,
    OperatorFeeCollector,
}

pub(crate) fn spec() -> TxSpec<PayoutInput, PayoutOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![PayoutInput::WithdrawalUtxo, PayoutInput::OperatorLiquidity],
        vec![
            PayoutOutput::User,
            PayoutOutput::Anchor,
            PayoutOutput::OperatorMarker,
            PayoutOutput::OperatorFeeCollector,
        ],
    )
}

impl PayoutInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        match self {
            Self::WithdrawalUtxo => InputSpec::external(
                ExternalInput::WithdrawalUtxo,
                crate::protocol::DEFAULT_SEQUENCE,
            )
            .key_path(TapSighashType::SinglePlusAnyoneCanPay),
            Self::OperatorLiquidity => InputSpec::external(
                ExternalInput::OperatorPayoutLiquidity,
                crate::protocol::DEFAULT_SEQUENCE,
            )
            .key_path(TapSighashType::Default),
        }
    }
}

impl From<PayoutInput> for Input {
    fn from(value: PayoutInput) -> Self {
        Input::Payout(value)
    }
}

impl PayoutOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let withdrawal_data = datasources.withdrawal()?;
        match self {
            Self::User => Ok(UnspentTxOut::from_partial(
                withdrawal_data.output_txout.clone(),
            )),
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(
                NON_EPHEMERAL_ANCHOR_AMOUNT,
            ))),
            Self::OperatorMarker => {
                let operator_xonly_pk = datasources.payout()?.operator_xonly_pk;
                let push_bytes = PushBytesBuf::from(operator_xonly_pk.serialize());
                Ok(UnspentTxOut::from_partial(op_return_txout(push_bytes)))
            }
            Self::OperatorFeeCollector => {
                let payout_data = datasources.payout()?;
                let collector_amount = operator_fee_collector_amount(payout_data)?;
                Ok(UnspentTxOut::from_partial(TxOut {
                    value: collector_amount,
                    script_pubkey: payout_data.fee_collector_address.script_pubkey(),
                }))
            }
        }
    }
}

impl From<PayoutOutput> for Output {
    fn from(value: PayoutOutput) -> Self {
        Output::Payout(value)
    }
}

pub(crate) fn materialize_withdrawal_input(
    datasources: &mut impl BuildContextView,
) -> Result<SpendableTxIn, BridgeError> {
    let withdrawal_data = datasources.withdrawal()?;
    Ok(SpendableTxIn::new_partial(
        withdrawal_data.input_utxo.outpoint,
        withdrawal_data.input_utxo.txout.clone(),
    ))
}

pub(crate) fn materialize_operator_liquidity_input(
    datasources: &mut impl BuildContextView,
) -> Result<SpendableTxIn, BridgeError> {
    let payout_data = datasources.payout()?;
    let (op_address, op_spend) = create_taproot_address(
        &[],
        Some(payout_data.payout_wallet_xonly_pk),
        datasources.params().network,
    );
    if payout_data.liquidity_utxo.txout.script_pubkey != op_address.script_pubkey() {
        return Err(
            eyre!("payout wallet UTXO script pubkey does not match operator P2TR address").into(),
        );
    }
    Ok(SpendableTxIn::new(
        payout_data.liquidity_utxo.outpoint,
        payout_data.liquidity_utxo.txout.clone(),
        vec![],
        Some(Arc::new(op_spend)),
    ))
}

/// Operator value sent to the fee collector while keeping the parent at zero fee.
pub(crate) fn operator_fee_collector_amount(
    payout_data: &crate::protocol::PayoutData,
) -> Result<Amount, BridgeError> {
    let total_in = payout_data
        .withdrawal
        .input_utxo
        .txout
        .value
        .checked_add(payout_data.liquidity_utxo.txout.value)
        .ok_or_else(|| eyre!("payout input amounts overflow"))?;
    let total_fixed_out = payout_data
        .withdrawal
        .output_txout
        .value
        .checked_add(NON_EPHEMERAL_ANCHOR_AMOUNT)
        .ok_or_else(|| eyre!("payout fixed output amounts overflow"))?;
    let return_amount = total_in
        .checked_sub(total_fixed_out)
        .ok_or_else(|| eyre!("payout outputs exceed inputs; cannot build zero-fee parent"))?;
    let fee_collector_script = payout_data.fee_collector_address.script_pubkey();
    let minimum_non_dust = fee_collector_script.minimal_non_dust();
    if return_amount < minimum_non_dust {
        return Err(eyre!(
            "operator fee collector output {return_amount} is dust for its script (min {minimum_non_dust})"
        )
        .into());
    }
    Ok(return_amount)
}

/// Rejects withdrawal destinations that Bitcoin Core will not relay, including
/// dust, OP_RETURN, P2A, and other nonstandard scripts. Must run before a
/// payout is queued so an unrelayable parent cannot permanently reserve
/// payout-wallet liquidity.
///
/// P2A is anyone-can-spend. TxSender could handle a user P2A (select the
/// protocol 0-sat/240-sat anchor, or spend every P2A in the CPFP child). We
/// do not: a withdrawal to P2A pays `bridge_amount` to a script anyone can
/// take, which is senseless. Do not add CPFP P2A-selection heuristics to
/// "support" this.
pub(crate) fn validate_user_withdrawal_output(
    script_pubkey: &ScriptBuf,
    amount: Amount,
) -> Result<(), BridgeError> {
    if script_pubkey.is_op_return() {
        return Err(eyre!("Withdrawal output script pubkey must not be OP_RETURN").into());
    }
    if *script_pubkey == clementine_utils::address::p2a_anchor_script() {
        return Err(eyre!("Withdrawal output script pubkey must not be P2A").into());
    }
    if !clementine_utils::address::is_standard_payment_script(script_pubkey) {
        return Err(eyre!(
            "Withdrawal output script pubkey is not a standard payment script: {script_pubkey}; must be p2tr, p2pkh, p2sh, p2wpkh, or p2wsh"
        )
        .into());
    }
    // Dust outputs are nonstandard; TxSender CPFP would never relay and the
    // reserved payout UTXO would sit forever. A miner-submitted dust payout
    // could still be valid and would be cheap for the operator, but a user
    // would forfeit ~bridge_amount (on the order of 10 BTC) to do it, so it
    // is not treated as a supported path. It is not realistic that a user would do this, and if so they will need manual support as they would lose 10 BTC.
    let minimum_non_dust = script_pubkey.minimal_non_dust();
    if amount < minimum_non_dust {
        return Err(eyre!(
            "Withdrawal output {amount} is dust for its script (min {minimum_non_dust})"
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{WPubkeyHash, WScriptHash};
    use clementine_primitives::{SECP, UNSPENDABLE_XONLY_PUBKEY};

    #[test]
    fn validate_user_withdrawal_output_accepts_standard_scripts() {
        let p2tr = ScriptBuf::new_p2tr(&SECP, *UNSPENDABLE_XONLY_PUBKEY, None);
        validate_user_withdrawal_output(&p2tr, Amount::from_sat(330)).unwrap();
        validate_user_withdrawal_output(
            &ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
            Amount::from_sat(294),
        )
        .unwrap();
        validate_user_withdrawal_output(
            &ScriptBuf::new_p2wsh(&WScriptHash::all_zeros()),
            Amount::from_sat(330),
        )
        .unwrap();
    }

    #[test]
    fn validate_user_withdrawal_output_rejects_p2a_op_return_and_dust() {
        let p2tr = ScriptBuf::new_p2tr(&SECP, *UNSPENDABLE_XONLY_PUBKEY, None);
        assert!(validate_user_withdrawal_output(
            &clementine_utils::address::p2a_anchor_script(),
            Amount::from_sat(50_000)
        )
        .is_err());
        assert!(validate_user_withdrawal_output(
            &ScriptBuf::new_op_return([]),
            Amount::from_sat(0)
        )
        .is_err());
        assert!(validate_user_withdrawal_output(&p2tr, Amount::from_sat(1)).is_err());
    }
}
