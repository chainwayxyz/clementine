//! Kickoff transaction.
//!
//! This transaction initializes protocol state for a round after the operator
//! fronts a withdrawal and wants reimbursement.

use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, KickoffSlot, Output, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::{
    anchor_output, op_return_txout, BuildContextView, TxCache, UnspentTxOut, DEFAULT_SEQUENCE,
};
use bitcoin::hashes::Hash;
use bitcoin::script::PushBytesBuf;
use bitcoin::{Amount, OutPoint, TapSighashType, Transaction, Txid, XOnlyPublicKey};
use circuits_lib::common::op_return::kickoff_op_return_data;
use clementine_errors::{BridgeError, TxError};
use eyre::eyre;

use super::{common::kickoff_id_from, extended_round::ExtendedRoundOutput, round::RoundOutput};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KickoffInput {
    Round,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KickoffOutput {
    Reimburse,
    OpReturn,
    Anchor,
}

pub(crate) fn spec() -> TxSpec<KickoffInput, KickoffOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![KickoffInput::Round],
        vec![
            KickoffOutput::Reimburse,
            KickoffOutput::OpReturn,
            KickoffOutput::Anchor,
        ],
    )
}

/// Returns the MoveToVault txid and payout OP_RETURN data referenced by a kickoff transaction.
pub(crate) fn kickoff_move_txid_and_payout_op_return_data(
    tx: &Transaction,
) -> Option<(Txid, Vec<u8>)> {
    let spec = spec();
    if tx.input.len() != spec.inputs.len() || tx.output.len() != spec.outputs.len() {
        return None;
    }

    let payload = kickoff_op_return_data(tx)?;
    Some((
        Txid::from_byte_array(payload.move_txid),
        payload.operator_pk.to_vec(),
    ))
}

/// Returns the MoveToVault txid `tx` kicks off for, if it is a kickoff of `operator_xonly_pk`
/// spending `kickoff_outpoint`.
pub(crate) fn kickoff_move_txid_for_operator(
    tx: &Transaction,
    kickoff_outpoint: OutPoint,
    operator_xonly_pk: XOnlyPublicKey,
) -> Option<Txid> {
    if tx.input.first().map(|input| input.previous_output) != Some(kickoff_outpoint) {
        return None;
    }
    kickoff_move_txid_and_payout_op_return_data(tx).and_then(|(move_txid, payout_data)| {
        (payout_data == operator_xonly_pk.serialize()).then_some(move_txid)
    })
}

impl KickoffInput {
    pub(crate) fn resolve(
        self,
        tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        let kickoff = kickoff_id_from(tx_type);

        match self {
            Self::Round => match kickoff.slot {
                KickoffSlot::Regular(index) => InputSpec::parent(
                    TransactionType::Round(kickoff.round),
                    RoundOutput::Kickoff(index),
                    DEFAULT_SEQUENCE,
                ),
                KickoffSlot::Extended(index) => InputSpec::parent(
                    TransactionType::ExtendedRound(kickoff.round),
                    ExtendedRoundOutput::Kickoff(index),
                    DEFAULT_SEQUENCE,
                ),
            }
            .key_path(TapSighashType::Default),
        }
    }
}

impl From<KickoffInput> for Input {
    fn from(value: KickoffInput) -> Self {
        Input::Kickoff(value)
    }
}

impl KickoffOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<Option<UnspentTxOut>, BridgeError> {
        let operator_xonly_pk = datasources.operator()?.xonly_pk();

        match self {
            Self::Reimburse => Ok(Some(datasources.operator()?.key_path_output(
                match kickoff_id_from(tx_type).slot {
                    KickoffSlot::Regular(_) => MIN_TAPROOT_AMOUNT,
                    KickoffSlot::Extended(_) => Amount::ZERO,
                },
            ))),
            Self::OpReturn => {
                let move_txid = datasources.move_to_vault_txid()?.as_byte_array().to_vec();

                let mut op_return_script = move_txid.to_vec();
                op_return_script.extend(operator_xonly_pk.serialize());
                let push_bytes = PushBytesBuf::try_from(op_return_script).map_err(|e| {
                    TxError::Other(eyre!("kickoff OP_RETURN payload too large: {e}"))
                })?;
                Ok(Some(UnspentTxOut::from_partial(op_return_txout(
                    push_bytes,
                ))))
            }
            Self::Anchor => Ok(Some(UnspentTxOut::from_partial(anchor_output(
                Amount::ZERO,
            )))),
        }
    }
}

impl From<KickoffOutput> for Output {
    fn from(value: KickoffOutput) -> Self {
        Output::Kickoff(value)
    }
}
