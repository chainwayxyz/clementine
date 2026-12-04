use crate::protocol::ids::{KickoffConnector, KickoffId, Output, RoundIdx, TransactionType};
use crate::protocol::tx::{extended_round::ExtendedRoundOutput, round::RoundOutput};
use crate::protocol::{anchor_output, non_ephemeral_anchor_output, op_return_txout, UnspentTxOut};
use bitcoin::script::PushBytesBuf;
use bitcoin::Amount;

pub(crate) fn anchor_output_zero_sat() -> UnspentTxOut {
    UnspentTxOut::from_partial(anchor_output(Amount::ZERO))
}

pub(crate) fn non_ephemeral_anchor_output_utxo() -> UnspentTxOut {
    UnspentTxOut::from_partial(non_ephemeral_anchor_output())
}

pub(crate) fn tx_size_padding_output_utxo() -> UnspentTxOut {
    UnspentTxOut::from_partial(op_return_txout(PushBytesBuf::from([0u8; 1])))
}

/// Returns the transaction output that creates `connector` in `round`.
pub(crate) fn kickoff_connector_parent(
    round: RoundIdx,
    connector: KickoffConnector,
) -> (TransactionType, Output) {
    match connector {
        KickoffConnector::Regular(index) => (
            TransactionType::Round(round),
            RoundOutput::Kickoff(index).into(),
        ),
        KickoffConnector::ExtendedRoundGenerator => (
            TransactionType::Round(round),
            RoundOutput::ExtendedRoundGenerator.into(),
        ),
        KickoffConnector::Extended(index) => (
            TransactionType::ExtendedRound(round),
            ExtendedRoundOutput::Kickoff(index).into(),
        ),
        KickoffConnector::Reimburse(index) => (
            TransactionType::Round(round),
            RoundOutput::Reimburse(index).into(),
        ),
        KickoffConnector::ExtendedReimburse(index) => (
            TransactionType::ExtendedRound(round),
            ExtendedRoundOutput::Reimburse(index).into(),
        ),
    }
}

pub(crate) fn kickoff_id_from(tx_type: &TransactionType) -> KickoffId {
    match tx_type {
        TransactionType::Kickoff(kickoff) | TransactionType::Reimburse(kickoff) => *kickoff,
        _ => unreachable!("kickoff_id_from used with wrong tx_type: {tx_type:?}"),
    }
}

#[cfg(test)]
pub(crate) fn test_round_build_context() -> crate::protocol::RoundBuildContext {
    use bitcoin::hashes::Hash as _;

    let secret = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
    let public_key = secret.public_key(&clementine_primitives::SECP);
    crate::protocol::RoundBuildContext::new(
        &crate::config::protocol::REGTEST_PARAMSET,
        crate::protocol::OperatorBuildData::presigning(
            public_key.x_only_public_key().0,
            bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([8; 32]), 0),
        ),
    )
}
