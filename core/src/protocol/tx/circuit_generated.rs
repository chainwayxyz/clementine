//! Circuit-generated transaction.
//!
//! This transaction spends an external operator+watchtower inscription UTXO into the challenge
//! path: the watchtower's Winternitz claim connector and the operator connector that PostChallenge
//! spends, and the freeze source that FreezeRound spends.

use crate::config::protocol::{ProtocolParamset, CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN};
use crate::config::SecurityCouncil;
use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::protocol::ids::{Input, Output, TransactionType};
use crate::protocol::spec::{ExternalInput, InputSpec, TxSpec};
use crate::protocol::{
    anchor_output, BuildContextView, ChallengePathBuildData, SpendableTxIn, TxCache, UnspentTxOut,
    DEFAULT_SEQUENCE,
};
use bitcoin::consensus::Encodable;
use bitcoin::script::PushBytesBuf;
use bitcoin::{Amount, TapSighashType, XOnlyPublicKey};
use clementine_errors::{BridgeError, TxError};
use eyre::eyre;
use tx_builder::scripts::{CheckSig, InscriptionScript, Multisig, WinternitzCommit};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitGeneratedInput {
    Source,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitGeneratedOutput {
    ChallengeConnector,
    OperatorConnector,
    FreezeSource,
    Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitGeneratedLeaf {
    OperatorWatchtowerMultisig,
    PostChallengeWinternitz,
    OperatorWatchtowerConnector,
    Watchtower,
    SecurityCouncilMultisig,
}

pub(crate) fn spec() -> TxSpec<CircuitGeneratedInput, CircuitGeneratedOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![CircuitGeneratedInput::Source],
        vec![
            CircuitGeneratedOutput::ChallengeConnector,
            CircuitGeneratedOutput::OperatorConnector,
            CircuitGeneratedOutput::FreezeSource,
            CircuitGeneratedOutput::Anchor,
        ],
    )
}

fn winternitz_message_digit_len(byte_len: u32, log_d: u32) -> Result<u32, BridgeError> {
    byte_len
        .checked_mul(8)
        .map(|bit_len| bit_len.div_ceil(log_d))
        .ok_or(BridgeError::ArithmeticOverflow(
            "challenge Winternitz byte length overflow",
        ))
}

/// The freeze source keeps what the two connectors leave of the source value, so the parent pays
/// no fee.
fn freeze_source_amount(paramset: &ProtocolParamset) -> Result<Amount, BridgeError> {
    paramset
        .challenge_source_utxo_value
        .checked_sub(MIN_TAPROOT_AMOUNT * 2)
        .filter(|amount| *amount >= MIN_TAPROOT_AMOUNT)
        .ok_or(BridgeError::InsufficientFunds(
            "challenge-path source UTXO is too small for circuit-generated outputs",
        ))
}

/// Validates that a watchtower's challenge Winternitz public key has the exact digit count
/// required for [`CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN`], returning its message digit length.
pub(crate) fn validate_watchtower_challenge_winternitz_pk(
    paramset: &ProtocolParamset,
    watchtower_challenge_winternitz_pk: &winternitz::PublicKey,
) -> Result<u32, BridgeError> {
    let message_digit_len = winternitz_message_digit_len(
        CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN,
        paramset.winternitz_log_d,
    )?;
    let expected_pk_len = winternitz::Parameters::new(message_digit_len, paramset.winternitz_log_d)
        .total_digit_len() as usize;
    if watchtower_challenge_winternitz_pk.len() != expected_pk_len {
        return Err(TxError::Other(eyre!(
            "watchtower Winternitz public key has {} digits, expected {expected_pk_len}",
            watchtower_challenge_winternitz_pk.len()
        ))
        .into());
    }
    Ok(message_digit_len)
}

fn challenge_connector(
    data: &ChallengePathBuildData,
    paramset: &ProtocolParamset,
) -> Result<UnspentTxOut, BridgeError> {
    let message_digit_len = validate_watchtower_challenge_winternitz_pk(
        paramset,
        &data.watchtower_challenge_winternitz_pk,
    )?;

    Ok(UnspentTxOut::from_leaves(
        MIN_TAPROOT_AMOUNT,
        None,
        vec![(
            CircuitGeneratedLeaf::PostChallengeWinternitz.into(),
            WinternitzCommit::new(
                vec![(
                    data.watchtower_challenge_winternitz_pk.clone(),
                    message_digit_len,
                )],
                data.participating_watchtower.xonly_pk,
                paramset.winternitz_log_d,
            )
            .into(),
        )],
    ))
}

impl CircuitGeneratedInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        let Self::Source = self;
        InputSpec::external(ExternalInput::ChallengePathSource, DEFAULT_SEQUENCE).leaf(
            CircuitGeneratedLeaf::OperatorWatchtowerMultisig,
            TapSighashType::Default,
        )
    }
}

impl From<CircuitGeneratedInput> for Input {
    fn from(value: CircuitGeneratedInput) -> Self {
        Input::CircuitGenerated(value)
    }
}

impl CircuitGeneratedOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let data = datasources.challenge_path()?;
        let paramset = datasources.params();

        match self {
            Self::ChallengeConnector => challenge_connector(data, paramset),
            // Both keys are required, so neither party can pin PostChallenge or ChallengeTimeout
            // with a spend that is not presigned.
            Self::OperatorConnector => Ok(UnspentTxOut::from_leaves(
                MIN_TAPROOT_AMOUNT,
                None,
                vec![(
                    CircuitGeneratedLeaf::OperatorWatchtowerConnector.into(),
                    Multisig::new(
                        vec![
                            data.participating_operator.xonly_pk,
                            data.participating_watchtower.xonly_pk,
                        ],
                        2,
                    )?
                    .into(),
                )],
            )),
            Self::FreezeSource => Ok(UnspentTxOut::from_leaves(
                freeze_source_amount(paramset)?,
                None,
                vec![
                    (
                        CircuitGeneratedLeaf::Watchtower.into(),
                        CheckSig::new(data.participating_watchtower.xonly_pk).into(),
                    ),
                    (
                        CircuitGeneratedLeaf::SecurityCouncilMultisig.into(),
                        Multisig::new(
                            data.security_council.pks().to_vec(),
                            data.security_council.threshold(),
                        )?
                        .into(),
                    ),
                ],
            )),
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
        }
    }
}

impl From<CircuitGeneratedOutput> for Output {
    fn from(value: CircuitGeneratedOutput) -> Self {
        Output::CircuitGenerated(value)
    }
}

/// Encodes the security council block exactly like `ClementineActors.buildSecurityCouncilScript`.
fn security_council_inscription_pushes(security_council: &SecurityCouncil) -> Vec<PushBytesBuf> {
    let council_len =
        u32::try_from(security_council.pks().len()).expect("security council size must fit in u32");
    let mut pushes = Vec::with_capacity(2 + security_council.pks().len());
    pushes.push(PushBytesBuf::from(
        security_council.threshold().to_le_bytes(),
    ));
    pushes.push(PushBytesBuf::from(council_len.to_le_bytes()));
    pushes.extend(
        security_council
            .pks()
            .iter()
            .map(|pk| PushBytesBuf::from(pk.serialize())),
    );
    pushes
}

/// Builds the operator+watchtower source leaf that `ClementineActors` rebuilds from the
/// registered operator collateral outpoint.
pub(crate) fn challenge_path_source_script(
    bridge_version: u16,
    operator_collateral_outpoint: bitcoin::OutPoint,
    operator_pk: XOnlyPublicKey,
    watchtower_pk: XOnlyPublicKey,
    security_council: &SecurityCouncil,
) -> InscriptionScript {
    let bridge_version = bridge_version.to_le_bytes();
    let mut operator_collateral_outpoint_bytes = Vec::new();
    operator_collateral_outpoint
        .consensus_encode(&mut operator_collateral_outpoint_bytes)
        .expect("consensus encoding an OutPoint into Vec cannot fail");
    let mut inscription_pushes = vec![
        PushBytesBuf::from(bridge_version),
        PushBytesBuf::try_from(operator_collateral_outpoint_bytes)
            .expect("consensus-encoded OutPoint is a valid push"),
    ];
    inscription_pushes.extend(security_council_inscription_pushes(security_council));
    InscriptionScript::new(vec![watchtower_pk, operator_pk], inscription_pushes)
}

pub(crate) fn challenge_path_source_unspent_for_keys(
    value: Amount,
    bridge_version: u16,
    operator_collateral_outpoint: bitcoin::OutPoint,
    operator_pk: XOnlyPublicKey,
    watchtower_pk: XOnlyPublicKey,
    security_council: &SecurityCouncil,
) -> UnspentTxOut {
    UnspentTxOut::from_leaves(
        value,
        None,
        vec![(
            CircuitGeneratedLeaf::OperatorWatchtowerMultisig.into(),
            challenge_path_source_script(
                bridge_version,
                operator_collateral_outpoint,
                operator_pk,
                watchtower_pk,
                security_council,
            )
            .into(),
        )],
    )
}

pub(crate) fn challenge_path_source_unspent(data: &ChallengePathBuildData) -> UnspentTxOut {
    challenge_path_source_unspent_for_keys(
        data.source_utxo.txout.value,
        data.bridge_version,
        data.operator_collateral_outpoint,
        data.participating_operator.xonly_pk,
        data.participating_watchtower.xonly_pk,
        &data.security_council,
    )
}

pub(crate) fn materialize_challenge_path_source_input(
    datasources: &mut impl BuildContextView,
) -> Result<SpendableTxIn, BridgeError> {
    let data = datasources.challenge_path()?;
    let expected = challenge_path_source_unspent(data);
    if data.source_utxo.txout.script_pubkey != expected.txout.script_pubkey {
        return Err(eyre!(
            "challenge-path source UTXO script_pubkey does not match the expected operator+watchtower inscription script"
        )
        .into());
    }

    Ok(SpendableTxIn::from_output(
        data.source_utxo.outpoint,
        &expected,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::blockdata::opcodes::all::{OP_CHECKSIGVERIFY, OP_ENDIF, OP_IF};
    use bitcoin::opcodes::{OP_FALSE, OP_TRUE};
    use bitcoin::script::Builder;
    use std::str::FromStr;
    use tx_builder::script::SpendableScript;

    fn xonly(hex: &str) -> XOnlyPublicKey {
        XOnlyPublicKey::from_str(hex).expect("valid x-only key")
    }

    #[test]
    fn security_council_inscription_pushes_match_clementine_actors_script_layout() {
        let watchtower_pk =
            xonly("7962d45b38e8bcf82fa8efa8432a01f20c9a53e24c7d3f11df197cb8e70926da");
        let operator_pk = xonly("2c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e668680991");
        let council_pk0 = xonly("9ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b");
        let council_pk1 = xonly("5ab4689e400a4a160cf01cd44730845a54768df8547dcdf073d964f109f18c30");
        let security_council = SecurityCouncil::new(vec![council_pk0, council_pk1], 1)
            .expect("valid security council");

        let script = InscriptionScript::new(
            vec![watchtower_pk, operator_pk],
            security_council_inscription_pushes(&security_council),
        )
        .to_script_buf();

        let expected = Builder::new()
            .push_x_only_key(&watchtower_pk)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&operator_pk)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_TRUE)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(PushBytesBuf::from(1_u32.to_le_bytes()))
            .push_slice(PushBytesBuf::from(2_u32.to_le_bytes()))
            .push_slice(PushBytesBuf::from(council_pk0.serialize()))
            .push_slice(PushBytesBuf::from(council_pk1.serialize()))
            .push_opcode(OP_ENDIF)
            .into_script();

        assert_eq!(script, expected);
    }
}
