//! FreezeRound transaction.
//!
//! The watchtower spends CircuitGenerated's freeze source to freeze one round of the operator. The
//! freeze output is what every Slash, ChallengeTimeout, DisproveTimeout and BurnChallenge of that
//! round spends. The OP_RETURN names the round, which gives each round its own txid, so a freeze
//! of one round cannot be spent by another round's transactions.

use crate::constants::V3;
use crate::protocol::ids::{Input, Output, RoundIdx, TransactionType};
use crate::protocol::spec::{InputSpec, TxSpec};
use crate::protocol::tx::circuit_generated::{CircuitGeneratedLeaf, CircuitGeneratedOutput};
use crate::protocol::tx::common::anchor_output_zero_sat;
use crate::protocol::{
    op_return_txout, BuildContextView, TxCache, TxCacheExt, UnspentTxOut, DEFAULT_SEQUENCE,
};
use bitcoin::script::PushBytesBuf;
use bitcoin::{OutPoint, TapSighashType, Transaction, TxOut, Txid};
use clementine_errors::BridgeError;
use tx_builder::scripts::Multisig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FreezeRoundInput {
    FreezeSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FreezeRoundOutput {
    Freeze,
    RoundIdx,
    Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FreezeRoundLeaf {
    OperatorWatchtower,
    SecurityCouncilMultisig,
}

pub(crate) fn spec() -> TxSpec<FreezeRoundInput, FreezeRoundOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![FreezeRoundInput::FreezeSource],
        vec![
            FreezeRoundOutput::Freeze,
            FreezeRoundOutput::RoundIdx,
            FreezeRoundOutput::Anchor,
        ],
    )
}

fn round_idx_txout(round: RoundIdx) -> TxOut {
    let payload = u32::try_from(round.0)
        .expect("round index fits u32")
        .to_le_bytes();
    op_return_txout(PushBytesBuf::from(payload))
}

/// The freeze output of the FreezeRound with `freeze_round_txid`.
pub(crate) fn freeze_outpoint(freeze_round_txid: Txid) -> OutPoint {
    let vout = spec()
        .output_index(&FreezeRoundOutput::Freeze)
        .expect("FreezeRound has a freeze output");
    OutPoint::new(
        freeze_round_txid,
        u32::try_from(vout).expect("output index fits u32"),
    )
}

/// The round of `tx` if `tx` is a FreezeRound of the setup that built `template`, for one of the
/// `num_round_txs` rounds the setup signs for.
///
/// `template` is the setup's FreezeRound of any round. A setup's FreezeRounds differ only in the
/// round OP_RETURN, so `tx` is one exactly when `template` with the round `tx` names has its txid.
pub(crate) fn freeze_round_idx(
    template: &Transaction,
    tx: &Transaction,
    num_round_txs: usize,
) -> Option<RoundIdx> {
    let index = spec().output_index(&FreezeRoundOutput::RoundIdx)?;
    let mut instructions = tx.output.get(index)?.script_pubkey.instructions();
    let Some(Ok(bitcoin::script::Instruction::Op(bitcoin::opcodes::all::OP_RETURN))) =
        instructions.next()
    else {
        return None;
    };
    let Some(Ok(bitcoin::script::Instruction::PushBytes(payload))) = instructions.next() else {
        return None;
    };
    let payload: [u8; 4] = payload.as_bytes().try_into().ok()?;
    let round = RoundIdx::new(u32::from_le_bytes(payload) as usize);
    if round.0 >= num_round_txs {
        return None;
    }

    let mut expected = template.clone();
    *expected.output.get_mut(index)? = round_idx_txout(round);
    (expected.compute_txid() == tx.compute_txid()).then_some(round)
}

impl FreezeRoundInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        let Self::FreezeSource = self;
        InputSpec::parent(
            TransactionType::CircuitGenerated,
            CircuitGeneratedOutput::FreezeSource,
            DEFAULT_SEQUENCE,
        )
        .leaf(CircuitGeneratedLeaf::Watchtower, TapSighashType::Default)
    }
}

impl From<FreezeRoundInput> for Input {
    fn from(value: FreezeRoundInput) -> Self {
        Input::FreezeRound(value)
    }
}

impl FreezeRoundOutput {
    pub(crate) fn materialize(
        self,
        tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let data = datasources.challenge_path()?;
        match self {
            Self::Freeze => {
                let source = cache
                    .get_required(TransactionType::CircuitGenerated)?
                    .get_spendable_output(CircuitGeneratedOutput::FreezeSource)?;
                Ok(UnspentTxOut::from_leaves(
                    source.get_prevout().value,
                    None,
                    vec![
                        // Both keys are required, so neither party can pin Slash, ChallengeTimeout,
                        // DisproveTimeout or BurnChallenge with a spend that is not presigned.
                        (
                            FreezeRoundLeaf::OperatorWatchtower.into(),
                            Multisig::new(
                                vec![
                                    data.participating_operator.xonly_pk,
                                    data.participating_watchtower.xonly_pk,
                                ],
                                2,
                            )?
                            .into(),
                        ),
                        (
                            FreezeRoundLeaf::SecurityCouncilMultisig.into(),
                            Multisig::new(
                                data.security_council.pks().to_vec(),
                                data.security_council.threshold(),
                            )?
                            .into(),
                        ),
                    ],
                ))
            }
            Self::RoundIdx => Ok(UnspentTxOut::from_partial(round_idx_txout(
                tx_type
                    .round_idx()
                    .expect("FreezeRoundOutput used with wrong tx_type"),
            ))),
            Self::Anchor => Ok(anchor_output_zero_sat()),
        }
    }
}

impl From<FreezeRoundOutput> for Output {
    fn from(value: FreezeRoundOutput) -> Self {
        Output::FreezeRound(value)
    }
}
