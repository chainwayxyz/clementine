use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::state::GarbledState;
use crate::protocol::ids::{RoundIdx, TransactionType};
use crate::protocol::tx::circuit_generated::CircuitGeneratedOutput;
use crate::protocol::tx::freeze_round::{freeze_outpoint, freeze_round_idx};
use crate::protocol::{build_batch, BatchName, ChallengePathBuildContext, TxCacheExt};
use bitcoin::{OutPoint, Transaction, Witness};
use clementine_errors::BridgeError;

use super::machine::Outcome::*;
use super::{
    context::StateContext,
    duty::Duty,
    machine::{Outcome, StateMachineCore},
    matcher::{self, WatchedTx},
};

#[derive(
    Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub enum GarbledChallengeEvent {
    /// Expected CircuitGenerated tx appeared on-chain.
    CircuitGeneratedSent,
    /// Challenge source UTXO was spent by something other than CircuitGenerated.
    SourceSpentUnexpected,
    /// CircuitGenerated's freeze source was spent, by a FreezeRound or by anything else.
    FreezeSourceSpent,
    /// The round's freeze was spent, which ends the challenge. ChallengeTimeout, DisproveTimeout,
    /// BurnChallenge and Slash all spend it.
    FreezeSpent,
    PostChallengeSent,
    AssertSent,
    AssertTimeoutSent,
    /// A Disprove landed: the operator's proof was invalid.
    DisproveSent,
    /// The PostChallenge delay after FreezeRound has passed and PostChallenge should be attempted.
    TimeToSendPostChallenge,
    /// Challenge connector was taken by something other than PostChallenge.
    ChallengeConnectorTaken,
    /// Assert connector was taken by something other than Assert or AssertTimeout.
    AssertConnectorTaken,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum State {
    WaitingForCircuitGenerated,
    /// The challenge path exists: waiting for PostChallenge, and for a freeze in any state.
    CircuitGenerated,
    PostChallengeSeen,
    AssertSeen,
    /// Terminal: this machine has nothing left to watch. After Disprove or AssertTimeout, Slash
    /// can still spend the freeze. It does not record which side the challenge settled for.
    ChallengeFinished,
}

/// A confirmed FreezeRound of this setup.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedFreeze {
    pub round: RoundIdx,
    pub height: u32,
    pub outpoint: OutPoint,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GarbledChallengeProgress {
    pub freeze: Option<ObservedFreeze>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct GarbledChallengeDerivedTxs {
    pub(crate) circuit_generated: WatchedTx,
    pub(crate) post_challenge: WatchedTx,
    pub(crate) assert: WatchedTx,
    pub(crate) assert_timeout: WatchedTx,
    /// Every `Disprove(i)` has this txid; only the witness differs.
    pub(crate) disprove: WatchedTx,
    pub(crate) freeze_source_outpoint: OutPoint,
    /// Unsigned FreezeRound of round 0, to recognize this setup's FreezeRound of any round.
    pub(crate) freeze_round_template: Transaction,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GarbledChallengeStateMachine {
    pub(crate) source_outpoint: OutPoint,
    pub(crate) txs: GarbledChallengeDerivedTxs,
    pub(crate) matchers: matcher::MatcherMap<GarbledChallengeEvent>,
    pub(crate) progress: GarbledChallengeProgress,
}

impl GarbledChallengeStateMachine {
    pub(crate) fn matches_key(&self, source_outpoint: OutPoint) -> bool {
        self.source_outpoint == source_outpoint
    }

    pub(crate) fn new(
        state: GarbledState,
        paramset: &'static ProtocolParamset,
    ) -> Result<Self, eyre::Report> {
        let (source_outpoint, txs) = Self::derive_txs_from_state(&state, paramset)?;
        let mut machine = Self {
            source_outpoint,
            txs,
            matchers: matcher::MatcherMap::new(),
            progress: GarbledChallengeProgress { freeze: None },
        };
        machine.install_waiting_for_circuit_generated_matchers();
        Ok(machine)
    }

    fn derive_txs_from_state(
        state: &GarbledState,
        paramset: &'static ProtocolParamset,
    ) -> Result<(OutPoint, GarbledChallengeDerivedTxs), eyre::Report> {
        let challenge_path = state.to_challenge_path_build_data();
        let source_outpoint = challenge_path.source_utxo.outpoint;
        let mut build_context = ChallengePathBuildContext::new(paramset, challenge_path);
        let txs = build_batch(
            &mut build_context,
            &BatchName::Txs(vec![
                TransactionType::CircuitGenerated,
                TransactionType::PostChallenge,
                TransactionType::Assert,
                TransactionType::AssertTimeout,
                TransactionType::Disprove(0),
                TransactionType::FreezeRound(RoundIdx::new(0)),
            ]),
        )?;
        let circuit_generated = txs.get_required(TransactionType::CircuitGenerated)?;

        Ok((
            source_outpoint,
            GarbledChallengeDerivedTxs {
                circuit_generated: WatchedTx::new(circuit_generated)?,
                post_challenge: WatchedTx::new(txs.get_required(TransactionType::PostChallenge)?)?,
                assert: WatchedTx::new(txs.get_required(TransactionType::Assert)?)?,
                assert_timeout: WatchedTx::new(txs.get_required(TransactionType::AssertTimeout)?)?,
                disprove: WatchedTx::new(txs.get_required(TransactionType::Disprove(0))?)?,
                freeze_source_outpoint: *circuit_generated
                    .get_spendable_output(CircuitGeneratedOutput::FreezeSource)?
                    .get_prev_outpoint(),
                freeze_round_template: txs
                    .get_required(TransactionType::FreezeRound(RoundIdx::new(0)))?
                    .transaction()
                    .clone(),
            },
        ))
    }

    fn first_input_witness(
        context: &StateContext,
        watched: &WatchedTx,
    ) -> Result<Witness, BridgeError> {
        Ok(context
            .spending_tx(&watched.outpoint())?
            .input
            .first()
            .ok_or_else(|| eyre::eyre!("spending transaction has no inputs"))?
            .witness
            .clone())
    }

    fn queue_challenge_path_txs(&mut self, context: &mut StateContext) {
        context.dispatch_duty(Duty::QueueGarbledChallengePathTxs {
            source_outpoint: self.source_outpoint,
        });
    }

    /// Watches the freeze source until a freeze confirms, and the freeze after that.
    fn install_freeze_matchers(&mut self) {
        match &self.progress.freeze {
            None => self.matchers.insert(
                matcher::Matcher::spent(self.txs.freeze_source_outpoint),
                GarbledChallengeEvent::FreezeSourceSpent,
            ),
            Some(freeze) => self.matchers.insert(
                matcher::Matcher::spent(freeze.outpoint),
                GarbledChallengeEvent::FreezeSpent,
            ),
        }
    }

    fn install_post_challenge_deadline(&mut self, post_challenge_delay: u16) {
        if let Some(freeze) = &self.progress.freeze {
            self.matchers.insert(
                matcher::Matcher::BlockHeight(freeze.height + u32::from(post_challenge_delay)),
                GarbledChallengeEvent::TimeToSendPostChallenge,
            );
        }
    }

    fn install_waiting_for_circuit_generated_matchers(&mut self) {
        self.matchers.clear();
        self.matchers.insert(
            self.txs.circuit_generated.confirmed(),
            GarbledChallengeEvent::CircuitGeneratedSent,
        );
        self.matchers.insert(
            self.txs.circuit_generated.cannot_confirm(),
            GarbledChallengeEvent::SourceSpentUnexpected,
        );
    }

    fn install_circuit_generated_matchers(&mut self, post_challenge_delay: u16) {
        self.matchers.clear();
        self.matchers.insert(
            self.txs.post_challenge.confirmed(),
            GarbledChallengeEvent::PostChallengeSent,
        );
        self.matchers.insert(
            self.txs.post_challenge.cannot_confirm(),
            GarbledChallengeEvent::ChallengeConnectorTaken,
        );
        self.install_freeze_matchers();
        self.install_post_challenge_deadline(post_challenge_delay);
    }

    fn install_post_challenge_seen_matchers(&mut self) {
        self.matchers.clear();
        self.matchers.insert(
            self.txs.assert.confirmed(),
            GarbledChallengeEvent::AssertSent,
        );
        self.matchers.insert(
            self.txs.assert_timeout.confirmed(),
            GarbledChallengeEvent::AssertTimeoutSent,
        );
        self.matchers.insert(
            matcher::Matcher::spent_by_other_than(
                self.txs.assert.outpoint(),
                vec![self.txs.assert.txid(), self.txs.assert_timeout.txid()],
            ),
            GarbledChallengeEvent::AssertConnectorTaken,
        );
        self.install_freeze_matchers();
    }

    fn install_assert_seen_matchers(&mut self) {
        self.matchers.clear();
        self.matchers.insert(
            self.txs.disprove.confirmed(),
            GarbledChallengeEvent::DisproveSent,
        );
        self.install_freeze_matchers();
    }
}

impl GarbledChallengeStateMachine {
    /// Records the FreezeRound that spent the freeze source, which can confirm in any state after
    /// CircuitGenerated, before or after the claim. Each side then queues the transactions that
    /// spend the freeze, and whatever spends it ends the challenge.
    fn on_freeze_source_spent(
        &mut self,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        let spender = context.spending_tx(&self.txs.freeze_source_outpoint)?;
        let Some(round) = freeze_round_idx(
            &self.txs.freeze_round_template,
            spender,
            context.config.protocol_paramset.num_round_txs,
        ) else {
            // Not a FreezeRound of a round the setup signs for, so no Slash or timeout can spend
            // it, and no other freeze of this setup can ever exist.
            return Ok(Transition(State::ChallengeFinished));
        };
        let freeze = ObservedFreeze {
            round,
            height: context.height()?,
            outpoint: freeze_outpoint(spender.compute_txid()),
        };
        self.progress.freeze = Some(freeze);
        self.install_freeze_matchers();
        context.dispatch_duty(Duty::QueueGarbledFreezeTxs {
            source_outpoint: self.source_outpoint,
            round_idx: round,
        });
        Ok(Handled)
    }

    async fn waiting_for_circuit_generated(
        &mut self,
        event: &GarbledChallengeEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            GarbledChallengeEvent::CircuitGeneratedSent => {
                self.queue_challenge_path_txs(context);
                self.install_circuit_generated_matchers(context.config.post_challenge_delay());
                Ok(Transition(State::CircuitGenerated))
            }
            GarbledChallengeEvent::SourceSpentUnexpected => {
                Ok(Transition(State::ChallengeFinished))
            }
            _ => Err(self.unhandled(event)),
        }
    }

    async fn circuit_generated(
        &mut self,
        event: &GarbledChallengeEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            GarbledChallengeEvent::PostChallengeSent => {
                // The operator's duty handler defers Assert until its header chain has more
                // work than the watchtower committed, if the watchtower's proof is valid.
                context.dispatch_duty(Duty::GarbledChallengeSendAssert {
                    source_outpoint: self.source_outpoint,
                    post_challenge_witness: Self::first_input_witness(
                        context,
                        &self.txs.post_challenge,
                    )?,
                });
                self.install_post_challenge_seen_matchers();
                Ok(Transition(State::PostChallengeSeen))
            }
            GarbledChallengeEvent::TimeToSendPostChallenge => {
                context.dispatch_duty(Duty::GarbledChallengeSendPostChallenge {
                    source_outpoint: self.source_outpoint,
                    min_hcp_height: context.height()?,
                });
                Ok(Handled)
            }
            GarbledChallengeEvent::ChallengeConnectorTaken => {
                self.matchers
                    .remove_events(&GarbledChallengeEvent::TimeToSendPostChallenge);
                self.matchers
                    .remove_events(&GarbledChallengeEvent::PostChallengeSent);
                Ok(Handled)
            }
            GarbledChallengeEvent::FreezeSourceSpent => {
                let outcome = self.on_freeze_source_spent(context)?;
                // Does nothing if the spender was not a FreezeRound.
                self.install_post_challenge_deadline(context.config.post_challenge_delay());
                Ok(outcome)
            }
            GarbledChallengeEvent::FreezeSpent => Ok(Transition(State::ChallengeFinished)),
            _ => Err(self.unhandled(event)),
        }
    }

    async fn post_challenge_seen(
        &mut self,
        event: &GarbledChallengeEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            GarbledChallengeEvent::AssertSent => {
                context.dispatch_duty(Duty::GarbledChallengeProcessAssert {
                    source_outpoint: self.source_outpoint,
                    assert_witness: Self::first_input_witness(context, &self.txs.assert)?,
                });
                self.install_assert_seen_matchers();
                Ok(Transition(State::AssertSeen))
            }
            GarbledChallengeEvent::AssertTimeoutSent => Ok(Transition(State::ChallengeFinished)),
            GarbledChallengeEvent::AssertConnectorTaken => {
                self.matchers
                    .remove_events(&GarbledChallengeEvent::AssertSent);
                self.matchers
                    .remove_events(&GarbledChallengeEvent::AssertTimeoutSent);
                Ok(Handled)
            }
            GarbledChallengeEvent::FreezeSourceSpent => self.on_freeze_source_spent(context),
            GarbledChallengeEvent::FreezeSpent => Ok(Transition(State::ChallengeFinished)),
            _ => Err(self.unhandled(event)),
        }
    }

    async fn assert_seen(
        &mut self,
        event: &GarbledChallengeEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            GarbledChallengeEvent::DisproveSent => Ok(Transition(State::ChallengeFinished)),
            GarbledChallengeEvent::FreezeSourceSpent => self.on_freeze_source_spent(context),
            GarbledChallengeEvent::FreezeSpent => Ok(Transition(State::ChallengeFinished)),
            _ => Err(self.unhandled(event)),
        }
    }

    async fn on_terminal_entry(&mut self, _context: &mut StateContext) -> Result<(), BridgeError> {
        self.matchers.clear();
        Ok(())
    }
}

#[async_trait::async_trait]
impl StateMachineCore for GarbledChallengeStateMachine {
    type State = State;
    type Event = GarbledChallengeEvent;

    const MACHINE_TYPE: &'static str = "garbled_challenge";

    fn initial_state() -> Self::State {
        State::WaitingForCircuitGenerated
    }

    fn machine_key(&self) -> String {
        self.source_outpoint.to_string()
    }

    fn describe(&self) -> String {
        format!(
            "garbled challenge state machine for source {}",
            self.source_outpoint
        )
    }

    fn matchers(&self) -> &matcher::MatcherMap<Self::Event> {
        &self.matchers
    }

    fn matchers_mut(&mut self) -> &mut matcher::MatcherMap<Self::Event> {
        &mut self.matchers
    }

    async fn dispatch(
        &mut self,
        state: &mut Self::State,
        event: &Self::Event,
        ctx: &mut StateContext,
    ) -> Result<Outcome<Self::State>, BridgeError> {
        match state {
            State::WaitingForCircuitGenerated => {
                self.waiting_for_circuit_generated(event, ctx).await
            }
            State::CircuitGenerated => self.circuit_generated(event, ctx).await,
            State::PostChallengeSeen => self.post_challenge_seen(event, ctx).await,
            State::AssertSeen => self.assert_seen(event, ctx).await,
            // Terminal: the entry action dropped every matcher, so nothing can be delivered here.
            State::ChallengeFinished => Err(self.unhandled(event)),
        }
    }

    async fn entry(
        &mut self,
        state: &Self::State,
        ctx: &mut StateContext,
    ) -> Result<(), BridgeError> {
        match state {
            State::ChallengeFinished => self.on_terminal_entry(ctx).await,
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::{Actor, WinternitzDerivationPath};
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::protocol::{
        ChallengePathBuildData, ChallengePathParticipantData, TxCache, TxCacheExt,
    };

    use crate::garbled_setup::protocol::{GarbledSetupIdentity, GarbledSetupParticipantRole};
    use crate::garbled_setup::test_helpers::test_setup_entropy;
    use crate::protocol::tx::freeze_round::FreezeRoundOutput;
    use clementine_primitives::UTXO;

    use bitcoin::absolute::LockTime;
    use bitcoin::block;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{
        Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };

    const FREEZE_ROUND: RoundIdx = RoundIdx(1);

    fn post_challenge_delay() -> u16 {
        crate::config::WatchtowerConfig::default().post_challenge_delay(&REGTEST_PARAMSET)
    }

    fn actor(byte: u8) -> Actor {
        Actor::new(
            SecretKey::from_slice(&[byte; 32]).unwrap(),
            REGTEST_PARAMSET.network,
        )
    }

    fn sample_setup() -> (GarbledState, TxCache) {
        let operator = actor(1);
        let watchtower = actor(2);
        let security_council =
            crate::config::SecurityCouncil::new(vec![actor(5).xonly_pk, actor(6).xonly_pk], 2)
                .expect("valid security council");
        let operator_collateral_outpoint = OutPoint {
            txid: Txid::from_byte_array([1; 32]),
            vout: 7,
        };
        let source_utxo = UTXO {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([3; 32]),
                vout: 4,
            },
            txout: TxOut {
                value: REGTEST_PARAMSET.challenge_source_utxo_value,
                script_pubkey: bitcoin::ScriptBuf::new(),
            },
        };
        let wt_path = WinternitzDerivationPath::for_challenge_path_source(source_utxo.outpoint);
        let mut challenge_path = ChallengePathBuildData::new(
            REGTEST_PARAMSET.bridge_version,
            ChallengePathParticipantData {
                xonly_pk: operator.xonly_pk,
            },
            ChallengePathParticipantData {
                xonly_pk: watchtower.xonly_pk,
            },
            operator_collateral_outpoint,
            source_utxo,
            security_council.clone(),
            watchtower
                .derive_winternitz_pk(wt_path, &REGTEST_PARAMSET)
                .unwrap(),
            Some(watchtower.xonly_pk),
            vec![[7u8; 20], [8u8; 20]],
            Some([9u8; 32]),
        );
        challenge_path.source_utxo.txout.script_pubkey =
            challenge_path.expected_source_txout().script_pubkey;
        let mut build_context =
            ChallengePathBuildContext::new(&REGTEST_PARAMSET, challenge_path.clone());
        let txs = build_batch(
            &mut build_context,
            &BatchName::Txs(vec![
                TransactionType::CircuitGenerated,
                TransactionType::FreezeRound(RoundIdx::new(0)),
                TransactionType::FreezeRound(FREEZE_ROUND),
                TransactionType::PostChallenge,
                TransactionType::Assert,
                TransactionType::ChallengeTimeout(FREEZE_ROUND),
                TransactionType::AssertTimeout,
                TransactionType::Disprove(1),
                TransactionType::DisproveTimeout(FREEZE_ROUND),
            ]),
        )
        .unwrap();
        let identity = GarbledSetupIdentity::new(
            REGTEST_PARAMSET.bridge_version,
            operator.xonly_pk,
            watchtower.xonly_pk,
            operator_collateral_outpoint,
            security_council,
        );
        let state = GarbledState::from_persisted(
            identity,
            challenge_path.source_utxo.clone(),
            GarbledSetupParticipantRole::Operator,
            test_setup_entropy(),
            challenge_path.watchtower_challenge_winternitz_pk,
            watchtower.xonly_pk,
            challenge_path.burn_seed.unwrap(),
            challenge_path.disprove_hashes,
            None,
            None,
        );
        (state, txs)
    }

    fn spending(outpoint: OutPoint) -> Transaction {
        Transaction {
            version: crate::constants::V3,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    fn block_at(height: u32, txdata: Vec<Transaction>) -> (u32, Block) {
        (
            height,
            Block {
                header: block::Header {
                    version: block::Version::ONE,
                    prev_blockhash: bitcoin::BlockHash::all_zeros(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                    nonce: 0,
                },
                txdata,
            },
        )
    }

    fn events_in(
        machine: &GarbledChallengeStateMachine,
        height: u32,
        txdata: Vec<Transaction>,
    ) -> Vec<GarbledChallengeEvent> {
        machine.match_chain(&crate::states::chain::ChainView::from_blocks(
            &[block_at(height, txdata)],
            height,
        ))
    }

    fn tx(txs: &TxCache, tx_type: TransactionType) -> Transaction {
        txs.get_required(tx_type).unwrap().transaction().clone()
    }

    fn observed_freeze(txs: &TxCache, height: u32) -> ObservedFreeze {
        ObservedFreeze {
            round: FREEZE_ROUND,
            height,
            outpoint: *txs
                .get_required(TransactionType::FreezeRound(FREEZE_ROUND))
                .unwrap()
                .get_spendable_output(FreezeRoundOutput::Freeze)
                .unwrap()
                .get_prev_outpoint(),
        }
    }

    #[test]
    fn freeze_round_names_its_round() {
        let (_record, txs) = sample_setup();
        let template = tx(&txs, TransactionType::FreezeRound(RoundIdx::new(0)));
        let freeze_round = tx(&txs, TransactionType::FreezeRound(FREEZE_ROUND));
        let num_rounds = REGTEST_PARAMSET.num_round_txs;
        assert_eq!(
            freeze_round_idx(&template, &freeze_round, num_rounds),
            Some(FREEZE_ROUND)
        );
        assert_eq!(
            freeze_round_idx(&template, &freeze_round, FREEZE_ROUND.0),
            None,
            "a round the setup does not sign for"
        );
        assert_eq!(
            freeze_round_idx(
                &template,
                &tx(&txs, TransactionType::PostChallenge),
                num_rounds
            ),
            None
        );

        let mut lookalike = freeze_round;
        lookalike.output[0].value += Amount::from_sat(1);
        assert_eq!(freeze_round_idx(&template, &lookalike, num_rounds), None);
    }

    #[test]
    fn matcher_flow_tracks_circuit_generated_to_disprove() {
        let (record, txs) = sample_setup();
        let mut machine = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        let delay = post_challenge_delay();

        machine.install_waiting_for_circuit_generated_matchers();
        assert_eq!(
            events_in(
                &machine,
                1,
                vec![tx(&txs, TransactionType::CircuitGenerated)]
            ),
            vec![GarbledChallengeEvent::CircuitGeneratedSent]
        );

        machine.install_circuit_generated_matchers(delay);
        assert_eq!(
            events_in(&machine, 2, vec![tx(&txs, TransactionType::PostChallenge)]),
            vec![GarbledChallengeEvent::PostChallengeSent]
        );
        assert_eq!(
            events_in(
                &machine,
                2,
                vec![tx(&txs, TransactionType::FreezeRound(FREEZE_ROUND))]
            ),
            vec![GarbledChallengeEvent::FreezeSourceSpent]
        );
        assert_eq!(
            events_in(
                &machine,
                3,
                vec![spending(machine.txs.post_challenge.outpoint())]
            ),
            vec![GarbledChallengeEvent::ChallengeConnectorTaken]
        );

        machine.progress.freeze = Some(observed_freeze(&txs, 10));
        machine.install_circuit_generated_matchers(delay);
        assert_eq!(
            events_in(&machine, 10 + u32::from(delay), Vec::new()),
            vec![GarbledChallengeEvent::TimeToSendPostChallenge]
        );

        machine.install_post_challenge_seen_matchers();
        assert_eq!(
            events_in(&machine, 21, vec![tx(&txs, TransactionType::Assert)]),
            vec![GarbledChallengeEvent::AssertSent]
        );
        assert_eq!(
            events_in(&machine, 21, vec![spending(machine.txs.assert.outpoint())]),
            vec![GarbledChallengeEvent::AssertConnectorTaken]
        );

        // The machine watches Disprove(0), and every Disprove(i) has the same txid.
        machine.install_assert_seen_matchers();
        assert_eq!(
            events_in(&machine, 22, vec![tx(&txs, TransactionType::Disprove(1))]),
            vec![GarbledChallengeEvent::DisproveSent]
        );
        assert_eq!(
            events_in(
                &machine,
                23,
                vec![spending(observed_freeze(&txs, 10).outpoint)]
            ),
            vec![GarbledChallengeEvent::FreezeSpent]
        );
    }

    #[test]
    fn timeout_branch_matchers_detect_closing_transactions() {
        let (record, txs) = sample_setup();
        let mut machine = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        machine.progress.freeze = Some(observed_freeze(&txs, 1));

        machine.install_circuit_generated_matchers(post_challenge_delay());
        assert_eq!(
            events_in(
                &machine,
                2,
                vec![tx(&txs, TransactionType::ChallengeTimeout(FREEZE_ROUND))]
            ),
            vec![GarbledChallengeEvent::FreezeSpent]
        );

        machine.install_post_challenge_seen_matchers();
        assert_eq!(
            events_in(&machine, 3, vec![tx(&txs, TransactionType::AssertTimeout)]),
            vec![GarbledChallengeEvent::AssertTimeoutSent]
        );

        machine.install_assert_seen_matchers();
        assert_eq!(
            events_in(
                &machine,
                4,
                vec![tx(&txs, TransactionType::DisproveTimeout(FREEZE_ROUND))]
            ),
            vec![GarbledChallengeEvent::FreezeSpent]
        );
    }

    #[test]
    fn snapshot_excludes_the_cursor_and_json_reload_preserves_progress() {
        let (record, txs) = sample_setup();
        let mut machine = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();

        machine.progress.freeze = Some(observed_freeze(&txs, 10));
        machine.install_assert_seen_matchers();

        let wrapped = crate::states::machine::StateMachine::from_inner(machine, State::AssertSeen);

        let json = serde_json::to_string(&wrapped).unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(snapshot["inner"]["txs"]["post_challenge"]["txid"].is_string());
        assert_eq!(snapshot["state"], "AssertSeen");
        assert!(snapshot.get("scanned_through").is_none());
        assert!(snapshot.get("unsaved_progress").is_none());
        assert!(snapshot.get("last_block_hash").is_none());

        let loaded: crate::states::machine::StateMachine<GarbledChallengeStateMachine> =
            serde_json::from_str(&json).unwrap();

        assert_eq!(loaded.progress.freeze, Some(observed_freeze(&txs, 10)));
        assert_eq!(
            events_in(
                &loaded,
                7,
                vec![tx(&txs, TransactionType::DisproveTimeout(FREEZE_ROUND))]
            ),
            vec![GarbledChallengeEvent::FreezeSpent]
        );
    }

    async fn request_context() -> (
        crate::states::context::StateContext,
        clementine_extended_rpc::RegtestNode,
    ) {
        let mut config = crate::test::common::create_test_config_with_thread_name().await;
        let regtest = crate::test::common::create_regtest_rpc(&mut config).await;
        let rpc = clementine_extended_rpc::ExtendedBitcoinRpc::connect(
            &config.bitcoin_rpc,
            config.finality_depth,
            None,
        )
        .await
        .unwrap();
        (
            crate::states::context::StateContext::for_request(config, rpc),
            regtest,
        )
    }

    async fn apply_all(
        machine: &mut crate::states::machine::StateMachine<GarbledChallengeStateMachine>,
        view: &crate::states::chain::ChainView,
        ctx: &mut crate::states::context::StateContext,
    ) {
        while machine.apply_next_event(view, ctx).await.unwrap() {}
    }

    async fn apply_events(
        inner: GarbledChallengeStateMachine,
        state: State,
        events: &[GarbledChallengeEvent],
        ctx: &mut crate::states::context::StateContext,
    ) -> State {
        let mut machine = crate::states::machine::StateMachine::from_inner(inner, state);
        for event in events {
            machine.handle(event, ctx).await.unwrap();
        }
        machine.state().clone()
    }

    fn queued_post_challenge(ctx: &crate::states::context::StateContext) -> bool {
        ctx.duties().iter().any(|duty| {
            matches!(
                duty,
                crate::states::duty::Duty::GarbledChallengeSendPostChallenge { .. }
            )
        })
    }

    fn queued_assert(ctx: &crate::states::context::StateContext) -> bool {
        ctx.duties().iter().any(|duty| {
            matches!(
                duty,
                crate::states::duty::Duty::GarbledChallengeSendAssert { .. }
            )
        })
    }

    #[tokio::test]
    async fn every_closing_event_finishes_the_challenge() {
        let (record, _txs) = sample_setup();
        let inner = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        let (mut ctx, _regtest) = request_context().await;

        for (state, event) in [
            (State::CircuitGenerated, GarbledChallengeEvent::FreezeSpent),
            (
                State::PostChallengeSeen,
                GarbledChallengeEvent::AssertTimeoutSent,
            ),
            (State::AssertSeen, GarbledChallengeEvent::DisproveSent),
            (State::AssertSeen, GarbledChallengeEvent::FreezeSpent),
        ] {
            assert_eq!(
                apply_events(inner.clone(), state, &[event], &mut ctx).await,
                State::ChallengeFinished
            );
        }
    }

    /// FreezeRound records its round, asks both sides to queue what spends the freeze, and starts
    /// the PostChallenge delay.
    #[tokio::test]
    async fn freeze_round_queues_its_spends_and_the_post_challenge_deadline() {
        let (record, txs) = sample_setup();
        let mut inner = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        inner.install_circuit_generated_matchers(post_challenge_delay());

        let deadline = 5 + u32::from(post_challenge_delay());
        let view = crate::states::chain::ChainView::from_blocks(
            &[
                block_at(
                    5,
                    vec![tx(&txs, TransactionType::FreezeRound(FREEZE_ROUND))],
                ),
                block_at(deadline, Vec::new()),
            ],
            deadline,
        );
        let mut machine =
            crate::states::machine::StateMachine::from_inner(inner, State::CircuitGenerated);
        let (mut ctx, _regtest) = request_context().await;
        apply_all(&mut machine, &view, &mut ctx).await;

        assert_eq!(machine.progress.freeze, Some(observed_freeze(&txs, 5)));
        assert!(ctx.duties().iter().any(|duty| matches!(
            duty,
            crate::states::duty::Duty::QueueGarbledFreezeTxs { round_idx, .. }
                if *round_idx == FREEZE_ROUND
        )));
        assert!(ctx.duties().iter().any(|duty| matches!(
            duty,
            crate::states::duty::Duty::GarbledChallengeSendPostChallenge {
                min_hcp_height,
                ..
            } if *min_hcp_height == deadline
        )));
        assert_eq!(*machine.state(), State::CircuitGenerated);
    }

    #[tokio::test]
    async fn a_freeze_source_spend_that_is_not_a_freeze_finishes_the_challenge() {
        let (record, _txs) = sample_setup();
        let mut inner = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        inner.install_circuit_generated_matchers(post_challenge_delay());

        let view = crate::states::chain::ChainView::from_blocks(
            &[block_at(
                5,
                vec![spending(inner.txs.freeze_source_outpoint)],
            )],
            5,
        );
        let mut machine =
            crate::states::machine::StateMachine::from_inner(inner, State::CircuitGenerated);
        let (mut ctx, _regtest) = request_context().await;
        apply_all(&mut machine, &view, &mut ctx).await;

        assert_eq!(*machine.state(), State::ChallengeFinished);
    }

    #[tokio::test]
    async fn deadline_coinciding_with_post_challenge_queues_only_assert() {
        let (record, txs) = sample_setup();
        let mut inner = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        inner.progress.freeze = Some(observed_freeze(&txs, 10));
        inner.install_circuit_generated_matchers(post_challenge_delay());

        let deadline = 10 + u32::from(post_challenge_delay());
        let view = crate::states::chain::ChainView::from_blocks(
            &[block_at(
                deadline,
                vec![tx(&txs, TransactionType::PostChallenge)],
            )],
            deadline,
        );
        let mut machine =
            crate::states::machine::StateMachine::from_inner(inner, State::CircuitGenerated);
        let (mut ctx, _regtest) = request_context().await;
        apply_all(&mut machine, &view, &mut ctx).await;

        assert!(!queued_post_challenge(&ctx));
        assert!(queued_assert(&ctx));
        assert_eq!(*machine.state(), State::PostChallengeSeen);
    }

    #[tokio::test]
    async fn unexpected_challenge_connector_spend_drops_the_deadline() {
        let (record, txs) = sample_setup();
        let mut inner = GarbledChallengeStateMachine::new(record, &REGTEST_PARAMSET).unwrap();
        inner.progress.freeze = Some(observed_freeze(&txs, 10));
        inner.install_circuit_generated_matchers(post_challenge_delay());

        let deadline = 10 + u32::from(post_challenge_delay());
        let view = crate::states::chain::ChainView::from_blocks(
            &[
                block_at(11, vec![spending(inner.txs.post_challenge.outpoint())]),
                block_at(deadline, Vec::new()),
            ],
            deadline,
        );
        let mut machine =
            crate::states::machine::StateMachine::from_inner(inner, State::CircuitGenerated);
        let (mut ctx, _regtest) = request_context().await;
        apply_all(&mut machine, &view, &mut ctx).await;

        assert!(!queued_post_challenge(&ctx));
        assert_eq!(*machine.state(), State::CircuitGenerated);
    }
}
