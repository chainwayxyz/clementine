mod slots;

use std::collections::HashSet;

use crate::config::protocol::ProtocolParamset;
use crate::protocol::deposit::{DepositData, OperatorData};
use crate::protocol::ids::{KickoffId, KickoffSlot, RoundIdx, TransactionType};
#[cfg(test)]
use crate::protocol::signed_extended_kickoff_indices;
use crate::protocol::tx::{
    extended_round::ExtendedRoundOutput, kickoff::kickoff_move_txid_for_operator, move_to_vault,
    round::RoundOutput,
};
use crate::protocol::{BatchName, RoundBuildContext, TxCache, TxCacheExt, TxHandler};
#[cfg(test)]
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, Transaction};
use clementine_errors::BridgeError;

#[cfg(test)]
use slots::KickoffRequestState;
pub use slots::RoundKickoffs;
use slots::{ExtendedRoundState, KickoffRequests};

use super::machine::Outcome::*;
use super::{
    context::StateContext,
    duty::Duty,
    machine::{Outcome, StateMachineCore},
    matcher::{self, WatchedTx},
};

/// Events that change the state of the round state machine.
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RoundEvent {
    /// Event that is dispatched when a kickoff utxo in a round tx is spent.
    KickoffUtxoUsed {
        kickoff_id: KickoffId,
        kickoff_outpoint: OutPoint,
    },
    /// Event that is dispatched when the extended round tx of a round is mined.
    ExtendedRoundSent {
        round_idx: RoundIdx,
    },
    /// Event that is dispatched when the extended-round generator is spent without opening the
    /// canonical extended round. Once burned, that round can no longer be extended.
    ExtendedRoundGeneratorBurned {
        round_idx: RoundIdx,
    },
    /// Event that is dispatched when the end-round tx is mined.
    EndRoundSent {
        round_idx: RoundIdx,
    },
    /// Event that is dispatched when the next ready to reimburse tx is mined.
    ReadyToReimburseSent {
        round_idx: RoundIdx,
    },
    /// Event that is dispatched when EndRound's ReadyToReimburse timelock should be checked.
    ReadyToReimburseCheckDue {
        round_idx: RoundIdx,
    },
    /// Event that is dispatched when the next round tx is mined.
    RoundSent {
        round_idx: RoundIdx,
    },
    /// This event is sent if operators collateral was spent in any way other than default behaviour (default is round -> ready to reimburse -> round -> ready to reimburse -> ...)
    /// It means operator stopped participating in the protocol and can no longer participate in clementine bridge protocol.
    /// This machine stops tracking it, see [`RoundStateMachine::on_operator_exit_entry`].
    OperatorExit,
    NewKickoffRequest {
        move_to_vault_txid: bitcoin::Txid,
        deposit_data: Box<DepositData>,
    },
    EndRoundRequest,
    /// Event that is dispatched when the operator starts with a round machine it already had. Its
    /// configuration may have changed while it was stopped.
    OperatorRestarted,
    /// Event that is dispatched when the vault output of a MoveToVault this operator kicked off for
    /// is spent, whichever transaction spent it.
    VaultSpent {
        move_to_vault_txid: bitcoin::Txid,
    },
    /// Event that is dispatched when a reimbursement connector of a round is spent, either by the
    /// Reimburse of the previous round's kickoff in that slot or by a burn.
    ReimburseUtxoUsed {
        round_idx: RoundIdx,
        slot: KickoffSlot,
        reimburse_outpoint: OutPoint,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum State {
    InitialCollateral,
    RoundTx {
        round_idx: RoundIdx,
        kickoffs: RoundKickoffs,
    },
    OperatorExit,
    EndRound {
        round_idx: RoundIdx,
    },
    ReadyToReimburse {
        round_idx: RoundIdx,
    },
}

/// A kickoff of the tracked operator that can still be reimbursed.
///
/// Its reimbursement connector lives in the round after the kickoff's own, and must be left
/// unspent until the Reimburse lands. The record is dropped once that connector is consumed, or
/// once the deposit's vault output is spent, which is what makes the Reimburse unable to confirm.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct LiveKickoff {
    kickoff_id: KickoffId,
    move_to_vault_txid: bitcoin::Txid,
}

/// State machine for the round state.
/// It has following states:
///     - `initial_collateral`: The initial collateral state, when the operator didn't create the first round tx yet.
///     - `round_tx`: The round tx state, when the operator's collateral utxo is currently in a round tx.
///     - `ready_to_reimburse`: The ready to reimburse state, when the operator's collateral utxo is currently in a ready to reimburse tx.
///     - `operator_exit`: The operator exit state, when the operator exited the protocol (collateral spent in a non-bridge tx).
///
/// It has following events:
/// - `KickoffUtxoUsed`: The kickoff utxo is used in a round tx. The state machine stores this utxo as used, reconciles its kickoff requests, and protects the reimbursement connector of a canonical kickoff.
/// - `ReadyToReimburseSent`: The ready to reimburse tx is sent. The state machine transitions to the ready to reimburse state.
/// - `RoundSent`: The round tx is sent. The state machine transitions to the round tx state.
/// - `OperatorExit`: The operator exited the protocol. The state machine transitions to the operator exit state. In this state, this machine stops tracking the operator's collateral.
///
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoundStateMachine {
    /// Maps matchers to the resulting round events.
    pub(crate) matchers: matcher::MatcherMap<RoundEvent>,
    /// Data of the operator that is being tracked.
    pub(crate) operator_data: OperatorData,
    kickoff_requests: KickoffRequests,
    extended_kickoff_rounds: HashSet<RoundIdx>,
    /// Kickoffs whose reimbursement connector must stay unspent, see [`LiveKickoff`].
    live_kickoffs: Vec<LiveKickoff>,
}

impl RoundStateMachine {
    pub fn new(operator_data: OperatorData) -> Self {
        Self {
            matchers: matcher::MatcherMap::new(),
            operator_data,
            kickoff_requests: KickoffRequests::default(),
            extended_kickoff_rounds: HashSet::new(),
            live_kickoffs: Vec::new(),
        }
    }

    /// Drops state-specific matchers while keeping the vault watches, since a deposit's vault can
    /// be spent at any point while a kickoff for it is live.
    ///
    /// No other watch outlives its round: EndRound is sent only once every kickoff and
    /// reimbursement connector and the extended-round generator of the round are spent.
    fn clear_state_specific_matchers(&mut self) {
        self.matchers
            .retain(|_, event| matches!(event, RoundEvent::VaultSpent { .. }));
    }

    /// Removes both mutually exclusive watches for an extended-round generator.
    fn clear_extended_round_generator_matchers(&mut self, round_idx: RoundIdx) {
        self.matchers
            .remove_events(&RoundEvent::ExtendedRoundSent { round_idx });
        self.matchers
            .remove_events(&RoundEvent::ExtendedRoundGeneratorBurned { round_idx });
    }
}
impl RoundStateMachine {
    /// Takes all watched reimbursement connectors consumed by the same transaction.
    ///
    /// One burn transaction consumes many of them at once, and the matcher map surfaces a single
    /// matcher per pass, so without this each connector would be handled on its own and every
    /// handling would re-dispatch a burn over the connectors the same transaction already spent.
    fn take_reimburse_spends_in_transaction(
        &mut self,
        current: (RoundIdx, KickoffSlot),
        current_outpoint: OutPoint,
        spending_tx: &Transaction,
    ) -> Vec<(RoundIdx, KickoffSlot)> {
        let spent_outpoints = spending_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect::<HashSet<_>>();
        let mut spends = vec![current];
        self.matchers.retain(|_, event| {
            let RoundEvent::ReimburseUtxoUsed {
                round_idx,
                slot,
                reimburse_outpoint,
            } = event
            else {
                return true;
            };
            if !spent_outpoints.contains(reimburse_outpoint) {
                return true;
            }
            if *reimburse_outpoint != current_outpoint {
                spends.push((*round_idx, *slot));
            }
            false
        });
        spends
    }

    /// Takes all watched kickoff connectors consumed by the same transaction.
    fn take_kickoff_spends_in_transaction(
        &mut self,
        current: (KickoffId, OutPoint),
        spending_tx: &Transaction,
    ) -> Vec<(KickoffId, OutPoint)> {
        let spent_outpoints = spending_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect::<HashSet<_>>();
        let mut spends = vec![current];
        self.matchers.retain(|_, event| {
            let RoundEvent::KickoffUtxoUsed {
                kickoff_id,
                kickoff_outpoint,
            } = event
            else {
                return true;
            };
            if !spent_outpoints.contains(kickoff_outpoint) {
                return true;
            }
            if *kickoff_outpoint != current.1 {
                spends.push((*kickoff_id, *kickoff_outpoint));
            }
            false
        });
        spends
    }

    /// Consumes every watched kickoff connector spent by one transaction and tracks the kickoff
    /// among them, if there is one.
    async fn consume_kickoff_spends(
        &mut self,
        current: (KickoffId, OutPoint),
        context: &mut StateContext,
    ) -> Result<(Transaction, Vec<(KickoffId, OutPoint)>), BridgeError> {
        let spending_tx = context.spending_tx(&current.1)?.clone();
        let spends = self.take_kickoff_spends_in_transaction(current, &spending_tx);

        // A canonical kickoff spends exactly one watched connector.
        if let [(kickoff_id, kickoff_outpoint)] = spends.as_slice() {
            if let Some(move_to_vault_txid) = kickoff_move_txid_for_operator(
                &spending_tx,
                *kickoff_outpoint,
                self.operator_data.xonly_pk,
            ) {
                if kickoff_id.slot.is_extended()
                    && self.extended_kickoff_rounds.insert(kickoff_id.round)
                {
                    context.dispatch_duty(Duty::QueueExtendedRound {
                        round_idx: kickoff_id.round.next_round(),
                    });
                }
                self.track_live_kickoff(*kickoff_id, move_to_vault_txid, context)
                    .await?;
            }
        }

        Ok((spending_tx, spends))
    }

    /// Protects this kickoff's next-round reimbursement connector unless its vault is already
    /// spent at or before the event height.
    ///
    /// Later or mempool spends must not drop protection, or a not-yet-processed Reimburse could
    /// lose its connector.
    async fn track_live_kickoff(
        &mut self,
        kickoff_id: KickoffId,
        move_to_vault_txid: bitcoin::Txid,
        context: &StateContext,
    ) -> Result<(), BridgeError> {
        let vault = move_to_vault::vault_outpoint(move_to_vault_txid);
        if context
            .rpc
            .spent_on_or_before(&vault, context.height()?)
            .await?
        {
            tracing::info!(
                operator = %self.operator_data.xonly_pk,
                %kickoff_id,
                %move_to_vault_txid,
                "Canonical kickoff observed after its vault was already spent; reimbursement connector is not protected"
            );
            return Ok(());
        }

        self.protect_live_kickoff(kickoff_id, move_to_vault_txid);
        Ok(())
    }

    /// Starts tracking a kickoff so its reimbursement connector in the next round is protected,
    /// and watches the vault output that protection depends on.
    fn protect_live_kickoff(&mut self, kickoff_id: KickoffId, move_to_vault_txid: bitcoin::Txid) {
        self.live_kickoffs.push(LiveKickoff {
            kickoff_id,
            move_to_vault_txid,
        });
        self.matchers.insert(
            matcher::Matcher::spent(move_to_vault::vault_outpoint(move_to_vault_txid)),
            RoundEvent::VaultSpent { move_to_vault_txid },
        );
    }

    /// Settles the kickoff that a spent reimbursement connector of `round_idx` served.
    ///
    /// A round's reimbursement connectors serve the round before it, so the first round's serve
    /// no kickoff at all. Those connectors are always burned to complete the round, and treating
    /// that burn as a reimbursement would drop the record protecting a first-round kickoff, whose
    /// connector lives in the round after.
    fn settle_reimbursed_kickoff(&mut self, round_idx: RoundIdx, slot: KickoffSlot) {
        if let Some(previous_round) = round_idx.previous_round() {
            self.settle_live_kickoff(KickoffId::new(previous_round, slot));
        }
    }

    /// Drops the record of a kickoff whose reimbursement connector was consumed.
    fn settle_live_kickoff(&mut self, kickoff_id: KickoffId) {
        self.live_kickoffs
            .retain(|live| live.kickoff_id != kickoff_id);
    }

    /// Releases the protection on every reimbursement connector that served a spent vault.
    ///
    /// Whichever transaction spent the vault, the connector no longer needs protecting. If it was
    /// the Reimburse, that same transaction consumed the connector; if it was a replacement
    /// deposit, an emergency stop or an optimistic payout, the Reimburse can never confirm and the
    /// connector has to become burnable, or the round would never end.
    ///
    /// Returns whether anything changed, which is what tells the caller a connector may have just
    /// become burnable.
    fn release_kickoffs_for_spent_vault(&mut self, move_to_vault_txid: bitcoin::Txid) -> bool {
        let before = self.live_kickoffs.len();
        self.live_kickoffs
            .retain(|live| live.move_to_vault_txid != move_to_vault_txid);
        self.live_kickoffs.len() != before
    }

    /// Reimbursement slots of `round_idx` whose kickoff can still be reimbursed.
    ///
    /// A round's reimbursement connectors serve the kickoffs of the round before it, so only
    /// those kickoffs can protect them.
    fn claimable_reimburses(&self, round_idx: RoundIdx) -> HashSet<KickoffSlot> {
        let Some(previous_round) = round_idx.previous_round() else {
            return HashSet::new();
        };
        self.live_kickoffs
            .iter()
            .filter(|live| live.kickoff_id.round == previous_round)
            .map(|live| live.kickoff_id.slot)
            .collect()
    }

    fn previous_round_used_extended_kickoff(&self, round_idx: RoundIdx) -> bool {
        round_idx
            .previous_round()
            .is_some_and(|previous| self.extended_kickoff_rounds.contains(&previous))
    }

    /// Whether the round must not end before its extended round opens, because that extended
    /// round reimburses the previous round's extended kickoffs.
    fn wait_for_extended_round(&self, round_idx: RoundIdx, kickoffs: &RoundKickoffs) -> bool {
        !kickoffs.extended_round.is_open() && self.previous_round_used_extended_kickoff(round_idx)
    }

    /// Queues the extended round of `round_idx` while its generator is unspent, if a previous
    /// extended kickoff needs it, or if a kickoff request found no free slot, the operator is
    /// configured to open it, and the round is not ending.
    ///
    /// Requests are assigned before this runs, so a pending request means every regular slot is
    /// taken.
    fn queue_required_extended_round(
        &self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        let paramset = context.config.protocol_paramset;
        // An end request burns the generator, which an extended round would conflict with.
        let wanted = self.kickoff_requests.has_pending()
            && context
                .config
                .operator_config()?
                .opens_extended_round(paramset)
            && round_idx.0 < paramset.num_round_txs
            && !kickoffs.end_requested;
        if kickoffs.extended_round.is_available()
            && (wanted || self.previous_round_used_extended_kickoff(round_idx))
        {
            context.dispatch_duty(Duty::QueueExtendedRound { round_idx });
        }
        Ok(())
    }

    /// Queues a burn of every remaining unspent connector of this round.
    ///
    /// Called only after [`RoundKickoffs::should_burn_unused`], so no claimable reimburse remains
    /// and every leftover connector can be spent before EndRound.
    ///
    /// A transaction that consumes several connectors at once is applied one matched event at a
    /// time, so an early event can propose burning connectors the same block already spent. Those
    /// burns are harmless: the tx sender syncs confirmations before it sends, sees the inputs are
    /// spent, and drops them without ever building a fee payer or touching the chain.
    async fn dispatch_burn_unused_kickoffs(
        &self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        let unused_connectors = kickoffs.unspent_connectors(context.config.protocol_paramset);
        if unused_connectors.is_empty() {
            return Ok(());
        }

        tracing::info!(
            operator = %self.operator_data.xonly_pk,
            round = %round_idx,
            ?unused_connectors,
            "Dispatching QueueBurnUnusedKickoffs."
        );
        context.dispatch_duty(Duty::QueueBurnUnusedKickoffs {
            round_idx,
            unused_connectors,
        });
        Ok(())
    }

    /// Assigns pending kickoff requests to free slots, then queues the extended round if it is
    /// required or a request is left without a slot.
    async fn assign_pending_requests(
        &mut self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        self.drop_pending_requests_with_spent_vaults(context)
            .await?;
        let assignments =
            self.claim_pending_assignments(round_idx, kickoffs, context.config.protocol_paramset);

        for (kickoff_id, deposit_data) in assignments {
            context.dispatch_duty(Duty::StartKickoff {
                kickoff_id,
                deposit_data: Box::new(deposit_data),
            });
        }

        self.queue_required_extended_round(round_idx, kickoffs, context)
    }

    async fn drop_pending_requests_with_spent_vaults(
        &mut self,
        context: &StateContext,
    ) -> Result<(), BridgeError> {
        let mut spent = HashSet::new();
        for move_to_vault_txid in self.kickoff_requests.pending_move_txids() {
            if context
                .rpc
                .is_spent_including_mempool(&move_to_vault::vault_outpoint(move_to_vault_txid))
                .await?
            {
                tracing::info!(
                    operator = %self.operator_data.xonly_pk,
                    %move_to_vault_txid,
                    "Pending kickoff request dropped because the vault is already spent"
                );
                spent.insert(move_to_vault_txid);
            }
        }
        self.kickoff_requests.drop_pending(&spent);
        Ok(())
    }

    fn claim_pending_assignments(
        &mut self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        paramset: &'static ProtocolParamset,
    ) -> Vec<(KickoffId, DepositData)> {
        self.kickoff_requests.claim_pending_assignments(
            round_idx,
            kickoffs,
            paramset,
            self.operator_data.xonly_pk,
        )
    }

    fn reconcile_kickoff_spend(
        &mut self,
        kickoff_id: KickoffId,
        kickoff_outpoint: OutPoint,
        spending_tx: &Transaction,
    ) {
        let canonical_move_txid = kickoff_move_txid_for_operator(
            spending_tx,
            kickoff_outpoint,
            self.operator_data.xonly_pk,
        );
        self.kickoff_requests
            .reconcile_kickoff_spend(kickoff_id, canonical_move_txid);
    }

    /// Builds `batch` from this operator's round data.
    fn build_round_batch(
        &self,
        context: &StateContext,
        batch: &BatchName,
    ) -> Result<TxCache, BridgeError> {
        let mut ctx = RoundBuildContext::new(
            context.config.protocol_paramset,
            self.operator_data.presigning_build_data(),
        );
        crate::protocol::build_batch(&mut ctx, batch)
    }

    fn build_extended_round(
        &self,
        round_idx: RoundIdx,
        context: &StateContext,
    ) -> Result<TxHandler, BridgeError> {
        let tx_type = TransactionType::ExtendedRound(round_idx);
        self.build_round_batch(context, &BatchName::Tx(tx_type.clone()))?
            .take_required(tx_type)
    }

    /// Watches the generator for either the canonical extended round or a conflicting spend.
    fn watch_extended_round_generator(
        &mut self,
        round_idx: RoundIdx,
        context: &StateContext,
    ) -> Result<(), BridgeError> {
        let txhandler = self.build_extended_round(round_idx, context)?;
        let extended_round = WatchedTx::new(&txhandler)?;
        self.matchers.insert(
            extended_round.confirmed(),
            RoundEvent::ExtendedRoundSent { round_idx },
        );
        self.matchers.insert(
            extended_round.cannot_confirm(),
            RoundEvent::ExtendedRoundGeneratorBurned { round_idx },
        );
        Ok(())
    }

    /// Watches every connector created by an opened extended round.
    fn watch_extended_kickoff_connectors(
        &mut self,
        round_idx: RoundIdx,
        context: &StateContext,
    ) -> Result<(), BridgeError> {
        let txhandler = self.build_extended_round(round_idx, context)?;
        for index in 0..context.config.protocol_paramset.extended_round_num_kickoffs {
            let outpoint = *txhandler
                .get_spendable_output(ExtendedRoundOutput::Kickoff(index))?
                .get_prev_outpoint();
            self.matchers.insert(
                matcher::Matcher::spent(outpoint),
                RoundEvent::KickoffUtxoUsed {
                    kickoff_id: KickoffId::new(round_idx, KickoffSlot::Extended(index)),
                    kickoff_outpoint: outpoint,
                },
            );
            let reimburse_outpoint = *txhandler
                .get_spendable_output(ExtendedRoundOutput::Reimburse(index))?
                .get_prev_outpoint();
            self.matchers.insert(
                matcher::Matcher::spent(reimburse_outpoint),
                RoundEvent::ReimburseUtxoUsed {
                    round_idx,
                    slot: KickoffSlot::Extended(index),
                    reimburse_outpoint,
                },
            );
        }
        Ok(())
    }

    /// Starts watching the kickoff connectors that the extended round of `round_idx` created.
    async fn watch_extended_kickoffs(
        &mut self,
        round_idx: RoundIdx,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        tracing::info!(
            operator = %self.operator_data.xonly_pk,
            round = %round_idx,
            "Extended round tx detected."
        );
        self.clear_extended_round_generator_matchers(round_idx);
        self.watch_extended_kickoff_connectors(round_idx, context)
    }

    fn schedule_ready_to_reimburse_check(&mut self, round_idx: RoundIdx, block_height: u32) {
        self.matchers.insert(
            matcher::Matcher::BlockHeight(block_height),
            RoundEvent::ReadyToReimburseCheckDue { round_idx },
        );
    }

    fn install_end_round_matchers(
        &mut self,
        context: &StateContext,
        round_idx: RoundIdx,
        ready_to_reimburse_check_height: u32,
    ) -> Result<(), BridgeError> {
        self.clear_state_specific_matchers();
        let current_round_txhandlers =
            self.build_round_batch(context, &BatchName::RoundChain { round: round_idx })?;

        let ready_to_reimburse = WatchedTx::new(
            current_round_txhandlers.get_required(TransactionType::ReadyToReimburse(round_idx))?,
        )?;
        self.matchers.insert(
            ready_to_reimburse.confirmed(),
            RoundEvent::ReadyToReimburseSent { round_idx },
        );
        self.schedule_ready_to_reimburse_check(round_idx, ready_to_reimburse_check_height);
        self.matchers.insert(
            ready_to_reimburse.cannot_confirm(),
            RoundEvent::OperatorExit,
        );

        Ok(())
    }

    /// Events that every state still tracking the operator handles the same way.
    async fn tracking_operator(
        &mut self,
        event: &RoundEvent,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            // Outside an open round there is no connector selection left to revise, so the records
            // are only released; the next round entry re-derives what it may burn.
            RoundEvent::VaultSpent { move_to_vault_txid } => {
                self.release_kickoffs_for_spent_vault(*move_to_vault_txid);
                Ok(Handled)
            }
            RoundEvent::OperatorExit => Ok(Transition(State::OperatorExit)),
            RoundEvent::OperatorRestarted => Ok(Handled),
            _ => Err(self.unhandled(event)),
        }
    }

    pub(crate) async fn initial_collateral(
        &mut self,
        event: &RoundEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            // If the initial collateral is spent, we can transition to the first round tx.
            RoundEvent::RoundSent { round_idx } => {
                tracing::info!(
                    "First round tx detected for {}",
                    self.operator_data.xonly_pk
                );
                Ok(Transition(State::RoundTx {
                    round_idx: *round_idx,
                    kickoffs: RoundKickoffs::default(),
                }))
            }
            RoundEvent::NewKickoffRequest {
                move_to_vault_txid,
                deposit_data,
            } => {
                if self
                    .kickoff_requests
                    .insert(*move_to_vault_txid, (**deposit_data).clone())
                {
                    context.dispatch_duty(Duty::QueueRound {
                        round_idx: RoundIdx::new(0),
                    });
                }
                Ok(Handled)
            }
            RoundEvent::EndRoundRequest => {
                tracing::warn!(
                        "End round was requested, but current state is initial_collateral, dropping request."
                    );
                Ok(Handled)
            }
            _ => self.tracking_operator(event).await,
        }
    }

    /// Entry action for the initial collateral state.
    /// This method adds the matcher for the first round tx and the matcher if the operator exits
    /// the protocol by not spending the collateral in the first round tx.
    pub(crate) async fn on_initial_collateral_entry(
        &mut self,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        self.clear_state_specific_matchers();

        let round_idx0 = RoundIdx::new(0);
        let round_txhandlers =
            self.build_round_batch(context, &BatchName::Tx(TransactionType::Round(round_idx0)))?;
        let round_tx =
            WatchedTx::new(round_txhandlers.get_required(TransactionType::Round(round_idx0))?)?;
        self.matchers.insert(
            round_tx.confirmed(),
            RoundEvent::RoundSent {
                round_idx: RoundIdx::new(0),
            },
        );
        self.matchers
            .insert(round_tx.cannot_confirm(), RoundEvent::OperatorExit);
        Ok(())
    }

    /// State that represents a round tx.
    /// This state is entered when a round tx is mined.
    /// It is exited when the operator sends the end-round tx or exits the protocol.
    pub(crate) async fn round_tx(
        &mut self,
        event: &RoundEvent,
        round_idx: &mut RoundIdx,
        kickoffs: &mut RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            // If a kickoff UTXO is spent, record it and reconcile the kickoff requests.
            RoundEvent::KickoffUtxoUsed {
                kickoff_id,
                kickoff_outpoint,
            } => {
                let (spending_tx, spends) = self
                    .consume_kickoff_spends((*kickoff_id, *kickoff_outpoint), context)
                    .await?;

                let mut current_round_changed = false;
                for (spent_kickoff_id, spent_outpoint) in spends {
                    tracing::info!(
                        "{} UTXO usage detected, operator: {}",
                        spent_kickoff_id,
                        self.operator_data.xonly_pk,
                    );
                    self.reconcile_kickoff_spend(spent_kickoff_id, spent_outpoint, &spending_tx);
                    current_round_changed |= kickoffs.used.insert(spent_kickoff_id.slot);
                }

                if current_round_changed {
                    self.assign_pending_requests(*round_idx, kickoffs, context)
                        .await?;
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }

                Ok(Handled)
            }
            // A reimbursement connector of this round serves a kickoff of the previous round.
            // Consuming one can complete the round or free the next burn.
            RoundEvent::ReimburseUtxoUsed {
                round_idx: used_round,
                slot,
                reimburse_outpoint,
            } => {
                let spending_tx = context.spending_tx(reimburse_outpoint)?.clone();
                let spends = self.take_reimburse_spends_in_transaction(
                    (*used_round, *slot),
                    *reimburse_outpoint,
                    &spending_tx,
                );
                let mut changed = false;
                for (spent_round, spent_slot) in spends {
                    self.settle_reimbursed_kickoff(spent_round, spent_slot);
                    changed |= kickoffs.used_reimburses.insert(spent_slot);
                }
                if changed {
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }
                Ok(Handled)
            }
            RoundEvent::VaultSpent { move_to_vault_txid } => {
                if self.release_kickoffs_for_spent_vault(*move_to_vault_txid) {
                    tracing::info!(
                        operator = %self.operator_data.xonly_pk,
                        move_to_vault_txid = %move_to_vault_txid,
                        "Deposit vault was spent; its reimbursement connector is now burnable."
                    );
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }
                Ok(Handled)
            }
            // The extended round is never sent by the state machine; once someone else opens it,
            // its kickoff connectors become usable and must be watched.
            RoundEvent::ExtendedRoundSent { .. } => {
                if kickoffs.open_extended_round() {
                    self.watch_extended_kickoffs(*round_idx, context).await?;
                    self.assign_pending_requests(*round_idx, kickoffs, context)
                        .await?;
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }
                Ok(Handled)
            }
            RoundEvent::ExtendedRoundGeneratorBurned { .. } => {
                self.clear_extended_round_generator_matchers(*round_idx);
                if kickoffs.burn_extended_round() {
                    tracing::info!(
                        operator = %self.operator_data.xonly_pk,
                        round = %round_idx,
                        "Extended-round generator burned."
                    );
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }
                Ok(Handled)
            }
            // If the end-round tx is mined, we transition to the end-round state.
            RoundEvent::EndRoundSent { round_idx } => {
                tracing::info!(
                    "End round tx sent for operator: {}, round: {}",
                    self.operator_data.xonly_pk,
                    round_idx
                );
                context.dispatch_duty(Duty::QueueRound {
                    round_idx: round_idx.next_round(),
                });
                Ok(Transition(State::EndRound {
                    round_idx: *round_idx,
                }))
            }
            RoundEvent::NewKickoffRequest {
                move_to_vault_txid,
                deposit_data,
            } => {
                self.kickoff_requests
                    .insert(*move_to_vault_txid, (**deposit_data).clone());
                self.assign_pending_requests(*round_idx, kickoffs, context)
                    .await?;
                Ok(Handled)
            }
            RoundEvent::EndRoundRequest => {
                if self.wait_for_extended_round(*round_idx, kickoffs) {
                    tracing::error!(
                        operator = %self.operator_data.xonly_pk,
                        round = %round_idx,
                        "End round request rejected until the required extended round is finalized."
                    );
                } else if !kickoffs.request_end() {
                    tracing::error!(
                        operator = %self.operator_data.xonly_pk,
                        round = %round_idx,
                        "End round request rejected because no kickoff UTXO has been used in the current round."
                    );
                } else {
                    self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                        .await?;
                }
                Ok(Handled)
            }
            // A changed END_ROUND_AFTER_NUM_KICKOFFS can make the round need its extended round
            // or already have enough kickoffs to end. A request whose vault was spent while the
            // operator was stopped must not open the extended round.
            RoundEvent::OperatorRestarted => {
                self.drop_pending_requests_with_spent_vaults(context)
                    .await?;
                self.queue_required_extended_round(*round_idx, kickoffs, context)?;
                self.check_and_dispatch_round_progress(*round_idx, kickoffs, context)
                    .await?;
                Ok(Handled)
            }
            _ => self.tracking_operator(event).await,
        }
    }

    /// State that represents the operator exiting the protocol.
    ///
    /// Every event is swallowed: the entry action drops all matchers, but externally injected
    /// events such as [`RoundEvent::NewKickoffRequest`] are routed by operator key regardless of
    /// state and must not become errors here.
    pub(crate) async fn operator_exit(&mut self) -> Result<Outcome<State>, BridgeError> {
        Ok(Handled)
    }

    /// Entry action for the operator exit state.
    /// This method removes all matchers for the round state machine.
    /// We do not care about anything this operator does after it exits the protocol.
    /// For example, even if operator sends a kickoff after exiting the protocol, that
    /// kickoff is useless as reimburse connector utxo of that kickoff is in the next round,
    /// which cannot be created anymore as the collateral is spent.
    pub(crate) async fn on_operator_exit_entry(&mut self) -> Result<(), BridgeError> {
        self.matchers.clear();
        tracing::warn!(?self.operator_data, "Operator exited the protocol.");
        Ok(())
    }

    /// Entry action for the round tx state.
    /// This method adds the matchers for the round tx and the ready to reimburse tx.
    /// It adds the matchers for the kickoff utxos in the round tx.
    /// It also adds the matchers for the operator exit.
    pub(crate) async fn on_round_tx_entry(
        &mut self,
        round: RoundIdx,
        kickoffs: &RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        self.clear_state_specific_matchers();

        // The round after the last active round only provides reimbursement connectors.
        if round == RoundIdx::new(context.config.protocol_paramset.num_round_txs) {
            return self.queue_required_extended_round(round, kickoffs, context);
        }

        let mut txhandlers = self.build_round_batch(context, &BatchName::RoundChain { round })?;

        let round_txhandler = txhandlers.take_required(TransactionType::Round(round))?;
        let end_round =
            WatchedTx::new(&txhandlers.take_required(TransactionType::EndRound(round))?)?;
        self.matchers.insert(
            end_round.confirmed(),
            RoundEvent::EndRoundSent { round_idx: round },
        );
        self.matchers
            .insert(end_round.cannot_confirm(), RoundEvent::OperatorExit);
        // Add a matcher for each kickoff and reimbursement utxo in the round tx.
        for idx in 0..context.config.protocol_paramset.num_kickoffs_per_round {
            let outpoint = *round_txhandler
                .get_spendable_output(RoundOutput::Kickoff(idx))?
                .get_prev_outpoint();
            self.matchers.insert(
                matcher::Matcher::spent(outpoint),
                RoundEvent::KickoffUtxoUsed {
                    kickoff_id: KickoffId::new(round, KickoffSlot::Regular(idx)),
                    kickoff_outpoint: outpoint,
                },
            );
            let reimburse_outpoint = *round_txhandler
                .get_spendable_output(RoundOutput::Reimburse(idx))?
                .get_prev_outpoint();
            self.matchers.insert(
                matcher::Matcher::spent(reimburse_outpoint),
                RoundEvent::ReimburseUtxoUsed {
                    round_idx: round,
                    slot: KickoffSlot::Regular(idx),
                    reimburse_outpoint,
                },
            );
        }
        match kickoffs.extended_round {
            ExtendedRoundState::Available => {
                self.watch_extended_round_generator(round, context)?;
            }
            ExtendedRoundState::Open => {
                self.watch_extended_kickoff_connectors(round, context)?;
            }
            ExtendedRoundState::Burned => {}
        }
        self.assign_pending_requests(round, kickoffs, context)
            .await?;
        self.check_and_dispatch_round_progress(round, kickoffs, context)
            .await?;
        Ok(())
    }

    /// Checks whether the round can progress by burning unused kickoff connectors or ending the round.
    async fn check_and_dispatch_round_progress(
        &self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        context: &mut StateContext,
    ) -> Result<(), BridgeError> {
        if self.wait_for_extended_round(round_idx, kickoffs) {
            tracing::debug!(
                operator = %self.operator_data.xonly_pk,
                round = %round_idx,
                "Waiting for the required extended round to finalize."
            );
            return Ok(());
        }

        if kickoffs.is_complete(context.config.protocol_paramset) {
            tracing::info!(
                operator = %self.operator_data.xonly_pk,
                round = %round_idx,
                "All kickoff connectors and the extended-round generator are consumed. Dispatching QueueEndRound."
            );
            context.dispatch_duty(Duty::QueueEndRound { round_idx });
            return Ok(());
        }

        if self.kickoff_requests.keeps_round_open(
            round_idx,
            kickoffs,
            context.config.protocol_paramset,
            self.operator_data.xonly_pk,
        ) {
            tracing::debug!(
                operator = %self.operator_data.xonly_pk,
                round = %round_idx,
                "Keeping round open for pending kickoffs."
            );
            return Ok(());
        }

        if kickoffs.should_burn_unused(
            context.config.protocol_paramset,
            context
                .config
                .operator_config()?
                .end_round_after_num_kickoffs,
            &self.claimable_reimburses(round_idx),
        ) {
            self.dispatch_burn_unused_kickoffs(round_idx, kickoffs, context)
                .await?;
        }
        Ok(())
    }

    /// Events shared by states reached after EndRound has been mined.
    async fn after_end_round(&mut self, event: &RoundEvent) -> Result<Outcome<State>, BridgeError> {
        match event {
            RoundEvent::NewKickoffRequest {
                move_to_vault_txid,
                deposit_data,
            } => {
                self.kickoff_requests
                    .insert(*move_to_vault_txid, (**deposit_data).clone());
                Ok(Handled)
            }
            RoundEvent::EndRoundRequest => {
                tracing::warn!("End round was requested after the round ended; dropping request.");
                Ok(Handled)
            }
            _ => self.tracking_operator(event).await,
        }
    }

    pub(crate) async fn end_round(
        &mut self,
        event: &RoundEvent,
        context: &mut StateContext,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            RoundEvent::ReadyToReimburseSent { round_idx } => {
                tracing::info!(
                    "Ready to reimburse tx sent for operator: {}, round: {}",
                    self.operator_data.xonly_pk,
                    round_idx
                );
                Ok(Transition(State::ReadyToReimburse {
                    round_idx: *round_idx,
                }))
            }
            RoundEvent::ReadyToReimburseCheckDue { round_idx } => {
                // The timelock has matured, so the duty goes out now. Whether it is *safe* to send
                // is the handler's decision: it reads the chain, which is the only view that
                // matters and does not depend on how far this machine has scanned. A machine
                // that checked here would answer from its own scan cursor and would have to
                // gate on being synced to be trusted at all.
                context.dispatch_duty(Duty::QueueReadyToReimburse {
                    round_idx: *round_idx,
                });
                Ok(Handled)
            }
            _ => self.after_end_round(event).await,
        }
    }

    /// Entry action for the end-round state.
    /// This method adds the matchers for the ready-to-reimburse tx and operator exit.
    pub(crate) async fn on_end_round_entry(
        &mut self,
        context: &mut StateContext,
        round_idx: RoundIdx,
    ) -> Result<(), BridgeError> {
        self.install_end_round_matchers(
            context,
            round_idx,
            context.height()?
                + u32::from(
                    context
                        .config
                        .protocol_paramset
                        .timelock_to_ready_to_reimburse,
                ),
        )
    }

    pub(crate) async fn ready_to_reimburse(
        &mut self,
        event: &RoundEvent,
    ) -> Result<Outcome<State>, BridgeError> {
        match event {
            // If the next round tx is mined, we transition to the round tx state.
            RoundEvent::RoundSent {
                round_idx: next_round_idx,
            } => Ok(Transition(State::RoundTx {
                round_idx: *next_round_idx,
                kickoffs: RoundKickoffs::default(),
            })),
            _ => self.after_end_round(event).await,
        }
    }

    /// Entry action for the ready to reimburse state.
    /// This method adds the matchers for the next round tx and the operator exit.
    pub(crate) async fn on_ready_to_reimburse_entry(
        &mut self,
        context: &mut StateContext,
        current_round: RoundIdx,
    ) -> Result<(), BridgeError> {
        self.clear_state_specific_matchers();
        let next_round = current_round.next_round();
        // The next round tx spends the current ready to reimburse tx, so both are
        // built in one batch.
        let txhandlers = self.build_round_batch(
            context,
            &BatchName::Txs(vec![
                TransactionType::Round(next_round),
                TransactionType::ReadyToReimburse(current_round),
            ]),
        )?;

        let next_round_tx =
            WatchedTx::new(txhandlers.get_required(TransactionType::Round(next_round))?)?;
        self.matchers.insert(
            next_round_tx.confirmed(),
            RoundEvent::RoundSent {
                round_idx: next_round,
            },
        );
        self.matchers
            .insert(next_round_tx.cannot_confirm(), RoundEvent::OperatorExit);
        Ok(())
    }
}

#[async_trait::async_trait]
impl StateMachineCore for RoundStateMachine {
    type State = State;
    type Event = RoundEvent;

    const MACHINE_TYPE: &'static str = "round";

    fn initial_state() -> Self::State {
        State::InitialCollateral
    }

    fn machine_key(&self) -> String {
        format!("round:{}", self.operator_data.xonly_pk)
    }

    fn describe(&self) -> String {
        format!(
            "round state machine for operator {}",
            self.operator_data.xonly_pk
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
            State::InitialCollateral => self.initial_collateral(event, ctx).await,
            State::RoundTx {
                round_idx,
                kickoffs,
            } => self.round_tx(event, round_idx, kickoffs, ctx).await,
            State::OperatorExit => self.operator_exit().await,
            State::EndRound { .. } => self.end_round(event, ctx).await,
            State::ReadyToReimburse { .. } => self.ready_to_reimburse(event).await,
        }
    }

    async fn entry(
        &mut self,
        state: &Self::State,
        ctx: &mut StateContext,
    ) -> Result<(), BridgeError> {
        match state {
            State::InitialCollateral => self.on_initial_collateral_entry(ctx).await,
            State::RoundTx {
                round_idx,
                kickoffs,
            } => self.on_round_tx_entry(*round_idx, kickoffs, ctx).await,
            State::OperatorExit => self.on_operator_exit_entry().await,
            State::EndRound { round_idx } => self.on_end_round_entry(ctx, *round_idx).await,
            State::ReadyToReimburse { round_idx } => {
                self.on_ready_to_reimburse_entry(ctx, *round_idx).await
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::actor::Actor;
    use crate::config::protocol::REGTEST_PARAMSET;

    use crate::protocol::deposit::{BaseDepositData, DepositInfo, DepositType};

    use crate::config::SecurityCouncil;
    use crate::protocol::ids::KickoffConnector;

    use bitcoin::absolute::LockTime;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::transaction::Version;
    use bitcoin::{
        block, Address, Amount, Block, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness,
        XOnlyPublicKey,
    };
    use clementine_primitives::EVMAddress;
    use std::collections::HashSet;
    use std::str::FromStr;

    fn actor(byte: u8) -> Actor {
        Actor::new(
            SecretKey::from_slice(&[byte; 32]).expect("test secret key"),
            REGTEST_PARAMSET.network,
        )
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    fn deposit(byte: u8, _operator_xonly_pk: XOnlyPublicKey) -> DepositData {
        let signer = actor(byte.saturating_add(1));
        let council = actor(byte.saturating_add(2));
        DepositData::new(
            REGTEST_PARAMSET.bridge_version,
            DepositInfo {
                deposit_outpoint: OutPoint {
                    txid: txid(byte),
                    vout: u32::from(byte),
                },
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([byte; 20]),
                    recovery_taproot_address: Address::from_str(
                        "bcrt1p65yp9q9fxtf7dyvthyrx26xxm2czanvrnh9rtvphmlsjvhdt4k6qw4pkss",
                    )
                    .expect("valid unchecked regtest address"),
                }),
            },
            vec![signer.xonly_pk],
            SecurityCouncil::new(vec![council.xonly_pk], 1).expect("valid security council"),
        )
        .expect("test deposit data should be valid")
    }

    fn operator_data(actor: &Actor) -> OperatorData {
        OperatorData {
            xonly_pk: actor.xonly_pk,
            collateral_funding_outpoint: OutPoint {
                txid: txid(99),
                vout: 0,
            },
        }
    }

    fn machine(operator: &Actor) -> RoundStateMachine {
        RoundStateMachine::new(operator_data(operator))
    }

    fn kickoff_connector() -> OutPoint {
        OutPoint {
            txid: txid(1),
            vout: 0,
        }
    }

    fn kickoff_tx(move_to_vault_txid: Txid, operator_xonly_pk: XOnlyPublicKey) -> Transaction {
        let mut payload = move_to_vault_txid.as_byte_array().to_vec();
        payload.extend(operator_xonly_pk.serialize());
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: kickoff_connector(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(payload).expect("small payload"),
                    ),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        }
    }

    /// A kickoff-shaped transaction spending one chosen outpoint.
    pub(crate) fn kickoff_tx_spending(
        previous_output: OutPoint,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Transaction {
        let mut tx = kickoff_tx(txid(63), operator_xonly_pk);
        tx.input[0].previous_output = previous_output;
        tx
    }

    fn block_with(txdata: Vec<Transaction>) -> (u32, Block) {
        (
            100,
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

    fn events_in(machine: &RoundStateMachine, txdata: Vec<Transaction>) -> Vec<RoundEvent> {
        machine.match_chain(&crate::states::chain::ChainView::from_blocks(
            &[block_with(txdata)],
            100,
        ))
    }

    fn insert_request(
        machine: &mut RoundStateMachine,
        move_to_vault_txid: Txid,
        deposit_data: DepositData,
    ) -> bool {
        machine
            .kickoff_requests
            .insert(move_to_vault_txid, deposit_data)
    }

    #[test]
    fn canonical_kickoff_reveals_the_move_it_kicks_off_for() {
        let operator = actor(9);
        let move_txid = txid(40);
        let kickoff = kickoff_tx(move_txid, operator.xonly_pk);
        let kickoff_outpoint = kickoff.input[0].previous_output;

        assert_eq!(
            kickoff_move_txid_for_operator(&kickoff, kickoff_outpoint, operator.xonly_pk),
            Some(move_txid)
        );
        // A kickoff of another operator is not this machine's business.
        assert!(
            kickoff_move_txid_for_operator(&kickoff, kickoff_outpoint, actor(10).xonly_pk,)
                .is_none()
        );
    }

    #[test]
    fn replayed_kickoff_request_is_deduped() {
        let operator = actor(10);
        let mut machine = machine(&operator);
        let deposit = deposit(20, operator.xonly_pk);

        assert!(insert_request(&mut machine, txid(40), deposit.clone()));
        assert!(!insert_request(&mut machine, txid(40), deposit));
        assert_eq!(machine.kickoff_requests.len(), 1);
    }

    #[test]
    fn drop_pending_leaves_assigned_requests() {
        let operator = actor(10);
        let mut machine = machine(&operator);
        assert!(insert_request(
            &mut machine,
            txid(40),
            deposit(20, operator.xonly_pk),
        ));
        assert!(insert_request(
            &mut machine,
            txid(41),
            deposit(21, operator.xonly_pk),
        ));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned {
            kickoff_id: KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0)),
        };

        assert!(machine
            .kickoff_requests
            .drop_pending(&HashSet::from([txid(40), txid(41)])));
        assert_eq!(machine.kickoff_requests.len(), 1);
        assert_eq!(machine.kickoff_requests[0].move_to_vault_txid, txid(40));
    }

    #[test]
    fn pending_kickoffs_are_assigned_and_hold_an_ending_round_open() {
        let operator = actor(11);
        let mut machine = machine(&operator);
        for idx in 0..3 {
            assert!(insert_request(
                &mut machine,
                txid(41 + idx as u8),
                deposit(21 + idx as u8, operator.xonly_pk),
            ));
        }

        let round = RoundIdx::new(0);
        let mut kickoffs = RoundKickoffs {
            used: HashSet::from([KickoffSlot::Regular(0)]),
            extended_round: ExtendedRoundState::Available,
            ..Default::default()
        };
        assert!(kickoffs.request_end());
        let assignments = machine.claim_pending_assignments(round, &kickoffs, &REGTEST_PARAMSET);
        let first_id = KickoffId::new(round, KickoffSlot::Regular(1));
        let second_id = KickoffId::new(round, KickoffSlot::Regular(2));
        assert_eq!(
            assignments.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![first_id, second_id]
        );
        assert!(machine.kickoff_requests.keeps_round_open(
            round,
            &kickoffs,
            &REGTEST_PARAMSET,
            operator.xonly_pk,
        ));

        machine.reconcile_kickoff_spend(
            first_id,
            kickoff_connector(),
            &kickoff_tx(txid(41), operator.xonly_pk),
        );
        machine.reconcile_kickoff_spend(
            second_id,
            kickoff_connector(),
            &kickoff_tx(txid(42), operator.xonly_pk),
        );
        kickoffs.used.extend([first_id.slot, second_id.slot]);
        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
        assert!(!machine.kickoff_requests.keeps_round_open(
            round,
            &kickoffs,
            &REGTEST_PARAMSET,
            operator.xonly_pk,
        ));
    }

    /// Extended slots the regtest paramset signs for this deposit, in assignment order.
    fn signed_extended_slots(
        deposit_data: &DepositData,
        operator_xonly_pk: XOnlyPublicKey,
        round: RoundIdx,
    ) -> Vec<KickoffSlot> {
        signed_extended_kickoff_indices(
            &REGTEST_PARAMSET,
            deposit_data.get_deposit_outpoint(),
            operator_xonly_pk,
            round,
        )
        .into_iter()
        .map(KickoffSlot::Extended)
        .collect()
    }

    #[test]
    fn extended_kickoff_is_used_only_after_regular_slots_are_spent() {
        let operator = actor(15);
        let mut machine = machine(&operator);
        let deposit_data = deposit(25, operator.xonly_pk);
        assert!(insert_request(&mut machine, txid(45), deposit_data.clone()));
        let round = RoundIdx::new(0);
        let extended_slot = signed_extended_slots(&deposit_data, operator.xonly_pk, round)[0];
        let used: HashSet<_> = (0..REGTEST_PARAMSET.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .collect();

        // The request left without a slot is what makes a configured round open its extended
        // round.
        let closed = RoundKickoffs {
            used: used.clone(),
            ..Default::default()
        };
        assert!(machine
            .claim_pending_assignments(round, &closed, &REGTEST_PARAMSET)
            .is_empty());
        assert!(machine.kickoff_requests.has_pending());

        let open = RoundKickoffs {
            used,
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };
        let assignments = machine.claim_pending_assignments(round, &open, &REGTEST_PARAMSET);

        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].0, KickoffId::new(round, extended_slot));
        assert!(!machine.kickoff_requests.has_pending());
    }

    #[test]
    fn regular_kickoff_is_used_while_a_regular_slot_is_free() {
        let operator = actor(17);
        let mut machine = machine(&operator);
        let deposit_data = deposit(28, operator.xonly_pk);
        assert!(insert_request(&mut machine, txid(48), deposit_data.clone()));
        let round = RoundIdx::new(0);

        let open = RoundKickoffs {
            used: HashSet::from([KickoffSlot::Regular(0)]),
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };
        let assignments = machine.claim_pending_assignments(round, &open, &REGTEST_PARAMSET);

        assert_eq!(assignments.len(), 1);
        assert_eq!(
            assignments[0].0,
            KickoffId::new(round, KickoffSlot::Regular(1))
        );
    }

    #[test]
    fn request_without_a_free_extended_slot_does_not_block_the_next_request() {
        let operator = actor(18);
        let mut machine = machine(&operator);
        let round = RoundIdx::new(0);
        let blocked = deposit(29, operator.xonly_pk);
        let servable = deposit(30, operator.xonly_pk);
        let blocked_slots = signed_extended_slots(&blocked, operator.xonly_pk, round);
        let servable_slots = signed_extended_slots(&servable, operator.xonly_pk, round);
        let expected_slot = servable_slots
            .iter()
            .find(|slot| !blocked_slots.contains(slot))
            .copied()
            .expect("the two test deposits must not sign the same extended slots");

        assert!(insert_request(&mut machine, txid(49), blocked));
        assert!(insert_request(&mut machine, txid(50), servable));

        // Every regular slot and every slot the first request could use is already spent.
        let mut used = (0..REGTEST_PARAMSET.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .collect::<HashSet<_>>();
        used.extend(blocked_slots);
        let kickoffs = RoundKickoffs {
            used,
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };
        let assignments = machine.claim_pending_assignments(round, &kickoffs, &REGTEST_PARAMSET);

        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].0, KickoffId::new(round, expected_slot));
        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
    }

    #[test]
    fn reimbursement_only_extra_round_assigns_no_kickoff_slots() {
        let operator = actor(19);
        let mut machine = machine(&operator);
        let extra_round = RoundIdx::new(REGTEST_PARAMSET.num_round_txs);
        assert!(insert_request(
            &mut machine,
            txid(51),
            deposit(31, operator.xonly_pk),
        ));
        let kickoffs = RoundKickoffs {
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };

        let assignments =
            machine.claim_pending_assignments(extra_round, &kickoffs, &REGTEST_PARAMSET);

        assert!(assignments.is_empty());
        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
        assert!(!machine.kickoff_requests.keeps_round_open(
            extra_round,
            &kickoffs,
            &REGTEST_PARAMSET,
            operator.xonly_pk,
        ));
    }

    fn live_kickoff(kickoff_id: KickoffId, move_to_vault_txid: Txid) -> LiveKickoff {
        LiveKickoff {
            kickoff_id,
            move_to_vault_txid,
        }
    }

    /// The first round's reimbursement connectors serve no kickoff, and completing that round
    /// requires burning them. Reading that burn as a reimbursement would unprotect the connector
    /// that actually pays a first-round kickoff, which lives one round later.
    #[test]
    fn first_round_reimburse_spend_settles_no_kickoff() {
        let operator = actor(23);
        let mut machine = machine(&operator);
        let slot = KickoffSlot::Regular(0);
        let kickoff_id = KickoffId::new(RoundIdx::new(0), slot);
        machine.live_kickoffs = vec![live_kickoff(kickoff_id, txid(80))];

        machine.settle_reimbursed_kickoff(RoundIdx::new(0), slot);

        assert_eq!(
            machine.live_kickoffs,
            vec![live_kickoff(kickoff_id, txid(80))]
        );
        assert_eq!(
            machine.claimable_reimburses(RoundIdx::new(1)),
            HashSet::from([slot])
        );
    }

    #[test]
    fn a_reimburse_spend_settles_the_kickoff_of_the_previous_round() {
        let operator = actor(24);
        let mut machine = machine(&operator);
        let slot = KickoffSlot::Regular(0);
        machine.live_kickoffs = vec![live_kickoff(
            KickoffId::new(RoundIdx::new(0), slot),
            txid(81),
        )];

        machine.settle_reimbursed_kickoff(RoundIdx::new(1), slot);

        assert!(machine.live_kickoffs.is_empty());
        assert!(machine.claimable_reimburses(RoundIdx::new(1)).is_empty());
    }

    /// A spent vault releases every kickoff for that deposit, whichever transaction spent it, so a
    /// reimbursement that can no longer confirm stops holding the round open.
    #[test]
    fn a_spent_vault_releases_every_kickoff_for_that_deposit() {
        let operator = actor(21);
        let mut machine = machine(&operator);
        let round = RoundIdx::new(0);
        let spent_move = txid(70);
        let other_move = txid(71);
        let first = KickoffId::new(round, KickoffSlot::Regular(0));
        let second = KickoffId::new(round, KickoffSlot::Regular(1));
        let unrelated = KickoffId::new(round, KickoffSlot::Regular(2));
        machine.live_kickoffs = vec![
            live_kickoff(first, spent_move),
            live_kickoff(second, spent_move),
            live_kickoff(unrelated, other_move),
        ];

        assert!(machine.release_kickoffs_for_spent_vault(spent_move));

        assert_eq!(
            machine.live_kickoffs,
            vec![live_kickoff(unrelated, other_move)]
        );
        assert_eq!(
            machine.claimable_reimburses(RoundIdx::new(1)),
            HashSet::from([unrelated.slot])
        );
        // A vault with nothing left to release reports no change, so no burn is re-dispatched.
        assert!(!machine.release_kickoffs_for_spent_vault(spent_move));
    }

    /// Tracking a kickoff has to watch the vault output too, or a deposit consumed by an emergency
    /// stop or an optimistic payout would hold the round open forever.
    #[test]
    fn tracking_a_kickoff_watches_its_vault_output() {
        let operator = actor(26);
        let mut machine = machine(&operator);
        let move_to_vault_txid = txid(72);
        machine.protect_live_kickoff(
            KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0)),
            move_to_vault_txid,
        );

        let vault_spender = kickoff_tx_spending(
            move_to_vault::vault_outpoint(move_to_vault_txid),
            operator.xonly_pk,
        );
        assert_eq!(
            events_in(&machine, vec![vault_spender]),
            vec![RoundEvent::VaultSpent { move_to_vault_txid }]
        );
    }

    #[test]
    fn ready_to_reimburse_deadline_survives_serialization() {
        let operator = actor(19);
        let mut machine = machine(&operator);
        let round = RoundIdx::new(0);
        let deadline = 123;
        machine.schedule_ready_to_reimburse_check(round, deadline);

        let wrapped = crate::states::machine::StateMachine::from_inner(
            machine.clone(),
            State::EndRound { round_idx: round },
        );
        let restored: crate::states::machine::StateMachine<RoundStateMachine> =
            serde_json::from_str(&serde_json::to_string(&wrapped).unwrap()).unwrap();

        assert_eq!(restored.matchers, machine.matchers);
    }

    /// One burn transaction consumes many reimbursement connectors, and the matcher map surfaces a
    /// single matcher per pass, so the handler has to take the whole group at once.
    #[test]
    fn one_transaction_groups_every_reimburse_connector_it_spends() {
        let operator = actor(25);
        let mut machine = machine(&operator);
        let round_idx = RoundIdx::new(1);
        let first = (
            round_idx,
            KickoffSlot::Regular(0),
            OutPoint::new(txid(60), 0),
        );
        let second = (
            round_idx,
            KickoffSlot::Regular(1),
            OutPoint::new(txid(60), 1),
        );
        let other_tx = (
            round_idx,
            KickoffSlot::Regular(2),
            OutPoint::new(txid(61), 0),
        );
        for (round_idx, slot, reimburse_outpoint) in [second, other_tx] {
            machine.matchers.insert(
                matcher::Matcher::spent(reimburse_outpoint),
                RoundEvent::ReimburseUtxoUsed {
                    round_idx,
                    slot,
                    reimburse_outpoint,
                },
            );
        }
        let mut burn = kickoff_tx(txid(62), operator.xonly_pk);
        burn.input = [first.2, second.2]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();

        let spends =
            machine.take_reimburse_spends_in_transaction((first.0, first.1), first.2, &burn);

        assert_eq!(spends, vec![(first.0, first.1), (second.0, second.1)]);
        // The connector spent by a different transaction keeps its watch.
        assert_eq!(
            events_in(
                &machine,
                vec![kickoff_tx_spending(other_tx.2, operator.xonly_pk)]
            ),
            vec![RoundEvent::ReimburseUtxoUsed {
                round_idx: other_tx.0,
                slot: other_tx.1,
                reimburse_outpoint: other_tx.2,
            }]
        );
    }

    #[test]
    fn unspent_connectors_target_the_generator_until_the_extended_round_opens() {
        let used = HashSet::from([KickoffSlot::Regular(0)]);
        let closed = RoundKickoffs {
            used: used.clone(),
            extended_round: ExtendedRoundState::Available,
            ..Default::default()
        };
        assert_eq!(
            closed.unspent_connectors(&REGTEST_PARAMSET),
            vec![
                KickoffConnector::Regular(1),
                KickoffConnector::Regular(2),
                KickoffConnector::Reimburse(0),
                KickoffConnector::Reimburse(1),
                KickoffConnector::Reimburse(2),
                KickoffConnector::ExtendedRoundGenerator,
            ]
        );

        let open = RoundKickoffs {
            used,
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };
        let connectors = open.unspent_connectors(&REGTEST_PARAMSET);
        assert!(!connectors.contains(&KickoffConnector::ExtendedRoundGenerator));
        // Both a kickoff and a reimbursement connector for every slot the open round has, minus
        // the one kickoff connector already spent.
        assert_eq!(
            connectors.len(),
            2 * (REGTEST_PARAMSET.num_kickoffs_per_round
                + REGTEST_PARAMSET.extended_round_num_kickoffs)
                - 1
        );
        assert!(!open.is_complete(&REGTEST_PARAMSET));
    }

    /// Claimable reimburses keep leftover kickoff slots available until reimbursement is no longer
    /// possible. Burning earlier would strand kickoff capacity while the round still cannot end.
    #[test]
    fn unused_connectors_are_not_burned_while_reimburses_are_claimable() {
        let all_slots: HashSet<_> = (0..REGTEST_PARAMSET.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .collect();
        let kickoffs = RoundKickoffs {
            used: all_slots.clone(),
            used_reimburses: HashSet::from([KickoffSlot::Regular(0)]),
            extended_round: ExtendedRoundState::Burned,
            end_requested: false,
        };
        let claimable = HashSet::from([KickoffSlot::Regular(1)]);
        let limit = REGTEST_PARAMSET.num_kickoffs_per_round;

        assert!(!kickoffs.is_complete(&REGTEST_PARAMSET));
        assert!(!kickoffs.should_burn_unused(&REGTEST_PARAMSET, limit, &claimable));
        assert_eq!(
            kickoffs.unspent_connectors(&REGTEST_PARAMSET),
            vec![
                KickoffConnector::Reimburse(1),
                KickoffConnector::Reimburse(2),
            ]
        );

        let none_claimable = HashSet::new();
        assert!(kickoffs.should_burn_unused(&REGTEST_PARAMSET, limit, &none_claimable));

        let settled = RoundKickoffs {
            used_reimburses: all_slots,
            ..kickoffs
        };
        assert!(settled.is_complete(&REGTEST_PARAMSET));
        assert!(!settled.should_burn_unused(&REGTEST_PARAMSET, limit, &none_claimable));
        assert!(settled.unspent_connectors(&REGTEST_PARAMSET).is_empty());
    }

    /// The configured kickoff count is capped by the slots the round has or can still open, so
    /// lowering it can end a round that will get no more kickoffs.
    #[test]
    fn kickoff_limit_follows_the_config_up_to_the_round_slots() {
        let regular = REGTEST_PARAMSET.num_kickoffs_per_round;
        let all = regular + REGTEST_PARAMSET.extended_round_num_kickoffs;
        let available = RoundKickoffs::default();
        let open = RoundKickoffs {
            extended_round: ExtendedRoundState::Open,
            ..Default::default()
        };
        let burned = RoundKickoffs {
            extended_round: ExtendedRoundState::Burned,
            ..Default::default()
        };

        assert_eq!(available.kickoff_limit(&REGTEST_PARAMSET, 0), 1);
        assert_eq!(available.kickoff_limit(&REGTEST_PARAMSET, all), all);
        // A burned generator can no longer open the configured extended round.
        assert_eq!(burned.kickoff_limit(&REGTEST_PARAMSET, all), regular);
        assert_eq!(open.kickoff_limit(&REGTEST_PARAMSET, 1), 1);
        assert_eq!(
            open.kickoff_limit(&REGTEST_PARAMSET, regular + 1),
            regular + 1
        );
        assert_eq!(open.kickoff_limit(&REGTEST_PARAMSET, usize::MAX), all);
    }

    #[test]
    fn available_generator_prevents_a_round_with_spent_regular_slots_from_ending() {
        let used: HashSet<_> = (0..REGTEST_PARAMSET.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .collect();
        let available = RoundKickoffs {
            used: used.clone(),
            used_reimburses: used,
            extended_round: ExtendedRoundState::Available,
            end_requested: false,
        };
        assert!(!available.is_complete(&REGTEST_PARAMSET));
        assert_eq!(
            available.unspent_connectors(&REGTEST_PARAMSET),
            vec![KickoffConnector::ExtendedRoundGenerator]
        );
        // A round configured for its extended round keeps the generator for it.
        let regular = REGTEST_PARAMSET.num_kickoffs_per_round;
        assert!(available.should_burn_unused(&REGTEST_PARAMSET, regular, &HashSet::new()));
        assert!(!available.should_burn_unused(&REGTEST_PARAMSET, regular + 1, &HashSet::new()));

        let burned = RoundKickoffs {
            extended_round: ExtendedRoundState::Burned,
            ..available
        };
        assert!(burned.is_complete(&REGTEST_PARAMSET));
        assert!(burned.unspent_connectors(&REGTEST_PARAMSET).is_empty());
    }

    #[test]
    fn explicit_end_request_requires_a_used_kickoff() {
        let mut kickoffs = RoundKickoffs::default();
        assert!(!kickoffs.request_end());
        assert!(!kickoffs.should_burn_unused(
            &REGTEST_PARAMSET,
            REGTEST_PARAMSET.num_kickoffs_per_round,
            &HashSet::new()
        ));

        kickoffs.used.insert(KickoffSlot::Regular(0));
        assert!(kickoffs.request_end());
        assert!(kickoffs.request_end());
        assert!(kickoffs.should_burn_unused(
            &REGTEST_PARAMSET,
            REGTEST_PARAMSET.num_kickoffs_per_round,
            &HashSet::new()
        ));

        let restored: RoundKickoffs =
            serde_json::from_str(&serde_json::to_string(&kickoffs).unwrap()).unwrap();
        assert!(restored.end_requested);
    }

    #[test]
    fn groups_kickoff_connectors_spent_by_one_transaction() {
        let operator = actor(20);
        let mut machine = machine(&operator);
        let round = RoundIdx::new(0);
        let first = (
            KickoffId::new(round, KickoffSlot::Regular(0)),
            OutPoint::new(txid(60), 0),
        );
        let second = (
            KickoffId::new(round, KickoffSlot::Extended(1)),
            OutPoint::new(txid(61), 1),
        );
        machine.matchers.insert(
            matcher::Matcher::spent(second.1),
            RoundEvent::KickoffUtxoUsed {
                kickoff_id: second.0,
                kickoff_outpoint: second.1,
            },
        );
        let mut spending_tx = kickoff_tx(txid(62), operator.xonly_pk);
        spending_tx.input = [first.1, second.1]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect();

        assert_eq!(
            machine.take_kickoff_spends_in_transaction(first, &spending_tx),
            vec![first, second]
        );
    }

    #[test]
    fn matching_kickoff_spend_removes_assigned_request() {
        let operator = actor(12);
        let mut machine = machine(&operator);
        let move_txid = txid(42);
        assert!(insert_request(
            &mut machine,
            move_txid,
            deposit(22, operator.xonly_pk),
        ));
        let kickoff_id = KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned { kickoff_id };

        machine.reconcile_kickoff_spend(
            kickoff_id,
            kickoff_connector(),
            &kickoff_tx(move_txid, operator.xonly_pk),
        );

        assert!(machine.kickoff_requests.is_empty());
    }

    #[test]
    fn extra_input_kickoff_payload_reverts_assigned_request() {
        let operator = actor(17);
        let mut machine = machine(&operator);
        let move_txid = txid(48);
        assert!(insert_request(
            &mut machine,
            move_txid,
            deposit(28, operator.xonly_pk),
        ));
        let kickoff_id = KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned { kickoff_id };

        let mut malformed = kickoff_tx(move_txid, operator.xonly_pk);
        malformed.input.push(TxIn {
            previous_output: OutPoint {
                txid: txid(99),
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });

        machine.reconcile_kickoff_spend(kickoff_id, kickoff_connector(), &malformed);

        assert_eq!(machine.kickoff_requests.len(), 1);
        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
    }

    #[test]
    fn nonmatching_assigned_spend_reverts_request_to_pending() {
        let operator = actor(13);
        let mut machine = machine(&operator);
        assert!(insert_request(
            &mut machine,
            txid(43),
            deposit(23, operator.xonly_pk),
        ));
        let kickoff_id = KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned { kickoff_id };

        machine.reconcile_kickoff_spend(
            kickoff_id,
            kickoff_connector(),
            &kickoff_tx(txid(44), operator.xonly_pk),
        );

        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
    }

    #[test]
    fn assigned_connector_spent_by_pending_request_reverts_assigned_and_drops_matching_pending() {
        let operator = actor(16);
        let mut machine = machine(&operator);
        let assigned_move_txid = txid(46);
        let pending_move_txid = txid(47);
        assert!(insert_request(
            &mut machine,
            assigned_move_txid,
            deposit(26, operator.xonly_pk),
        ));
        assert!(insert_request(
            &mut machine,
            pending_move_txid,
            deposit(27, operator.xonly_pk),
        ));
        let kickoff_id = KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned { kickoff_id };

        machine.reconcile_kickoff_spend(
            kickoff_id,
            kickoff_connector(),
            &kickoff_tx(pending_move_txid, operator.xonly_pk),
        );

        assert_eq!(machine.kickoff_requests.len(), 1);
        assert_eq!(
            machine.kickoff_requests[0].move_to_vault_txid,
            assigned_move_txid
        );
        assert!(matches!(
            machine.kickoff_requests[0].state,
            KickoffRequestState::Pending
        ));
    }

    #[test]
    fn previous_extended_kickoff_requires_the_next_extended_round() {
        let operator = actor(14);
        let mut machine = machine(&operator);
        machine.extended_kickoff_rounds.insert(RoundIdx::new(2));

        let mut kickoffs = RoundKickoffs::default();
        assert!(machine.wait_for_extended_round(RoundIdx::new(3), &kickoffs));
        assert!(!machine.wait_for_extended_round(RoundIdx::new(2), &kickoffs));

        kickoffs.end_requested = true;
        assert!(machine.wait_for_extended_round(RoundIdx::new(3), &kickoffs));

        kickoffs.extended_round = ExtendedRoundState::Open;
        assert!(!machine.wait_for_extended_round(RoundIdx::new(3), &kickoffs));
    }

    #[test]
    fn serialized_state_preserves_kickoff_requests() {
        let operator = actor(14);
        let mut machine = machine(&operator);
        assert!(insert_request(
            &mut machine,
            txid(44),
            deposit(24, operator.xonly_pk),
        ));
        let kickoff_id = KickoffId::new(RoundIdx::new(1), KickoffSlot::Regular(2));
        machine.kickoff_requests[0].state = KickoffRequestState::Assigned { kickoff_id };
        machine.extended_kickoff_rounds.insert(RoundIdx::new(1));
        machine
            .live_kickoffs
            .push(live_kickoff(kickoff_id, txid(45)));

        let wrapped = crate::states::machine::StateMachine::from_inner(
            machine.clone(),
            State::RoundTx {
                round_idx: kickoff_id.round,
                kickoffs: RoundKickoffs::default(),
            },
        );
        let serialized = serde_json::to_string(&wrapped).expect("serialize machine");
        let deserialized: crate::states::machine::StateMachine<RoundStateMachine> =
            serde_json::from_str(&serialized).expect("deserialize machine");

        assert_eq!(deserialized.kickoff_requests, machine.kickoff_requests);
        assert_eq!(
            deserialized.extended_kickoff_rounds,
            machine.extended_kickoff_rounds
        );
        assert_eq!(deserialized.live_kickoffs, machine.live_kickoffs);
    }
}
