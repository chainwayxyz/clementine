use bitcoin::{OutPoint, Transaction, TxOut, Txid};
use tokio::time::Duration;
use tonic::async_trait;

use crate::{
    chain::payout_discovery::{find_finalized_spend, FinalizedSpend},
    citrea::state::{CitreaStateResolver, VerifiedBridgeState, VerifiedL2Checkpoint},
    citrea::CitreaClientT,
    operator::db::{OperatorKickoffMoveEvidence, TrackedWithdrawal},
    operator::{ensure_operator_deposit_signatures, Operator},
    protocol::tx::{
        move_to_vault,
        reimburse::{self, ReimburseOutput},
    },
};
use clementine_errors::BridgeError;

use crate::task::{Task, TaskVariant};

pub const PAYOUT_CHECKER_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(250)
} else {
    Duration::from_secs(300)
};

fn spent_outpoints(tx: &Transaction) -> Vec<OutPoint> {
    tx.input.iter().map(|input| input.previous_output).collect()
}

enum KickoffTransition<'a> {
    PayoutDetected { spent_outpoints: &'a [OutPoint] },
    MoveReplaced,
}

/// Checks the transaction-level reimbursement predicate independently of confirmation state.
fn transaction_reimburses_operator(
    transaction: &Transaction,
    vault_outpoint: OutPoint,
    expected_reimbursement: &TxOut,
) -> Result<bool, BridgeError> {
    let reimbursement_vout = reimburse::spec()
        .output_index(&ReimburseOutput::OperatorReimbursement)
        .ok_or_else(|| eyre::eyre!("reimburse spec has no operator reimbursement output"))?;
    Ok(transaction
        .input
        .iter()
        .any(|input| input.previous_output == vault_outpoint)
        && transaction.output.get(reimbursement_vout) == Some(expected_reimbursement))
}

/// Rejects a checkpoint older than the one that showed the tracked move. The operator's Citrea
/// RPC is not trusted, and an older checkpoint can show a move that the tracked move replaced.
fn ensure_checkpoint_not_older(
    withdrawal: &TrackedWithdrawal,
    checkpoint_l1_height: u32,
) -> Result<(), BridgeError> {
    if checkpoint_l1_height < withdrawal.tracked_move_l1_height {
        return Err(eyre::eyre!(
            "Citrea checkpoint at L1 height {checkpoint_l1_height} is older than the checkpoint at {} that showed tracked move {} of withdrawal {}",
            withdrawal.tracked_move_l1_height,
            withdrawal.tracked_move_txid,
            withdrawal.deposit_index
        )
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PayoutCheckerTask<C: CitreaClientT> {
    operator: Operator<C>,
    state_resolver: CitreaStateResolver<C>,
}

impl<C: CitreaClientT> PayoutCheckerTask<C> {
    pub fn new(operator: Operator<C>) -> Self {
        let state_resolver = CitreaStateResolver::new(
            operator.citrea_client.clone(),
            operator.rpc.clone(),
            &operator.config,
            Some(operator.db.clone()),
        );
        Self {
            operator,
            state_resolver,
        }
    }

    /// Returns whether the vault output is spent in the mempool or confirmed chain.
    /// Mempool spends are included because they indicate this vault will be spent, and sending a kickoff will not result in a reimburse.
    async fn vault_output_is_spent(&self, move_txid: Txid) -> Result<bool, BridgeError> {
        self.operator
            .rpc
            .is_spent_including_mempool(&move_to_vault::vault_outpoint(move_txid))
            .await
            .map_err(Into::into)
    }

    /// Returns whether the tracked vault was spent by a finalized transaction that reimburses
    /// this operator for the full bridge amount.
    async fn operator_reimbursement_is_finalized(
        &self,
        move_txid: Txid,
        finalized_height: u32,
    ) -> Result<bool, BridgeError> {
        let vault_outpoint = move_to_vault::vault_outpoint(move_txid);
        let Some(spend) =
            find_finalized_spend(&self.operator.rpc, vault_outpoint, finalized_height).await?
        else {
            return Ok(false);
        };
        transaction_reimburses_operator(
            &spend.transaction,
            vault_outpoint,
            &TxOut {
                value: self.operator.config.protocol_paramset().bridge_amount,
                script_pubkey: self.operator.reimburse_address().script_pubkey(),
            },
        )
    }

    async fn discard_withdrawal(
        &self,
        withdrawal: TrackedWithdrawal,
        reason: &str,
    ) -> Result<(), BridgeError> {
        self.operator
            .db
            .delete_operator_withdrawal(None, withdrawal.deposit_index)
            .await?;
        tracing::warn!(
            citrea_idx = withdrawal.deposit_index,
            move_txid = %withdrawal.tracked_move_txid,
            reason,
            "Payout excluded from kickoff"
        );
        Ok(())
    }

    async fn process_payout(
        &self,
        withdrawal: TrackedWithdrawal,
        payout: FinalizedSpend,
    ) -> Result<(), BridgeError> {
        let expected_operator = self.operator.signer.xonly_pk.serialize();
        if payout.op_return_data.as_deref() != Some(expected_operator.as_slice()) {
            return self
                .discard_withdrawal(withdrawal, "payout is assigned to another operator")
                .await;
        }

        // A cached checkpoint can miss a move replacement, so a kickoff request needs a fresh one.
        let checkpoint = self.state_resolver.latest_checkpoint().await?;
        let state = self
            .state_resolver
            .bridge_state_at_checkpoint(&checkpoint, withdrawal.deposit_index)
            .await?;
        ensure_checkpoint_not_older(&withdrawal, state.l1_height)?;
        if state.withdrawal_outpoint != withdrawal.outpoint {
            return Err(eyre::eyre!(
                "Citrea withdrawal {} outpoint changed from {} to {}",
                withdrawal.deposit_index,
                withdrawal.outpoint,
                state.withdrawal_outpoint
            )
            .into());
        }

        let payout_spent_outpoints = spent_outpoints(&payout.transaction);

        if state.move_txid != withdrawal.tracked_move_txid {
            self.operator
                .db
                .mark_operator_payout_detected(
                    None,
                    withdrawal.deposit_index,
                    &payout_spent_outpoints,
                )
                .await?;
            tracing::info!(
                citrea_idx = withdrawal.deposit_index,
                tracked_move_txid = %withdrawal.tracked_move_txid,
                checkpoint_move_txid = %state.move_txid,
                "Finalized payout only retained and kickoff not requested because the tracked move was replaced on Citrea"
            );
            return Ok(());
        }

        if self
            .vault_output_is_spent(withdrawal.tracked_move_txid)
            .await?
        {
            self.operator
                .db
                .mark_operator_payout_detected(
                    None,
                    withdrawal.deposit_index,
                    &payout_spent_outpoints,
                )
                .await?;
            tracing::info!(
                citrea_idx = withdrawal.deposit_index,
                move_txid = %withdrawal.tracked_move_txid,
                "Finalized payout only retained and kickoff not requested because the vault output is already spent"
            );
            return Ok(());
        }

        self.request_kickoff(
            &withdrawal,
            state,
            KickoffTransition::PayoutDetected {
                spent_outpoints: &payout_spent_outpoints,
            },
        )
        .await
    }

    /// Requests a kickoff for the move in `state`, with its Citrea evidence, once this operator
    /// holds the deposit signatures. A payout of the tracked move marks the payout detected; a
    /// replacement move becomes the tracked move.
    async fn request_kickoff(
        &self,
        withdrawal: &TrackedWithdrawal,
        state: VerifiedBridgeState,
        transition: KickoffTransition<'_>,
    ) -> Result<(), BridgeError> {
        let deposit_data = ensure_operator_deposit_signatures(
            &self.operator.db,
            &self.operator.config,
            state.move_txid,
            &self.operator.build_data(),
        )
        .await?;

        let mut dbtx = self.operator.db.begin_transaction().await?;
        match transition {
            KickoffTransition::PayoutDetected { spent_outpoints } => {
                self.operator
                    .db
                    .mark_operator_payout_detected(
                        Some(&mut dbtx),
                        withdrawal.deposit_index,
                        spent_outpoints,
                    )
                    .await?;
            }
            KickoffTransition::MoveReplaced => {
                self.operator
                    .db
                    .update_operator_tracked_move(
                        Some(&mut dbtx),
                        withdrawal.deposit_index,
                        state.move_txid,
                        state.l1_height,
                    )
                    .await?;
            }
        }
        self.operator
            .db
            .save_operator_kickoff_move_evidence(
                Some(&mut dbtx),
                &OperatorKickoffMoveEvidence {
                    move_txid: state.move_txid,
                    deposit_index: withdrawal.deposit_index,
                    lcp_receipt: state.lcp_receipt,
                    storage_proof: state.storage_proof,
                    l1_height: state.l1_height,
                },
            )
            .await?;
        crate::events::dispatch(
            &mut dbtx,
            crate::events::SystemEvent::NewKickoffRequest {
                operator_xonly_pk: self.operator.signer.xonly_pk,
                move_to_vault_txid: state.move_txid,
                deposit_data,
            },
        )
        .await?;
        dbtx.commit().await?;
        Ok(())
    }

    /// Detects an authenticated Bridge replacement for one retained payout and requests a
    /// kickoff for the current move. The older live kickoff is never cancelled; the round
    /// machine assigns the replacement request another free slot because the replacement
    /// deposit data has a different move txid and deposit outpoint.
    ///
    async fn process_replacement_check(
        &self,
        withdrawal: TrackedWithdrawal,
        checkpoint: &VerifiedL2Checkpoint,
    ) -> Result<(), BridgeError> {
        // Only a finalized LCP is used, so detection never trusts mempool timing.
        let latest = self
            .state_resolver
            .bridge_state_at_checkpoint(checkpoint, withdrawal.deposit_index)
            .await?;
        ensure_checkpoint_not_older(&withdrawal, latest.l1_height)?;
        if latest.move_txid == withdrawal.tracked_move_txid {
            return Ok(());
        }
        if latest.withdrawal_outpoint != withdrawal.outpoint {
            // impossible with current Bridge contract design
            return Err(eyre::eyre!(
                "Citrea withdrawal {} outpoint changed from {} to {}",
                withdrawal.deposit_index,
                withdrawal.outpoint,
                latest.withdrawal_outpoint
            )
            .into());
        }

        if self.vault_output_is_spent(latest.move_txid).await? {
            tracing::debug!(
                citrea_idx = withdrawal.deposit_index,
                move_txid = %latest.move_txid,
                "Replacement move vault is already spent; not requesting a kickoff"
            );
            return Ok(());
        }

        let move_txid = latest.move_txid;
        self.request_kickoff(&withdrawal, latest, KickoffTransition::MoveReplaced)
            .await?;
        tracing::info!(
            citrea_idx = withdrawal.deposit_index,
            replaced_move_txid = %withdrawal.tracked_move_txid,
            %move_txid,
            "Bridge move replacement detected; requested kickoff for the current move"
        );
        Ok(())
    }

    /// Stops replacement polling after reimbursement is recoverably finalized on Bitcoin.
    /// Returns whether the withdrawal no longer needs a replacement check.
    async fn stop_replacement_check_if_reimbursed(
        &self,
        withdrawal: &TrackedWithdrawal,
        finalized_height: u32,
    ) -> Result<bool, BridgeError> {
        if !self
            .operator_reimbursement_is_finalized(withdrawal.tracked_move_txid, finalized_height)
            .await?
        {
            return Ok(false);
        }

        self.operator
            .db
            .mark_operator_replacement_check_done(None, withdrawal.deposit_index)
            .await?;
        tracing::info!(
            citrea_idx = withdrawal.deposit_index,
            move_txid = %withdrawal.tracked_move_txid,
            "Operator reimbursement finalized; stopped replacement checks"
        );
        Ok(true)
    }
}

#[async_trait]
impl<C: CitreaClientT> Task for PayoutCheckerTask<C> {
    const VARIANT: TaskVariant = TaskVariant::PayoutChecker;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        let tip = self.operator.rpc.get_current_chain_height().await?;
        let Some(finalized_height) = self
            .operator
            .config
            .finality_depth
            .latest_finalized_height(tip)
        else {
            return Ok(false);
        };
        let withdrawals = self
            .operator
            .db
            .get_unresolved_operator_withdrawals(None)
            .await?;
        // A failure leaves its withdrawal pending and the pass goes on. All errors from the pass
        // are joined into one returned error (truncated by task error tracking if long).
        let mut errors = Vec::new();
        for withdrawal in withdrawals {
            let payout = match find_finalized_spend(
                &self.operator.rpc,
                withdrawal.outpoint,
                finalized_height,
            )
            .await
            {
                Ok(Some(payout)) => payout,
                Ok(None) => continue,
                Err(error) => {
                    tracing::debug!(
                        citrea_idx = withdrawal.deposit_index,
                        error = ?error,
                        "Payout discovery failed; leaving withdrawal pending"
                    );
                    errors.push(format!(
                        "payout discovery (citrea_idx={}): {error:#}",
                        withdrawal.deposit_index
                    ));
                    continue;
                }
            };

            tracing::info!(
                citrea_idx = withdrawal.deposit_index,
                move_txid = %withdrawal.tracked_move_txid,
                payout_txid = %payout.txid,
                "Processing finalized payout for kickoff"
            );
            let citrea_idx = withdrawal.deposit_index;
            let move_txid = withdrawal.tracked_move_txid;
            if let Err(error) = self.process_payout(withdrawal, payout).await {
                tracing::debug!(
                    citrea_idx,
                    move_txid = %move_txid,
                    error = ?error,
                    "Kickoff processing failed; leaving withdrawal pending"
                );
                errors.push(format!(
                    "kickoff processing (citrea_idx={citrea_idx}): {error:#}"
                ));
            }
        }

        // Check reimbursements first so an LCP is fetched only when at least one retained
        // withdrawal still needs replacement detection.
        let retained_withdrawals = self
            .operator
            .db
            .get_operator_withdrawals_for_replacement_check(None)
            .await?;
        let mut replacement_checks = Vec::with_capacity(retained_withdrawals.len());
        for withdrawal in retained_withdrawals {
            match self
                .stop_replacement_check_if_reimbursed(&withdrawal, finalized_height)
                .await
            {
                Ok(true) => {}
                Ok(false) => replacement_checks.push(withdrawal),
                Err(error) => {
                    tracing::debug!(
                        citrea_idx = withdrawal.deposit_index,
                        move_txid = %withdrawal.tracked_move_txid,
                        error = ?error,
                        "Reimbursement check failed; leaving withdrawal pending"
                    );
                    errors.push(format!(
                        "reimbursement check (citrea_idx={}): {error:#}",
                        withdrawal.deposit_index
                    ));
                }
            }
        }

        // All replacement checks in this pass use one LCP-backed snapshot.
        if !replacement_checks.is_empty() {
            match self.state_resolver.latest_checkpoint().await {
                Ok(checkpoint) => {
                    for withdrawal in replacement_checks {
                        let citrea_idx = withdrawal.deposit_index;
                        let move_txid = withdrawal.tracked_move_txid;
                        if let Err(error) = self
                            .process_replacement_check(withdrawal, &checkpoint)
                            .await
                        {
                            tracing::debug!(
                                citrea_idx,
                                move_txid = %move_txid,
                                error = ?error,
                                "Replacement check failed; leaving withdrawal pending"
                            );
                            errors.push(format!(
                                "replacement check (citrea_idx={citrea_idx}): {error:#}"
                            ));
                        }
                    }
                }
                Err(error) => {
                    tracing::debug!(
                        withdrawal_count = replacement_checks.len(),
                        error = ?error,
                        "Latest Citrea checkpoint is unavailable; leaving replacement checks pending"
                    );
                    errors.push(format!("latest Citrea checkpoint unavailable: {error:#}"));
                }
            }
        }

        if !errors.is_empty() {
            return Err(eyre::eyre!("{}", errors.join("; ")).into());
        }
        // This pass exhausts both withdrawal snapshots, so an immediate second poll cannot do
        // more work; return false so the next pass waits for the poll delay.
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::{ensure_checkpoint_not_older, transaction_reimburses_operator};
    use crate::operator::db::TrackedWithdrawal;
    use bitcoin::{
        absolute::LockTime, hashes::Hash as _, transaction::Version, Amount, OutPoint, ScriptBuf,
        Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };

    fn transaction(input: OutPoint, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: input,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        }
    }

    #[test]
    fn reimbursement_transaction_predicate_matrix() {
        let vault_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let expected = TxOut {
            value: Amount::from_sat(42_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let wrong_script = TxOut {
            script_pubkey: ScriptBuf::from_bytes(vec![0x52]),
            ..expected.clone()
        };
        let wrong_amount = TxOut {
            value: expected.value - Amount::from_sat(1),
            ..expected.clone()
        };

        for (name, input, outputs, accepted) in [
            ("matching", vault_outpoint, vec![expected.clone()], true),
            ("wrong script", vault_outpoint, vec![wrong_script], false),
            ("wrong amount", vault_outpoint, vec![wrong_amount], false),
            ("missing output", vault_outpoint, vec![], false),
            (
                "wrong vault input",
                OutPoint::new(Txid::from_byte_array([2; 32]), 0),
                vec![expected.clone()],
                false,
            ),
        ] {
            assert_eq!(
                transaction_reimburses_operator(
                    &transaction(input, outputs),
                    vault_outpoint,
                    &expected,
                )
                .unwrap(),
                accepted,
                "matrix row: {name}"
            );
        }
    }

    #[test]
    fn checkpoint_older_than_tracked_move_is_rejected() {
        let withdrawal = TrackedWithdrawal {
            deposit_index: 0,
            tracked_move_txid: Txid::from_byte_array([1; 32]),
            tracked_move_l1_height: 100,
            outpoint: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
        };

        assert!(ensure_checkpoint_not_older(&withdrawal, 99).is_err());
        ensure_checkpoint_not_older(&withdrawal, 100).unwrap();
        ensure_checkpoint_not_older(&withdrawal, 101).unwrap();
    }
}
