use std::{collections::VecDeque, time::Duration};

use bitcoin::XOnlyPublicKey;
use eyre::Context;
use tokio_util::task::JoinMap;
use tonic::async_trait;

use crate::{
    aggregator::db::AggregatorDepositBackfillJob,
    aggregator::Aggregator,
    citrea::CitreaClientT,
    task::{Task, TaskVariant},
};
use clementine_errors::BridgeError;

pub const AGGREGATOR_DEPOSIT_WORKER_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(60)
};

/// Resumes accepted deposits from durable state, including after an aggregator restart.
#[derive(Debug)]
pub struct AggregatorDepositWorker<C: CitreaClientT> {
    aggregator: Aggregator<C>,
    /// Running accepted deposit attempts by deposit id, at most `deposit_concurrency`.
    deposit_tasks: JoinMap<u32, Result<(), BridgeError>>,
    /// Deposits that have missing signatures for at least one operator in the current active operator set. `None` requires a reload.
    deposit_backfill_queue: Option<VecDeque<AggregatorDepositBackfillJob>>,
    /// Sorted active operators for which the deposit backfill queue was loaded.
    backfill_operator_snapshot: Vec<XOnlyPublicKey>,
    /// Ordered active signers for which the deposit backfill queue was loaded.
    backfill_signer_snapshot: Vec<XOnlyPublicKey>,
}

impl<C: CitreaClientT> AggregatorDepositWorker<C> {
    pub fn new(aggregator: Aggregator<C>) -> Self {
        Self {
            aggregator,
            deposit_tasks: JoinMap::new(),
            deposit_backfill_queue: None,
            backfill_operator_snapshot: Vec::new(),
            backfill_signer_snapshot: Vec::new(),
        }
    }

    /// Starts due accepted deposits until `deposit_concurrency` attempts are running.
    async fn start_due_deposits(&mut self) -> Result<(), BridgeError> {
        let deposit_concurrency = self
            .aggregator
            .config
            .aggregator_config()?
            .deposit_concurrency
            .get();
        let capacity = deposit_concurrency.saturating_sub(self.deposit_tasks.len());
        if capacity == 0 {
            return Ok(());
        }
        let in_progress = self.deposit_tasks.keys().copied().collect::<Vec<_>>();
        let jobs = self
            .aggregator
            .db
            .get_due_aggregator_deposit_jobs(capacity, &in_progress)
            .await?;
        for job in jobs {
            let aggregator = self.aggregator.clone();
            self.deposit_tasks.spawn(job.deposit_id, async move {
                aggregator.process_accepted_deposit(&job).await.map(drop)
            });
        }
        Ok(())
    }
}

#[async_trait]
impl<C: CitreaClientT> Task for AggregatorDepositWorker<C> {
    const VARIANT: TaskVariant = TaskVariant::AggregatorDepositWorker;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        self.start_due_deposits().await?;
        // New deposits have priority over backfill. Backfill runs only while no accepted deposit
        // is in progress, one old deposit per call, so a newly due deposit waits for at most one.
        if self.deposit_tasks.is_empty() {
            return self
                .aggregator
                .process_old_deposit_for_active_operators(
                    &mut self.deposit_backfill_queue,
                    &mut self.backfill_operator_snapshot,
                    &mut self.backfill_signer_snapshot,
                )
                .await;
        }

        // Wakes for a finished attempt, or after the poll delay to start newly due deposits.
        tokio::select! {
            Some((deposit_id, joined)) = self.deposit_tasks.join_next() => {
                joined.wrap_err_with(|| format!("Accepted deposit {deposit_id} task failed"))??;
            }
            () = tokio::time::sleep(AGGREGATOR_DEPOSIT_WORKER_POLL_DELAY) => {}
        }
        Ok(true)
    }
}
