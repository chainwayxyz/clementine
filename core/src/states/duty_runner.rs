//! Runs the duties the state machines queued.
//!
//! One duty at a time. The slow duties are SP1 proofs, which are CPU and memory bound, so
//! running several together would not make any of them faster and could exhaust the machine.

use clementine_errors::BridgeError;
use tokio::time::Duration;
use tonic::async_trait;

use crate::database::Database;
use crate::states::{DutyHandler, DutyTx};
use crate::tx_sender::TxSenderClient;
use tx_sender_types::FeePayingType;

use crate::task::errors::RecentTaskErrors;
use crate::task::{Task, TaskVariant};

pub const DUTY_RUNNER_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(250)
} else {
    Duration::from_secs(15)
};

/// Takes queued duties and runs them outside the state manager's transaction.
#[derive(Debug, Clone)]
pub struct DutyRunnerTask<H: DutyHandler> {
    handler: H,
    db: Database,
    tx_sender: TxSenderClient,
    /// Where failed duties are recorded. The pass itself still succeeds.
    task_errors: RecentTaskErrors,
}

impl<H: DutyHandler> DutyRunnerTask<H> {
    pub fn new(
        handler: H,
        db: Database,
        tx_sender: TxSenderClient,
        task_errors: RecentTaskErrors,
    ) -> Self {
        Self {
            handler,
            db,
            tx_sender,
            task_errors,
        }
    }
}

#[async_trait]
impl<H: DutyHandler> Task for DutyRunnerTask<H> {
    const VARIANT: TaskVariant = TaskVariant::DutyRunner;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        let Some(record) = self.db.next_due_duty().await? else {
            return Ok(false);
        };

        let started = std::time::Instant::now();
        tracing::debug!(duty_id = record.id, duty = %record.duty, "Running duty");

        // Any failure, in the handler or in queueing, must defer the row: `next_due_duty` takes
        // the oldest due row, so a row left due blocks every duty behind it.
        let outcome = match self.handler.handle_duty(record.duty.clone()).await {
            Ok(txs) => self
                .queue_txs_and_delete_duty(record.id, &txs)
                .await
                .map(|()| txs.len()),
            Err(error) => Err(error),
        };

        match outcome {
            Ok(queued_txs) => {
                tracing::debug!(
                    duty_id = record.id,
                    queued_txs,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "Duty done"
                );
            }
            Err(error) => {
                tracing::error!(
                    duty_id = record.id,
                    attempts = record.attempts,
                    duty = %record.duty,
                    ?error,
                    "Duty failed; it stays queued for retry"
                );
                self.task_errors.record(
                    TaskVariant::DutyRunner,
                    &format!("{}: {error:?}", record.duty),
                );
                self.db.record_duty_failure(record.id).await?;
            }
        }

        Ok(true)
    }
}

impl<H: DutyHandler> DutyRunnerTask<H> {
    /// Queues the transactions a duty built and removes its row, in one transaction.
    ///
    /// One transaction keeps a duty from queueing its transactions twice: a crash rolls back both.
    async fn queue_txs_and_delete_duty(
        &self,
        duty_id: i64,
        txs: &[DutyTx],
    ) -> Result<(), BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;
        for queued in txs {
            self.tx_sender
                .insert_try_to_send(
                    &mut dbtx,
                    Some(queued.metadata.clone()),
                    &queued.tx,
                    FeePayingType::CPFP,
                    None,
                    &[],
                )
                .await?;
        }
        self.db.delete_duty(Some(&mut dbtx), duty_id).await?;
        dbtx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use clementine_primitives::RoundIdx;
    use tx_sender_types::TxMetadata;

    use crate::protocol::ids::TransactionType;

    use super::*;
    use crate::states::Duty;
    use crate::test::common::create_test_config_with_thread_name;

    /// Fails its first `failures` runs, then succeeds, and counts every call.
    #[derive(Clone, Debug)]
    struct CountingHandler {
        calls: Arc<AtomicUsize>,
        failures: usize,
    }

    #[async_trait]
    impl DutyHandler for CountingHandler {
        async fn handle_duty(&self, _duty: Duty) -> Result<Vec<DutyTx>, BridgeError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call < self.failures {
                return Err(eyre::eyre!("handler failure {call}").into());
            }
            Ok(vec![DutyTx::new(
                TxMetadata::new(TransactionType::Round(RoundIdx(0))),
                built_tx(),
            )])
        }
    }

    /// A transaction the handler "built", distinct enough to look for in the tx sender.
    fn built_tx() -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_234),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    async fn queued_tx_count(db: &Database) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM tx_sender_try_to_send_txs")
            .fetch_one(&db.get_pool())
            .await
            .unwrap()
    }

    fn duty() -> Duty {
        duty_for_round(0)
    }

    fn duty_for_round(round: usize) -> Duty {
        Duty::QueueRound {
            round_idx: RoundIdx(round),
        }
    }

    /// Succeeds every time, but builds a transaction the tx sender cannot record.
    #[derive(Clone, Debug)]
    struct UnqueueableTxHandler;

    #[async_trait]
    impl DutyHandler for UnqueueableTxHandler {
        async fn handle_duty(&self, _duty: Duty) -> Result<Vec<DutyTx>, BridgeError> {
            // `insert_try_to_send` records each input's timelock as a number of blocks, so a
            // relative locktime measured in time fails the insert.
            let mut tx = built_tx();
            tx.input = vec![bitcoin::TxIn {
                sequence: bitcoin::Sequence::from_512_second_intervals(1),
                ..Default::default()
            }];

            Ok(vec![DutyTx::new(
                TxMetadata::new(TransactionType::Round(RoundIdx(0))),
                tx,
            )])
        }
    }

    /// A duty whose transactions cannot be queued is deferred like any other failure, so the duties
    /// behind it still run. The handler succeeds here; only the queueing fails.
    #[tokio::test]
    async fn a_queue_failure_defers_its_row_instead_of_blocking_the_queue() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let mut dbtx = db.begin_transaction().await.unwrap();
        db.enqueue_duties(&mut dbtx, &[duty_for_round(0)])
            .await
            .unwrap();
        db.enqueue_duties(&mut dbtx, &[duty_for_round(1)])
            .await
            .unwrap();
        dbtx.commit().await.unwrap();

        let tx_sender =
            TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(db.get_pool()));
        let mut runner = DutyRunnerTask::new(
            UnqueueableTxHandler,
            db.clone(),
            tx_sender,
            RecentTaskErrors::default(),
        );

        assert!(runner.run_once().await.unwrap(), "it took the first duty");
        assert!(
            runner.run_once().await.unwrap(),
            "the second duty runs; the first no longer blocks it"
        );

        // Both rows survive with a recorded attempt, and nothing was queued.
        assert_eq!(queued_tx_count(&db).await, 0);
        let attempts: Vec<i32> = sqlx::query_scalar("SELECT attempts FROM duties ORDER BY id")
            .fetch_all(&db.get_pool())
            .await
            .unwrap();
        assert_eq!(attempts, vec![1, 1]);
    }

    /// A duty that succeeds leaves the queue. A duty that fails stays, with the reason recorded.
    #[tokio::test]
    async fn a_duty_leaves_the_queue_only_when_its_handler_succeeds() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));

        let mut dbtx = db.begin_transaction().await.unwrap();
        db.enqueue_duties(&mut dbtx, &[duty()]).await.unwrap();
        dbtx.commit().await.unwrap();

        let tx_sender =
            TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(db.get_pool()));
        let task_errors = RecentTaskErrors::default();
        let mut failing = DutyRunnerTask::new(
            CountingHandler {
                calls: calls.clone(),
                failures: 1,
            },
            db.clone(),
            tx_sender.clone(),
            task_errors.clone(),
        );
        assert_eq!(db.duty_backlog().await.unwrap().unattempted, 1);
        assert!(failing.run_once().await.unwrap(), "it took the duty");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            queued_tx_count(&db).await,
            0,
            "a failed duty queues nothing"
        );
        let backlog = db.duty_backlog().await.unwrap();
        assert_eq!(backlog.pending, 1, "a failed duty stays queued");
        assert_eq!(
            backlog.unattempted, 0,
            "a duty that has been tried is no longer awaiting a first run"
        );

        // The failure is recorded, and the retry is deferred rather than run at once.
        let (attempts, deferred): (i32, bool) =
            sqlx::query_as("SELECT attempts, next_attempt_at > created_at FROM duties")
                .fetch_one(&db.get_pool())
                .await
                .unwrap();
        assert_eq!(attempts, 1);
        assert!(deferred, "the retry is scheduled for later");
        let recorded = task_errors.snapshot();
        let duty_errors = recorded
            .iter()
            .find(|errors| errors.task == format!("{:?}", TaskVariant::DutyRunner))
            .expect("the absorbed failure must be recorded");
        assert!(
            duty_errors.errors[0].error.contains("failure 0"),
            "recorded error was {}",
            duty_errors.errors[0].error
        );

        // Once it is due and succeeds, the row goes away.
        sqlx::query("UPDATE duties SET next_attempt_at = now()")
            .execute(&db.get_pool())
            .await
            .unwrap();
        let mut succeeding = DutyRunnerTask::new(
            CountingHandler {
                calls: calls.clone(),
                failures: 0,
            },
            db.clone(),
            tx_sender,
            task_errors,
        );
        assert!(succeeding.run_once().await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            queued_tx_count(&db).await,
            1,
            "the duty's transaction is queued with the row delete"
        );
        assert_eq!(db.duty_backlog().await.unwrap().pending, 0);
        assert!(!succeeding.run_once().await.unwrap(), "the queue is empty");
    }
}
