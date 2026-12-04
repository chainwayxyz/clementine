//! The durable duty queue.
//!
//! The table holds pending duties only. A duty that succeeds is deleted, so `SELECT count(*)` is
//! the backlog.

use clementine_errors::BridgeError;
use eyre::Context;

use crate::database::{Database, DatabaseTransaction};
use crate::execute_query_with_tx;
use crate::states::Duty;

/// A duty row waiting to run.
#[derive(Clone, Debug)]
pub struct DutyRecord {
    pub id: i64,
    pub duty: Duty,
    /// How many times this duty has already failed.
    pub attempts: i32,
    /// `next_attempt_at` is still in the future.
    pub waiting: bool,
}

/// Pending and unattempted duty counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DutyBacklog {
    pub pending: u32,
    /// Duties that have not been attempted yet.
    ///
    /// This is the number that says whether an effect may still be imminent. A duty that has
    /// already failed is waiting on its backoff and may never succeed, so waiting for the total to
    /// reach zero can wait forever.
    pub unattempted: u32,
}

fn duty_retry_max_secs() -> f64 {
    if cfg!(debug_assertions) {
        20.0
    } else {
        600.0
    }
}

impl Database {
    /// Appends duties to the queue, in order, in one statement.
    ///
    /// Must run in the caller's transaction, so that the duties and the state machine snapshot
    /// that produced them commit together.
    pub async fn enqueue_duties(
        &self,
        tx: DatabaseTransaction<'_>,
        duties: &[Duty],
    ) -> Result<(), BridgeError> {
        if duties.is_empty() {
            return Ok(());
        }

        let payloads = duties
            .iter()
            .map(|duty| serde_json::to_value(duty).wrap_err("Failed to serialize duty"))
            .collect::<Result<Vec<_>, _>>()?;

        sqlx::query("INSERT INTO duties (payload) SELECT * FROM UNNEST($1::jsonb[])")
            .bind(&payloads)
            .execute(&mut **tx)
            .await
            .map_err(BridgeError::DatabaseError)?;
        Ok(())
    }

    /// The oldest duty that is due to run, if any.
    ///
    /// An unreadable payload defers its row and is returned as an error. Takes no transaction,
    /// because that deferral must not wait on a caller's open transaction.
    pub async fn next_due_duty(&self) -> Result<Option<DutyRecord>, BridgeError> {
        let Some((id, payload, attempts)) = sqlx::query_as::<_, (i64, serde_json::Value, i32)>(
            "SELECT id, payload, attempts
             FROM duties
             WHERE next_attempt_at <= now()
             ORDER BY id
             LIMIT 1",
        )
        .fetch_optional(&self.connection)
        .await
        .map_err(BridgeError::DatabaseError)?
        else {
            return Ok(None);
        };

        match serde_json::from_value(payload) {
            Ok(duty) => Ok(Some(DutyRecord {
                id,
                duty,
                attempts,
                waiting: false,
            })),
            Err(error) => {
                self.record_duty_failure(id).await?;
                Err(eyre::eyre!("Unreadable payload of duty {id}: {error}").into())
            }
        }
    }

    /// Removes a duty the handler finished.
    ///
    /// The runner calls this in the same transaction that queues the duty's transactions, so a duty
    /// cannot queue them twice. The handler's own database writes are separate, so it must still be
    /// safe to re-run.
    pub async fn delete_duty(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        id: i64,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query("DELETE FROM duties WHERE id = $1").bind(id);
        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Records a failed attempt and schedules the retry. The duty is never dropped.
    ///
    /// The delay is `min(2^attempts seconds, cap)`, computed from the row's own attempt count.
    /// Early retries are quick, which is what a brief RPC failure needs.
    pub async fn record_duty_failure(&self, id: i64) -> Result<(), BridgeError> {
        sqlx::query(
            "UPDATE duties
             SET attempts = attempts + 1,
                 next_attempt_at = now() + make_interval(
                     secs => least(power(2, least(attempts + 1, 16)), $2)
                 )
             WHERE id = $1",
        )
        .bind(id)
        .bind(duty_retry_max_secs())
        .execute(&self.connection)
        .await
        .map_err(BridgeError::DatabaseError)?;
        Ok(())
    }

    /// Every queued duty, oldest first.
    pub async fn queued_duties(&self) -> Result<Vec<DutyRecord>, BridgeError> {
        let rows = sqlx::query_as::<_, (i64, serde_json::Value, i32, bool)>(
            "SELECT id, payload, attempts, next_attempt_at > now() FROM duties ORDER BY id",
        )
        .fetch_all(&self.connection)
        .await
        .map_err(BridgeError::DatabaseError)?;

        rows.into_iter()
            .map(|(id, payload, attempts, waiting)| {
                let duty = serde_json::from_value(payload)
                    .wrap_err_with(|| format!("Failed to deserialize duty {id}"))?;
                Ok(DutyRecord {
                    id,
                    duty,
                    attempts,
                    waiting,
                })
            })
            .collect()
    }

    /// Pending and unattempted duty counts.
    pub async fn duty_backlog(&self) -> Result<DutyBacklog, BridgeError> {
        let (pending, unattempted) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*),
                    count(*) FILTER (WHERE attempts = 0)
             FROM duties",
        )
        .fetch_one(&self.connection)
        .await
        .map_err(BridgeError::DatabaseError)?;

        Ok(DutyBacklog {
            pending: u32::try_from(pending).wrap_err("Duty backlog does not fit u32")?,
            unattempted: u32::try_from(unattempted)
                .wrap_err("Unattempted duty count does not fit u32")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use clementine_primitives::RoundIdx;

    use super::*;
    use crate::test::common::create_test_config_with_thread_name;

    fn duty(round: usize) -> Duty {
        Duty::QueueRound {
            round_idx: RoundIdx(round),
        }
    }

    fn round_of(duty: &Duty) -> RoundIdx {
        match duty {
            Duty::QueueRound { round_idx, .. } => *round_idx,
            other => panic!("unexpected duty {other:?}"),
        }
    }

    /// The runner takes the oldest due duty, and a failure moves one out of the way without
    /// dropping it.
    #[tokio::test]
    async fn duties_run_oldest_first_and_a_failure_defers_without_dropping() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let mut dbtx = db.begin_transaction().await.unwrap();
        db.enqueue_duties(&mut dbtx, &[duty(1), duty(2)])
            .await
            .unwrap();
        dbtx.commit().await.unwrap();

        let first = db.next_due_duty().await.unwrap().expect("a due duty");
        assert_eq!(round_of(&first.duty), RoundIdx(1));
        assert_eq!(first.attempts, 0);

        // A failed duty keeps its row and is passed over until its retry is due.
        db.record_duty_failure(first.id).await.unwrap();
        let second = db.next_due_duty().await.unwrap().expect("a due duty");
        assert_eq!(round_of(&second.duty), RoundIdx(2));
        assert_eq!(db.duty_backlog().await.unwrap().pending, 2);

        db.delete_duty(None, second.id).await.unwrap();
        assert!(
            db.next_due_duty().await.unwrap().is_none(),
            "the deferred duty must not be due yet"
        );

        let backlog = db.duty_backlog().await.unwrap();
        assert_eq!(backlog.pending, 1, "a failed duty is never dropped");
    }
}
