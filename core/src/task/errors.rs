//! The newest errors of each background task since the process started, kept in memory.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::proto::{TaskError, TaskErrors};
use crate::task::TaskVariant;

/// How many of the newest unique errors of one task are kept.
pub const RECENT_ERRORS_PER_TASK: usize = 3;
/// The longest error text kept, in bytes.
///
/// The full text is already in the process log; this keeps enough to identify the failure and
/// bounds the status response. The head is kept, because that is where the specific message is
/// and the context chain below it is the general one.
pub const MAX_TASK_ERROR_LEN: usize = 1000;

const TRUNCATION_MARKER: &str = "…[truncated]";

/// The newest unique errors of each task, and how often each task failed. Clones share them.
#[derive(Debug, Clone, Default)]
pub struct RecentTaskErrors(Arc<RwLock<BTreeMap<TaskVariant, TaskErrors>>>);

impl RecentTaskErrors {
    /// Records one failure of `task`, truncated to [`MAX_TASK_ERROR_LEN`].
    ///
    /// A repeat of a kept error moves it to the front and increments its `occurrence_count`. A
    /// new error drops the oldest one once [`RECENT_ERRORS_PER_TASK`] are kept; if a dropped error
    /// comes back, its count starts again at one.
    pub fn record(&self, task: TaskVariant, error: &str) {
        let error = truncate_task_error(error);
        let occurred_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since_epoch| since_epoch.as_secs() as i64);

        let mut tasks = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let task_errors = tasks.entry(task).or_insert_with(|| TaskErrors {
            task: format!("{task:?}"),
            ..Default::default()
        });
        task_errors.error_count = task_errors.error_count.saturating_add(1);
        let occurrence_count = match task_errors.errors.iter().position(|e| e.error == error) {
            Some(index) => task_errors
                .errors
                .remove(index)
                .occurrence_count
                .saturating_add(1),
            None => 1,
        };
        task_errors.errors.insert(
            0,
            TaskError {
                error,
                occurred_at,
                occurrence_count,
            },
        );
        task_errors.errors.truncate(RECENT_ERRORS_PER_TASK);
    }

    /// The kept errors of every task that failed, newest first within a task.
    pub fn snapshot(&self) -> Vec<TaskErrors> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
}

/// Truncates `error` to [`MAX_TASK_ERROR_LEN`] bytes, including the marker, on a character boundary.
fn truncate_task_error(error: &str) -> String {
    if error.len() <= MAX_TASK_ERROR_LEN {
        return error.to_owned();
    }
    let mut cut = MAX_TASK_ERROR_LEN - TRUNCATION_MARKER.len();
    while !error.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{TRUNCATION_MARKER}", &error[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_newest_unique_errors_of_each_task() {
        let errors = RecentTaskErrors::default();
        for i in 1..=4 {
            errors.record(TaskVariant::TxSender, &format!("tx {i}"));
        }
        errors.record(TaskVariant::TxSender, "tx 3");
        errors.record(TaskVariant::DutyRunner, "duty");
        // A multi-byte character on the cut point, so a byte-index cut would panic.
        let mut long = "a".repeat(MAX_TASK_ERROR_LEN - TRUNCATION_MARKER.len() - 1);
        long.push('é');
        long.push_str(&"b".repeat(50));
        errors.record(TaskVariant::HcpProver, &long);

        let snapshot = errors.snapshot();
        let task = |name: &str| snapshot.iter().find(|t| t.task == name).unwrap();

        let tx_sender = task("TxSender");
        assert_eq!(tx_sender.error_count, 5, "dropped errors still count");
        let kept: Vec<_> = tx_sender
            .errors
            .iter()
            .map(|e| (e.error.as_str(), e.occurrence_count))
            .collect();
        assert_eq!(
            kept,
            [("tx 3", 2), ("tx 4", 1), ("tx 2", 1)],
            "a repeat moves to the front, and only the newest three are kept"
        );

        let duty_runner = task("DutyRunner");
        assert_eq!((duty_runner.error_count, duty_runner.errors.len()), (1, 1));

        let truncated = &task("HcpProver").errors[0].error;
        assert!(truncated.ends_with(TRUNCATION_MARKER));
        assert!(!truncated.contains('b'));
        assert!(truncated.len() <= MAX_TASK_ERROR_LEN);
    }
}
