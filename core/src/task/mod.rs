//! Background tasks. A [`Task`] does one pass of work; [`BackgroundTasks`] runs each task in a
//! loop until it is dropped.

use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures::FutureExt;
use tokio::task::JoinSet;
use tonic::async_trait;

use clementine_errors::BridgeError;
use errors::RecentTaskErrors;

pub mod errors;

/// Identifies a task in logs and recorded errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskVariant {
    PayoutChecker,
    StateManager,
    /// Runs the duties the state machines queued.
    DutyRunner,
    HcpProver,
    TxSender,
    #[cfg(test)]
    Counter,
    /// Used to publish metrics to Prometheus periodically.
    MetricPublisher,
    /// Dispatches accepted deposits without blocking the aggregator RPC server.
    AggregatorDepositWorker,
    /// Fetches the actor keys registered in the contracts again.
    RegisteredKeysRefresh,
    /// Refreshes the persisted latest verified Citrea L2 checkpoint.
    CitreaCheckpointRefresh,
}

/// One pass of a background task.
#[async_trait]
pub trait Task: Send + Sync + 'static {
    const VARIANT: TaskVariant;

    /// Runs one pass. Returns whether it did work, in which case the next pass starts without
    /// waiting for the poll delay.
    async fn run_once(&mut self) -> Result<bool, BridgeError>;
}

/// The background tasks of a node. Dropping it aborts them.
#[derive(Debug)]
pub struct BackgroundTasks {
    errors: RecentTaskErrors,
    tasks: JoinSet<()>,
}

impl BackgroundTasks {
    /// Creates an empty set whose tasks record their errors in `errors`.
    pub fn new(errors: RecentTaskErrors) -> Self {
        Self {
            errors,
            tasks: JoinSet::new(),
        }
    }

    /// Where the tasks record their errors.
    pub fn errors(&self) -> &RecentTaskErrors {
        &self.errors
    }

    /// Builds a task with `build` and runs it in a loop.
    ///
    /// A pass that did no work or failed is followed by `poll_delay`. A failure is logged and
    /// recorded, and the next pass runs as usual. A panic is recorded too, and the task is built
    /// again after the delay, so it does not continue with the state it panicked in. Only the
    /// first build's error is returned, so that the node does not start without the task.
    pub async fn spawn<T, F, Fut>(
        &mut self,
        poll_delay: Duration,
        mut build: F,
    ) -> Result<(), BridgeError>
    where
        T: Task,
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, BridgeError>> + Send + 'static,
    {
        let task = build().await?;
        self.tasks
            .spawn(run(task, build, poll_delay, self.errors.clone()));
        Ok(())
    }
}

/// The loop of a task that [`BackgroundTasks::spawn`] started.
async fn run<T, F, Fut>(task: T, mut build: F, poll_delay: Duration, errors: RecentTaskErrors)
where
    T: Task,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, BridgeError>>,
{
    // `None` after a panic, until a build succeeds.
    let mut task = Some(task);
    loop {
        // The panic is caught here, not in a spawned child, so aborting this loop also stops the
        // pass.
        let outcome = AssertUnwindSafe(async {
            let current = match task.take() {
                Some(current) => current,
                None => build().await?,
            };
            task.insert(current).run_once().await
        })
        .catch_unwind()
        .await;

        match outcome {
            Ok(Ok(true)) => {
                tokio::task::yield_now().await;
                continue;
            }
            Ok(Ok(false)) => {}
            Ok(Err(error)) => {
                tracing::error!(task = ?T::VARIANT, ?error, "Task pass failed; retrying after the poll delay");
                errors.record(T::VARIANT, &format!("{error:?}"));
            }
            Err(panic) => {
                task = None;
                let message = panic_message(panic);
                tracing::error!(task = ?T::VARIANT, %message, "Task panicked; building it again after the poll delay");
                errors.record(T::VARIANT, &message);
            }
        }
        tokio::time::sleep(poll_delay).await;
    }
}

/// The message of a caught panic.
fn panic_message(payload: Box<dyn Any + Send>) -> String {
    let message = payload
        .downcast_ref::<&str>()
        .map(|message| message.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a non-string payload".to_string());
    format!("Panicked: {message}")
}

#[cfg(test)]
mod tests;
