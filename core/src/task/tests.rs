use std::future::{ready, Future};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clementine_errors::BridgeError;

use super::errors::RecentTaskErrors;
use super::{BackgroundTasks, Task, TaskVariant};

/// What a [`TestTask`] does on each pass.
#[derive(Debug, Clone, Copy)]
enum Pass {
    /// Does work on the first `n` passes and none after.
    WorkFor(u32),
    Fail,
    Panic,
}

/// Counts the passes of all its builds in `passes`.
#[derive(Debug)]
struct TestTask {
    passes: Arc<AtomicU32>,
    pass: Pass,
}

#[tonic::async_trait]
impl Task for TestTask {
    const VARIANT: TaskVariant = TaskVariant::Counter;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        let passes = self.passes.fetch_add(1, Ordering::SeqCst) + 1;
        match self.pass {
            Pass::WorkFor(n) => Ok(passes <= n),
            Pass::Fail => Err(eyre::eyre!("Task error").into()),
            Pass::Panic => panic!("intentional panic"),
        }
    }
}

/// Spawns a [`TestTask`] whose build number `i`, from 0, behaves as `pass(i)`. Returns its pass
/// and build counters.
async fn spawn_test_task(
    tasks: &mut BackgroundTasks,
    poll_delay: Duration,
    pass: fn(u32) -> Pass,
) -> (Arc<AtomicU32>, Arc<AtomicU32>) {
    let passes = Arc::new(AtomicU32::new(0));
    let builds = Arc::new(AtomicU32::new(0));
    let (task_passes, task_builds) = (passes.clone(), builds.clone());
    tasks
        .spawn(poll_delay, move || {
            let build = task_builds.fetch_add(1, Ordering::SeqCst);
            ready(Ok(TestTask {
                passes: task_passes.clone(),
                pass: pass(build),
            }))
        })
        .await
        .unwrap();
    (passes, builds)
}

/// Polls `ready` until it is true, or panics after `deadline`.
async fn poll_until<F, Fut>(what: &str, deadline: Duration, mut ready: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let start = Instant::now();
    loop {
        if ready().await {
            return;
        }
        assert!(
            start.elapsed() < deadline,
            "timed out after {deadline:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn only_a_pass_without_work_waits_for_the_poll_delay() {
    let mut tasks = BackgroundTasks::new(RecentTaskErrors::default());
    let (passes, _) =
        spawn_test_task(&mut tasks, Duration::from_secs(60), |_| Pass::WorkFor(5)).await;

    poll_until(
        "the five passes with work and one without",
        Duration::from_secs(5),
        || ready(passes.load(Ordering::SeqCst) == 6),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(passes.load(Ordering::SeqCst), 6, "the idle pass waits");
}

#[tokio::test]
async fn a_failing_task_keeps_running_and_records_its_errors() {
    let errors = RecentTaskErrors::default();
    let mut tasks = BackgroundTasks::new(errors.clone());
    let (_, builds) = spawn_test_task(&mut tasks, Duration::from_millis(10), |_| Pass::Fail).await;

    poll_until("three recorded failures", Duration::from_secs(5), || {
        ready(
            errors
                .snapshot()
                .first()
                .is_some_and(|t| t.error_count >= 3),
        )
    })
    .await;
    let snapshot = errors.snapshot();
    assert_eq!(snapshot[0].task, "Counter");
    assert_eq!(snapshot[0].errors.len(), 1, "the same error is kept once");
    assert!(snapshot[0].errors[0].error.contains("Task error"));
    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "an error does not rebuild"
    );
}

#[tokio::test]
async fn a_panicked_task_is_recorded_and_built_again() {
    let errors = RecentTaskErrors::default();
    let mut tasks = BackgroundTasks::new(errors.clone());
    let (passes, builds) = spawn_test_task(&mut tasks, Duration::from_millis(10), |build| {
        if build == 0 {
            Pass::Panic
        } else {
            Pass::WorkFor(0)
        }
    })
    .await;

    poll_until("passes of the rebuilt task", Duration::from_secs(5), || {
        ready(passes.load(Ordering::SeqCst) >= 3)
    })
    .await;
    assert_eq!(builds.load(Ordering::SeqCst), 2);
    let snapshot = errors.snapshot();
    assert_eq!(snapshot[0].error_count, 1);
    assert_eq!(snapshot[0].errors[0].error, "Panicked: intentional panic");
}

#[tokio::test]
async fn a_failed_first_build_is_returned() {
    let mut tasks = BackgroundTasks::new(RecentTaskErrors::default());
    let result = tasks
        .spawn(Duration::from_millis(10), || {
            ready(Err::<TestTask, _>(eyre::eyre!("cannot build").into()))
        })
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn dropping_the_tasks_stops_them() {
    let mut tasks = BackgroundTasks::new(RecentTaskErrors::default());
    let (passes, _) =
        spawn_test_task(&mut tasks, Duration::from_millis(10), |_| Pass::WorkFor(0)).await;

    poll_until("a few passes", Duration::from_secs(5), || {
        ready(passes.load(Ordering::SeqCst) >= 2)
    })
    .await;
    drop(tasks);
    tokio::task::yield_now().await;
    let after_drop = passes.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(passes.load(Ordering::SeqCst), after_drop);
}
