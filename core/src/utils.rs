use crate::config::TelemetryConfig;
use crate::proto::VergenResponse;
use clementine_errors::BridgeError;
use eyre::Context;
use metrics_exporter_prometheus::PrometheusBuilder;
use std::fmt::Debug;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::error::Elapsed;
use tokio::time::timeout;
use tonic::Status;
use tracing::{debug_span, Instrument};

// Re-export types from clementine-utils
pub use clementine_utils::{tracing::initialize_logger, ScriptBufExt};
pub use tx_sender_types::{FeePayingType, RbfSigningInfo, RbfSigningSpendPath, TxMetadata};

pub fn initialize_telemetry(config: &TelemetryConfig) -> Result<(), BridgeError> {
    let telemetry_addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .unwrap_or_else(|_| {
            tracing::warn!(
                "Invalid telemetry address: {}:{}, using default address: 127.0.0.1:8081",
                config.host,
                config.port
            );
            SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 8081))
        });

    tracing::debug!("Initializing telemetry at {}", telemetry_addr);

    let builder = PrometheusBuilder::new().with_http_listener(telemetry_addr);

    builder
        .install()
        .map_err(|e| eyre::eyre!("Failed to initialize telemetry: {}", e))?;

    Ok(())
}

pub fn get_vergen_response() -> VergenResponse {
    let fields = [
        ("git commit", option_env!("VERGEN_GIT_SHA")),
        ("git commit date", option_env!("VERGEN_GIT_COMMIT_DATE")),
        (
            "git commit timestamp",
            option_env!("VERGEN_GIT_COMMIT_TIMESTAMP"),
        ),
        (
            "git commit author name",
            option_env!("VERGEN_GIT_COMMIT_AUTHOR_NAME"),
        ),
        (
            "git commit author email",
            option_env!("VERGEN_GIT_COMMIT_AUTHOR_EMAIL"),
        ),
        (
            "git commit message",
            option_env!("VERGEN_GIT_COMMIT_MESSAGE"),
        ),
        ("cargo debug", option_env!("VERGEN_CARGO_DEBUG")),
        ("cargo opt level", option_env!("VERGEN_CARGO_OPT_LEVEL")),
        (
            "cargo target triple",
            option_env!("VERGEN_CARGO_TARGET_TRIPLE"),
        ),
        ("cargo features", option_env!("VERGEN_CARGO_FEATURES")),
        (
            "cargo dependencies",
            option_env!("VERGEN_CARGO_DEPENDENCIES"),
        ),
        ("rustc channel", option_env!("VERGEN_RUSTC_CHANNEL")),
        ("rustc version", option_env!("VERGEN_RUSTC_SEMVER")),
        ("rustc commit hash", option_env!("VERGEN_RUSTC_COMMIT_HASH")),
        ("rustc commit date", option_env!("VERGEN_RUSTC_COMMIT_DATE")),
        ("rustc host triple", option_env!("VERGEN_RUSTC_HOST_TRIPLE")),
        (
            "rustc LLVM version",
            option_env!("VERGEN_RUSTC_LLVM_VERSION"),
        ),
    ];
    let response = fields
        .into_iter()
        .filter_map(|(label, value)| Some(format!("{label}: {}\n", value?)))
        .collect();
    VergenResponse { response }
}

/// Monitors a [`tokio::task::JoinHandle`] in the background and logs it's end
/// result.
pub fn monitor_standalone_task<
    T: Send + 'static,
    E: Debug + Send + 'static + From<BridgeError>,
    C: Send + 'static,
>(
    task_handle: tokio::task::JoinHandle<Result<T, E>>,
    task_name: &str,
    monitor_err_sender: tokio::sync::mpsc::Sender<Result<C, E>>,
) {
    let task_name = task_name.to_string();

    // Move task_handle into the spawned task to make it Send
    tokio::spawn(async move {
        match task_handle.await {
            Ok(Ok(_)) => {
                tracing::debug!("Task {} completed successfully", task_name);
            }
            Ok(Err(e)) => {
                tracing::error!("Task {} threw an error: {:?}", task_name, e);
                if monitor_err_sender.send(Err(e)).await.is_err() {
                    tracing::debug!("Response stream closed before task error could be delivered");
                }
            }
            Err(e) => {
                if e.is_cancelled() {
                    // Task was cancelled, which is expected during cleanup
                    tracing::debug!("Task {} has been cancelled", task_name);
                    if monitor_err_sender
                        .send(Err(Into::<BridgeError>::into(eyre::eyre!(
                            "Task was cancelled due to: {:?}",
                            e
                        ))
                        .into()))
                        .await
                        .is_err()
                    {
                        tracing::debug!(
                            "Response stream closed before cancellation error could be delivered"
                        );
                    }
                    return;
                }
                tracing::error!("Task {} has panicked: {:?}", task_name, e);
                if monitor_err_sender
                    .send(Err(Into::<BridgeError>::into(eyre::eyre!(
                        "Task has panicked due to: {:?}",
                        e
                    ))
                    .into()))
                    .await
                    .is_err()
                {
                    tracing::debug!("Response stream closed before panic error could be delivered");
                }
            }
        }
    });
}

/// Delays the exit of the program for 15 seconds, to allow for logs to be flushed.
/// Then panics with the given arguments.
///
/// # Parameters
///
/// - `($($arg:tt)*)`: Arguments to pass to `panic!`, in the same manner as format! and println!
macro_rules! delayed_panic {
    ($($arg:tt)*) => {
        {
            eprintln!($($arg)*);
            eprintln!("Delaying exit for 15 seconds, to allow for logs to be flushed");
            std::thread::sleep(std::time::Duration::from_secs(15));
            panic!($($arg)*);
        }
    };
}

pub(crate) use delayed_panic;

// NOTE: TxMetadata, FeePayingType, RbfSigningInfo, ScriptBufExt are now re-exported
// from clementine-utils at the top of this file.

/// Wraps a future with a timeout, returning a `Status::deadline_exceeded` gRPC error
/// if the future does not complete within the specified duration.
///
/// This is useful for enforcing timeouts on individual asynchronous operations,
/// especially those involving network requests, to prevent them from hanging indefinitely.
///
/// # Arguments
///
/// * `duration`: The maximum `Duration` to wait for the future to complete.
/// * `description`: A string slice describing the operation, used in the timeout error message.
/// * `future`: The `Future` to execute. The future should return a `Result<T, BridgeError>`.
///
/// # Returns
///
/// Returns `Ok(T)` if the future completes successfully within the time limit.
/// Returns `Err(BridgeError)` if the future returns an error or if it times out.
/// A timeout results in a `BridgeError` that wraps a `tonic::Status::deadline_exceeded`.
pub async fn timed_request<F, T>(
    duration: Duration,
    description: &str,
    future: F,
) -> Result<T, BridgeError>
where
    F: Future<Output = Result<T, BridgeError>>,
{
    timed_request_base(duration, description, future)
        .await
        .map_err(|_| {
            Box::new(Status::deadline_exceeded(format!(
                "{description} timed out"
            )))
        })?
}

/// Wraps a future with a timeout and adds a debug span with the description.
///
/// # Arguments
///
/// * `duration`: The maximum `Duration` to wait for the future to complete.
/// * `description`: A string slice describing the operation, used in the timeout error message.
/// * `future`: The `Future` to execute. The future should return a `Result<T, BridgeError>`.
///
/// # Returns
///
/// Returns `Ok(Ok(T))` if the future completes successfully within the time limit, returns `Ok(Err(e))`
/// if the future returns an error, returns `Err(Elapsed)` if the request times out.
pub async fn timed_request_base<F, T>(
    duration: Duration,
    description: &str,
    future: F,
) -> Result<Result<T, BridgeError>, Elapsed>
where
    F: Future<Output = Result<T, BridgeError>>,
{
    timeout(duration, future)
        .instrument(debug_span!("timed_request", description = description))
        .await
}

/// Runs CPU-heavy `work` on the blocking pool, with at most one such task per CPU at a time.
///
/// Unbounded CPU work on the blocking pool takes CPU time from the async runtime, so database
/// and gRPC I/O stall under load.
pub(crate) async fn spawn_cpu_bound<T, W>(work: W) -> Result<T, BridgeError>
where
    W: FnOnce() -> Result<T, BridgeError> + Send + 'static,
    T: Send + 'static,
{
    static CPU_PERMITS: LazyLock<Semaphore> = LazyLock::new(|| {
        Semaphore::new(std::thread::available_parallelism().map_or(1, NonZeroUsize::get))
    });
    let permit = CPU_PERMITS
        .acquire()
        .await
        .wrap_err("CPU permit semaphore is closed")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .wrap_err("Failed to join a CPU-bound task")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use tempfile::NamedTempFile;
    use tracing::level_filters::LevelFilter;

    #[test]
    #[ignore = "This test changes environment variables so it should not be run in CI since it might affect other tests."]
    fn test_ci_logging_setup() {
        let temp_file = NamedTempFile::new().expect("Failed to create temp file");
        let temp_path = temp_file.path().to_string_lossy().to_string();

        std::env::set_var("CI", "true");
        std::env::set_var("INFO_LOG_FILE", &temp_path);

        let result = initialize_logger(Some(LevelFilter::DEBUG));
        assert!(result.is_ok(), "Logger initialization should succeed");

        tracing::error!("Test error message");
        tracing::warn!("Test warn message");
        tracing::info!("Test info message");
        tracing::debug!(target: "ci", "Test CI debug message");
        tracing::debug!("Test debug message");

        // Re-initializing (as parallel tests and retries do) must not truncate INFO_LOG_FILE.
        let second_result = initialize_logger(Some(LevelFilter::DEBUG));
        assert!(
            second_result.is_ok(),
            "Repeated logger initialization should succeed"
        );
        tracing::info!("Test info message after re-init");

        std::thread::sleep(std::time::Duration::from_millis(100));

        let mut file_contents = String::new();
        let mut file = fs::File::open(&temp_path).expect("Failed to open log file");
        file.read_to_string(&mut file_contents)
            .expect("Failed to read log file");

        assert!(
            !file_contents.contains('\0'),
            "Log file should not contain NUL holes from truncation"
        );
        assert!(
            file_contents.contains("Test error message"),
            "Error message should be in file"
        );
        assert!(
            file_contents.contains("Test warn message"),
            "Warn message should be in file"
        );
        assert!(
            file_contents.contains("Test info message"),
            "Info message should be in file"
        );
        assert!(
            file_contents.contains("Test info message after re-init"),
            "Info message after repeated init should be in file"
        );

        assert!(
            file_contents.contains("Test CI debug message"),
            "Debug message for CI should be in file"
        );

        assert!(
            !file_contents.contains("Test debug message"),
            "Debug message should not be in file"
        );

        std::env::remove_var("CI");
        std::env::remove_var("INFO_LOG_FILE");
    }
}
