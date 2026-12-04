//! Exclusive use of a database by one process.

use clementine_errors::BridgeError;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, PgConnection};
use std::time::Duration;

/// Advisory lock key held by the process that uses a database (`"clemlock"` in ASCII).
const PROCESS_LOCK_KEY: i64 = 0x_636c_656d_6c6f_636b;

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// Lets PostgreSQL end the session of an unreachable lock holder, and so release its lock, in about
/// 25 seconds instead of after the operating system default of hours.
const KEEPALIVE_OPTIONS: [(&str, &str); 3] = [
    ("tcp_keepalives_idle", "10"),
    ("tcp_keepalives_interval", "5"),
    ("tcp_keepalives_count", "3"),
];

/// Takes the process lock of the database that `options` points to, and holds it on a dedicated
/// connection until the process exits. Call it once per process, before any other database access.
///
/// If the lock connection breaks, a background task takes the lock again on a new connection. If
/// another process took the lock in the meantime, the task exits the process. Until then, for a
/// few seconds, both processes can use the database. This is accepted: the lock is meant to catch
/// deployments that run more than one process on a database, not to block every overlapping write.
///
/// # Errors
///
/// Returns an error if the database is unreachable or another process holds the lock.
pub async fn hold_process_lock(
    options: &PgConnectOptions,
    process_name: &str,
) -> Result<(), BridgeError> {
    // Unique per process, so that the process can tell its own broken lock session from another
    // process. It leads the application name because PostgreSQL truncates long names.
    let token = bitcoin::secp256k1::rand::random::<u32>();
    let options = options
        .clone()
        .application_name(&format!("{token} {process_name}"))
        .options(KEEPALIVE_OPTIONS);

    // A pool connection, unlike a plain connection, retries for 30 seconds while PostgreSQL starts.
    let mut conn = PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy_with(options.clone())
        .acquire()
        .await?
        .detach();
    if !try_lock(&mut conn).await? {
        return Err(in_use_error(&options));
    }

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CHECK_INTERVAL).await;
            if let Ok(Ok(())) = tokio::time::timeout(CHECK_TIMEOUT, conn.ping()).await {
                continue;
            }

            tracing::warn!("Lost the connection that holds the database lock, taking it again");
            drop(conn);
            conn = loop {
                match tokio::time::timeout(CHECK_TIMEOUT, retake(&options, token)).await {
                    Ok(Ok(Retake::Taken(conn))) => break conn,
                    Ok(Ok(Retake::Wait)) => {}
                    Ok(Ok(Retake::InUse)) => {
                        tracing::error!("{}", in_use_error(&options));
                        std::process::exit(1);
                    }
                    Ok(Err(e)) => tracing::warn!("Failed to take the database lock again: {e}"),
                    Err(_) => tracing::warn!("Timed out taking the database lock again"),
                }
                tokio::time::sleep(CHECK_INTERVAL).await;
            };
            tracing::info!("Took the database lock again");
        }
    });
    Ok(())
}

async fn try_lock(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(PROCESS_LOCK_KEY)
        .fetch_one(conn)
        .await
}

/// Outcome of one attempt to take the lock again.
enum Retake {
    Taken(PgConnection),
    /// A session of this process, such as the broken lock session, still exists and may hold the
    /// lock. Try again after it ends.
    Wait,
    /// Another process holds the lock.
    InUse,
}

/// Tries once to take the lock again on a new connection. `token` identifies the sessions of this
/// process.
async fn retake(options: &PgConnectOptions, token: u32) -> Result<Retake, sqlx::Error> {
    let mut conn = options.connect().await?;
    // Must run before `try_lock`: a session leaves `pg_stat_activity` only after releasing its
    // locks, so a broken session that is gone here cannot hold the lock below.
    let own_session_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                        WHERE datname = current_database() AND application_name LIKE $1
                          AND pid <> pg_backend_pid())",
    )
    .bind(format!("{token} %"))
    .fetch_one(&mut conn)
    .await?;
    if try_lock(&mut conn).await? {
        return Ok(Retake::Taken(conn));
    }
    Ok(if own_session_exists {
        Retake::Wait
    } else {
        Retake::InUse
    })
}

fn in_use_error(options: &PgConnectOptions) -> BridgeError {
    BridgeError::ConfigError(format!(
        "Database `{}` is already in use by another process. Only one process can use a \
         database; stop the other process or use a separate database. `application_name` in \
         `pg_stat_activity` shows the other process.",
        options.get_database().unwrap_or_default()
    ))
}

#[cfg(test)]
mod tests {
    use super::{hold_process_lock, retake, Retake, CHECK_INTERVAL};
    use crate::db::connect_options;
    use crate::test_utils::create_test_environment;
    use sqlx::ConnectOptions;

    #[tokio::test]
    async fn second_process_cannot_take_the_lock() {
        let (config, _db, _) = create_test_environment(true, false).await;
        let options = connect_options(&config.postgres);

        hold_process_lock(&options, "first process").await.unwrap();
        let error = hold_process_lock(&options, "second process")
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("already in use by another process"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn lock_is_taken_again_after_its_connection_breaks() {
        let (config, db, _) = create_test_environment(true, false).await;
        let options = connect_options(&config.postgres);

        hold_process_lock(&options, "first process").await.unwrap();
        let terminated = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE datname = current_database() AND application_name LIKE '% first process'",
        )
        .execute(db.expect("test database").pool())
        .await
        .unwrap();
        assert_eq!(terminated.rows_affected(), 1);

        tokio::time::sleep(CHECK_INTERVAL * 3).await;
        hold_process_lock(&options, "second process")
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn retake_tells_its_own_session_from_another_process() {
        const TOKEN: u32 = 42;
        let (config, _db, _) = create_test_environment(true, false).await;
        let options = connect_options(&config.postgres);

        // Another process holds the lock and no session of this process exists.
        hold_process_lock(&options, "other process").await.unwrap();
        assert!(matches!(
            retake(&options, TOKEN).await.unwrap(),
            Retake::InUse
        ));

        // A session of this process still exists, like a broken lock session that has not ended.
        let _own_session = options
            .clone()
            .application_name(&format!("{TOKEN} old session"))
            .connect()
            .await
            .unwrap();
        assert!(matches!(
            retake(&options, TOKEN).await.unwrap(),
            Retake::Wait
        ));
    }
}
