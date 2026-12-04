//! # Database Operations
//!
//! Database crate provides functions that adds/reads values from PostgreSQL
//! database.
//!
//! **Warning:** This crate won't configure PostgreSQL itself and excepts admin
//! privileges to create/drop databases.

use std::borrow::Cow;
use std::sync::LazyLock;

use crate::config::BridgeConfig;
use clementine_errors::BridgeError;
use clementine_tx_sender::db::{connect_options, process_lock::hold_process_lock};
use eyre::Context;
use sqlx::migrate::Migrator;
use sqlx::{Pool, Postgres};

/// The migration history an embedded deployment applies: the tx-sender's migrations plus core's,
/// merged into one list.
///
/// They have to be merged rather than run one after the other, because a migrator fails on a
/// database that already holds versions it doesn't know about, so whichever ran second would
/// reject the first one's work.
///
/// `run` applies the list in order, so it's sorted by version to apply the two folders'
/// migrations in the order they were written. `..Migrator::DEFAULT` keeps the rest of sqlx's
/// behaviour: it locks the database, won't start if a previous run left a migration half-applied,
/// and checksums everything already applied.
fn embedded_migrator() -> &'static Migrator {
    static COMPOSED: LazyLock<Migrator> = LazyLock::new(|| {
        static CORE: Migrator = sqlx::migrate!("src/database/migrations");

        let mut migrations = clementine_tx_sender::db::MIGRATOR
            .iter()
            .chain(CORE.iter())
            .cloned()
            .collect::<Vec<_>>();
        migrations.sort_by_key(|migration| migration.version);

        Migrator {
            migrations: Cow::Owned(migrations),
            ..Migrator::DEFAULT
        }
    });

    &COMPOSED
}

#[cfg(test)]
mod migration_tests;

mod citrea_checkpoint;
mod finalized_block_fetcher;
mod node_identity;
mod operator;
#[cfg(test)]
mod test;
pub(crate) mod wrapper;

pub use finalized_block_fetcher::FinalizedBlockProgress;
pub use wrapper::TxidTextDB;

/// Assuming total of 100 max connections as default, the signer and operator
/// can share 50 each.
pub const MAX_CONNECTIONS_FOR_POOL: u32 = 50;

/// PostgreSQL database connection details.
#[derive(Clone, Debug)]
pub struct Database {
    pub(crate) connection: Pool<Postgres>,
}

/// Database transaction for Postgres.
pub type DatabaseTransaction<'a> = &'a mut sqlx::Transaction<'static, Postgres>;

/// Executes a query with a transaction if it is provided.
///
/// # Parameters
///
/// - `$conn`: Database connection.
/// - `$tx`: Optional database transaction
/// - `$query`: Query to execute.
/// - `$method`: Method to execute on the query.
#[macro_export]
macro_rules! execute_query_with_tx {
    ($conn:expr, $tx:expr, $query:expr, $method:ident) => {
        match $tx {
            Some(tx) => $query.$method(&mut **tx).await,
            None => $query.$method(&$conn).await,
        }
    };
}

impl Database {
    /// Establishes a new connection to a PostgreSQL database with given
    /// configuration.
    ///
    /// # Errors
    ///
    /// Returns a [`BridgeError`] if database is not accessible.
    pub async fn new(config: &BridgeConfig) -> Result<Self, BridgeError> {
        let opts = sqlx::postgres::PgPoolOptions::new()
            .acquire_slow_level(log::LevelFilter::Debug)
            .max_connections(MAX_CONNECTIONS_FOR_POOL);

        let connection = opts
            .connect_with(connect_options(&config.postgres))
            .await
            .map_err(BridgeError::DatabaseError)?;

        Ok(Self { connection })
    }

    /// Holds the process lock of the configured database until the process exits. See
    /// [`hold_process_lock`].
    pub async fn hold_process_lock(
        config: &BridgeConfig,
        process_name: &str,
    ) -> Result<(), BridgeError> {
        hold_process_lock(&connect_options(&config.postgres), process_name).await
    }

    /// Closes database connection.
    pub async fn close(&self) {
        self.connection.close().await;
    }

    pub fn get_pool(&self) -> Pool<Postgres> {
        self.connection.clone()
    }

    /// Runs the schema script on a database for the given configuration.
    ///
    /// Applies the composed history from [`embedded_migrator`], so an embedded transaction sender
    /// must not run its own history against this database afterwards.
    ///
    /// # Errors
    ///
    /// Will return [`BridgeError`] if there was a problem with database
    /// connection.
    pub async fn run_schema_script(config: &BridgeConfig) -> Result<(), BridgeError> {
        let database = Database::new(config).await?;

        embedded_migrator()
            .run(&database.connection)
            .await
            .wrap_err("Failed to run migrations")?;

        database.close().await;
        Ok(())
    }

    /// Starts a database transaction.
    ///
    /// Return value can be used for committing changes. If not committed,
    /// database will rollback every operation done after that call.
    pub async fn begin_transaction(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, BridgeError> {
        Ok(self.connection.begin().await?)
    }
}

#[cfg(test)]
mod tests {
    use crate::test::common::*;
    use crate::{config::BridgeConfig, database::Database};

    #[tokio::test]
    async fn valid_database_connection() {
        let config = create_test_config_with_thread_name().await;

        Database::new(&config).await.unwrap();
    }

    #[tokio::test]
    #[should_panic]
    async fn invalid_database_connection() {
        let mut config = BridgeConfig::default_regtest_config();
        config.postgres.host = "nonexistinghost".to_string();
        config.postgres.dbname = "nonexistingpassword".to_string();
        config.postgres.user = "nonexistinguser".to_string().into();
        config.postgres.password = "nonexistingpassword".to_string().into();
        config.postgres.port = 123;

        Database::new(&config).await.unwrap();
    }
}
