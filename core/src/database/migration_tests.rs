//! Tests for the composed embedded migration history.

use super::{embedded_migrator, Database};
use crate::test::common::create_test_config_with_thread_name;
use clementine_tx_sender::db::TxSenderDb;
use secrecy::ExposeSecret;
use sqlx::migrate::Migrator;
use sqlx::{Pool, Postgres};

/// Public objects of a database, excluding sqlx's bookkeeping table.
///
/// For a standalone sender database this is the owner set: embedded may have extra core objects,
/// but these names must exist there with the same definition, regardless of how they are named.
#[derive(Debug, PartialEq)]
struct PublicObjects {
    tables: Vec<String>,
    enums: Vec<String>,
    sequences: Vec<String>,
}

async fn public_objects(pool: &Pool<Postgres>) -> PublicObjects {
    let tables = sqlx::query_scalar::<_, String>(
        "SELECT tablename FROM pg_tables
         WHERE schemaname = 'public' AND tablename <> '_sqlx_migrations'
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("failed to list tables");

    let enums = sqlx::query_scalar::<_, String>(
        "SELECT t.typname
         FROM pg_type t
         JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'public' AND t.typtype = 'e'
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("failed to list enums");

    let sequences = sqlx::query_scalar::<_, String>(
        "SELECT sequencename FROM pg_sequences
         WHERE schemaname = 'public'
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .expect("failed to list sequences");

    assert!(
        !tables.is_empty(),
        "database has no user tables, the query is not measuring anything"
    );
    PublicObjects {
        tables,
        enums,
        sequences,
    }
}

/// Columns, constraints, indexes, sequences and enums of `objects`, ordered so the result does
/// not depend on the order the DDL happened to declare things in.
async fn schema_of(pool: &Pool<Postgres>, objects: &PublicObjects) -> Vec<String> {
    let mut schema = sqlx::query_scalar::<_, String>(
        "SELECT 'column:' || table_name || '.' || column_name || '|' || data_type || '|' || udt_name
                || '|' || is_nullable || '|' || coalesce(column_default, '-')
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = ANY($1)
         ORDER BY 1",
    )
    .bind(&objects.tables)
    .fetch_all(pool)
    .await
    .expect("failed to read columns");

    schema.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT 'constraint:' || t.relname || '|' || c.contype::text
                    || '|' || pg_get_constraintdef(c.oid)
             FROM pg_constraint c
             JOIN pg_class t ON t.oid = c.conrelid
             JOIN pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = 'public' AND t.relname = ANY($1)
             ORDER BY 1",
        )
        .bind(&objects.tables)
        .fetch_all(pool)
        .await
        .expect("failed to read constraints"),
    );

    schema.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT 'index:' || indexname || '|' || indexdef
             FROM pg_indexes
             WHERE schemaname = 'public' AND tablename = ANY($1)
             ORDER BY 1",
        )
        .bind(&objects.tables)
        .fetch_all(pool)
        .await
        .expect("failed to read indexes"),
    );

    schema.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT 'sequence:' || sequencename || '|' || start_value || '|' || min_value
                    || '|' || max_value || '|' || increment_by || '|' || cycle
             FROM pg_sequences
             WHERE schemaname = 'public' AND sequencename = ANY($1)
             ORDER BY 1",
        )
        .bind(&objects.sequences)
        .fetch_all(pool)
        .await
        .expect("failed to read sequences"),
    );

    schema.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT 'enum:' || t.typname || '|' || string_agg(e.enumlabel, ',' ORDER BY e.enumsortorder)
             FROM pg_type t
             JOIN pg_enum e ON e.enumtypid = t.oid
             JOIN pg_namespace n ON n.oid = t.typnamespace
             WHERE n.nspname = 'public' AND t.typname = ANY($1)
             GROUP BY t.typname
             ORDER BY 1",
        )
        .bind(&objects.enums)
        .fetch_all(pool)
        .await
        .expect("failed to read enums"),
    );

    schema
}

/// Two migrations numbered the same is the mistake one shared sequence invites: the folders are
/// separate, so two branches each adding a migration can both pick the next version and merge with
/// no conflict. `run` would then apply one and reject the other on its checksum, at startup on a
/// real deployment.
#[test]
fn composed_history_has_distinct_versions_from_both_folders() {
    let versions: Vec<i64> = embedded_migrator().iter().map(|m| m.version).collect();

    assert!(
        versions.windows(2).all(|pair| pair[0] < pair[1]),
        "composed history must have distinct versions: {versions:?}"
    );

    for migration in clementine_tx_sender::db::MIGRATOR.iter() {
        assert!(
            versions.contains(&migration.version),
            "merging lost tx-sender migration {}: {versions:?}",
            migration.version
        );
    }
}

/// The composed history must produce the same objects as the sender's own history does in a
/// standalone database, must be safe to re-run, and must refuse a history that does not describe
/// the database it is pointed at. Extra objects on embedded are core's.
#[tokio::test]
async fn embedded_and_standalone_agree_on_sender_schema() {
    let config = create_test_config_with_thread_name().await;
    let embedded = Database::new(&config).await.expect("connect embedded");

    // Restarting an already migrated deployment applies nothing and must not fail.
    Database::run_schema_script(&config)
        .await
        .expect("re-running the composed history is idempotent");

    let mut standalone_config = config.clone();
    standalone_config.postgres.dbname = format!("{}_standalone", config.postgres.dbname);
    create_database(&standalone_config).await;
    let standalone = Database::new(&standalone_config)
        .await
        .expect("connect standalone");
    TxSenderDb::from_pool(standalone.get_pool())
        .run_migrations()
        .await
        .expect("standalone sender initializes its own database");

    let owners = public_objects(&standalone.get_pool()).await;
    assert_eq!(
        schema_of(&embedded.get_pool(), &owners).await,
        schema_of(&standalone.get_pool(), &owners).await,
        "embedded and standalone deployments disagree on the objects the sender created"
    );

    // Fail closed: the standalone history does not describe a composed database, and applying it
    // there would silently diverge the two. This is what stops an embedded sender from running it.
    let error = clementine_tx_sender::db::MIGRATOR
        .run(&embedded.get_pool())
        .await
        .expect_err("standalone history must be rejected on a composed database");
    assert!(
        matches!(error, sqlx::migrate::MigrateError::VersionMissing(_)),
        "expected the unknown core versions to be reported, got {error:?}"
    );

    embedded.close().await;
    standalone.close().await;
}

/// v2 must start on a Clementine v0.7 database without a manual reset: the applied v0.7 migration
/// is accepted, the v0.7 objects are dropped and the database gets the same schema as a fresh one.
#[tokio::test]
async fn v0_7_database_is_replaced_by_v2_schema() {
    let config = create_test_config_with_thread_name().await;
    let fresh = Database::new(&config).await.expect("connect fresh");

    let mut v0_7_config = config.clone();
    v0_7_config.postgres.dbname = format!("{}_v0_7", config.postgres.dbname);
    create_database(&v0_7_config).await;
    let v0_7 = Database::new(&v0_7_config).await.expect("connect v0.7");

    // v0.7 created its schema outside the migrator, some of it under names v2 also uses, and
    // recorded `0001_clementine_v0.7` and `0002_unique_fee_payer_outpoint`.
    let migration = |version| {
        embedded_migrator()
            .iter()
            .find(|migration| migration.version == version)
            .expect("migration exists")
            .clone()
    };
    sqlx::raw_sql(migration(0).sql)
        .execute(&v0_7.get_pool())
        .await
        .expect("create v0.7 tables");
    sqlx::raw_sql(
        "CREATE TYPE fee_paying_type AS ENUM ('cpfp', 'rbf', 'nofunding');
         CREATE TABLE deposits (deposit_id SERIAL PRIMARY KEY, deposit_params BYTEA);
         CREATE SCHEMA pgmq;
         CREATE TABLE pgmq.meta (queue_name VARCHAR UNIQUE NOT NULL);",
    )
    .execute(&v0_7.get_pool())
    .await
    .expect("create v0.7 objects");
    Migrator::with_migrations(vec![migration(1), migration(2)])
        .run(&v0_7.get_pool())
        .await
        .expect("apply v0.7 migrations");

    Database::run_schema_script(&v0_7_config)
        .await
        .expect("v2 starts on a v0.7 database");

    let objects = public_objects(&fresh.get_pool()).await;
    assert_eq!(public_objects(&v0_7.get_pool()).await, objects);
    assert_eq!(
        schema_of(&v0_7.get_pool(), &objects).await,
        schema_of(&fresh.get_pool(), &objects).await,
        "a reset v0.7 database and a fresh one disagree on the schema"
    );
    let pgmq_exists: bool = sqlx::query_scalar("SELECT to_regnamespace('pgmq') IS NOT NULL")
        .fetch_one(&v0_7.get_pool())
        .await
        .expect("check pgmq schema");
    assert!(!pgmq_exists, "v0.7's pgmq schema survived");

    fresh.close().await;
    v0_7.close().await;
}

async fn create_database(config: &crate::config::BridgeConfig) {
    let mut maintenance = config.clone();
    maintenance.postgres.dbname = "postgres".to_string();
    let db = Database::new(&maintenance).await.expect("connect postgres");
    let conn = db.get_pool();

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {}",
        config.postgres.dbname
    )))
    .execute(&conn)
    .await
    .expect("drop database");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {} WITH OWNER {}",
        config.postgres.dbname,
        config.postgres.user.expose_secret()
    )))
    .execute(&conn)
    .await
    .expect("create database");

    conn.close().await;
}
