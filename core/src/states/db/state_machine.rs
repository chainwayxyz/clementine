//! # State Machine Related Database Operations
//!
//! This module includes database functions for persisting and loading state machines.

use crate::database::{Database, DatabaseTransaction};
use crate::execute_query_with_tx;
use clementine_errors::BridgeError;

/// A machine snapshot together with the point in the chain it is current as of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMachineRecord {
    pub machine_type: String,
    pub machine_key: String,
    pub state_json: String,
    /// Highest finalized height whose events are all applied. Progress only; the
    /// next pass still resolves watched outpoints through the current finalized
    /// height rather than scanning from `scanned_through + 1`.
    pub scanned_through: u32,
    /// Whether the machine watches nothing and will never produce another event.
    pub is_idle: bool,
}

impl Database {
    /// Saves a machine snapshot and the chain position it is current as of.
    ///
    /// # Errors
    ///
    /// Returns a `BridgeError` if the database operation fails
    pub async fn save_state_machine(
        &self,
        tx: DatabaseTransaction<'_>,
        machine: &StateMachineRecord,
    ) -> Result<(), BridgeError> {
        sqlx::query(
            "INSERT INTO state_machines (
                machine_type,
                machine_key,
                state_json,
                scanned_through,
                is_idle,
                created_at,
                updated_at
            ) VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
            ON CONFLICT (machine_type, machine_key)
            DO UPDATE SET
                state_json = EXCLUDED.state_json,
                scanned_through = EXCLUDED.scanned_through,
                is_idle = EXCLUDED.is_idle,
                updated_at = NOW()",
        )
        .bind(&machine.machine_type)
        .bind(&machine.machine_key)
        .bind(&machine.state_json)
        .bind(i32::try_from(machine.scanned_through).map_err(|_| BridgeError::IntConversionError)?)
        .bind(machine.is_idle)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Advances the stored chain position of a machine whose snapshot did not change.
    ///
    /// Most scans produce no event for most machines, so this leaves the snapshot alone and
    /// writes only how far the machine has scanned.
    ///
    /// # Errors
    ///
    /// Returns a `BridgeError` if the database operation fails
    pub async fn advance_state_machine_progress(
        &self,
        tx: DatabaseTransaction<'_>,
        machine_type: &str,
        machine_key: &str,
        scanned_through: u32,
    ) -> Result<(), BridgeError> {
        sqlx::query(
            "UPDATE state_machines
            SET scanned_through = $1, updated_at = NOW()
            WHERE machine_type = $2 AND machine_key = $3",
        )
        .bind(i32::try_from(scanned_through).map_err(|_| BridgeError::IntConversionError)?)
        .bind(machine_type)
        .bind(machine_key)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Loads every stored machine of one type.
    ///
    /// # Errors
    ///
    /// Returns a `BridgeError` if the database operation fails
    pub async fn load_state_machines(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        machine_type: &str,
    ) -> Result<Vec<StateMachineRecord>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT
                state_json,
                machine_key,
                scanned_through,
                is_idle
            FROM state_machines
            WHERE machine_type = $1",
        )
        .bind(machine_type);

        let rows: Vec<(String, String, i32, bool)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?;

        rows.into_iter()
            .map(|(state_json, machine_key, scanned_through, is_idle)| {
                Ok(StateMachineRecord {
                    machine_type: machine_type.to_string(),
                    machine_key,
                    state_json,
                    scanned_through: u32::try_from(scanned_through)
                        .map_err(|_| BridgeError::IntConversionError)?,
                    is_idle,
                })
            })
            .collect()
    }

    /// Returns the height of the machine that is furthest behind, or `None` when there is no
    /// machine that can still do work.
    ///
    /// A single lagging machine means heights after that have not been fully applied. Idle
    /// machines are left out because they stop where they finished and would otherwise report the
    /// node as behind forever.
    ///
    /// # Errors
    ///
    /// Returns a `BridgeError` if the database operation fails
    pub async fn min_state_machine_scanned_height(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Option<u32>, BridgeError> {
        let query = sqlx::query_as::<_, (Option<i32>,)>(
            "SELECT MIN(scanned_through) FROM state_machines WHERE NOT is_idle",
        );

        let (min_scanned_through,) = execute_query_with_tx!(self.connection, tx, query, fetch_one)?;

        Ok(min_scanned_through.map(|height| height.max(0) as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::common::*;

    async fn save(db: &Database, machine: &StateMachineRecord) {
        let mut dbtx = db.begin_transaction().await.unwrap();
        db.save_state_machine(&mut dbtx, machine).await.unwrap();
        dbtx.commit().await.unwrap();
    }

    fn record(
        machine_type: &str,
        machine_key: &str,
        state_json: &str,
        scanned_through: u32,
    ) -> StateMachineRecord {
        StateMachineRecord {
            machine_type: machine_type.to_string(),
            machine_key: machine_key.to_string(),
            state_json: state_json.to_string(),
            scanned_through,
            is_idle: false,
        }
    }

    #[tokio::test]
    async fn test_save_and_load_state_machines() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let round = record("round", "round:operator_1", "round_state_1", 123);
        let challenge = record("garbled_challenge", "1:pair", "challenge_state_1", 123);
        save(&db, &round).await;
        save(&db, &challenge).await;

        let loaded_round = db.load_state_machines(None, "round").await.unwrap();
        assert_eq!(loaded_round, vec![round]);

        let loaded_challenge = db
            .load_state_machines(None, "garbled_challenge")
            .await
            .unwrap();
        assert_eq!(loaded_challenge, vec![challenge]);

        let updated = record("garbled_challenge", "1:pair", "challenge_state_2", 456);
        save(&db, &updated).await;

        assert_eq!(
            db.load_state_machines(None, "garbled_challenge")
                .await
                .unwrap(),
            vec![updated],
            "saving the same machine again must replace its snapshot"
        );
    }

    /// A skipped scan moves the machine's chain position without rewriting its snapshot, and the
    /// reported height is the one of the machine that is furthest behind.
    #[tokio::test]
    async fn advancing_progress_leaves_the_snapshot_and_the_other_machines_alone() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        assert_eq!(
            db.min_state_machine_scanned_height(None).await.unwrap(),
            None
        );

        let advancing = record("round", "round:operator_1", "round_state", 10);
        let untouched = record("round", "round:operator_2", "other_round_state", 10);
        save(&db, &advancing).await;
        save(&db, &untouched).await;

        let mut dbtx = db.begin_transaction().await.unwrap();
        db.advance_state_machine_progress(
            &mut dbtx,
            &advancing.machine_type,
            &advancing.machine_key,
            60,
        )
        .await
        .unwrap();
        dbtx.commit().await.unwrap();

        let mut loaded = db.load_state_machines(None, "round").await.unwrap();
        loaded.sort_by(|left, right| left.machine_key.cmp(&right.machine_key));
        assert_eq!(loaded[0].scanned_through, 60);
        assert_eq!(
            loaded[0].state_json, "round_state",
            "snapshot must not be rewritten"
        );
        assert_eq!(loaded[1].scanned_through, 10);

        assert_eq!(
            db.min_state_machine_scanned_height(None).await.unwrap(),
            Some(10)
        );
    }
}
