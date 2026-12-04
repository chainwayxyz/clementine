//! # Aggregator Related Database Operations
//!
//! This module includes database functions which are mainly used by an aggregator.

use crate::constants::DEPOSIT_RETRY_DELAY;
use crate::database::{
    wrapper::{TxidDB, XOnlyPublicKeyDB},
    Database, DatabaseTransaction,
};
use crate::execute_query_with_tx;
use bitcoin::{Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use eyre::{self, Context};
use sqlx::QueryBuilder;
use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
    time::{Duration, Instant},
};

/// A persisted deposit accepted by the aggregator but not yet fully submitted.
#[derive(Clone, Debug)]
pub(crate) struct AggregatorDepositJob {
    pub deposit_id: u32,
    pub move_txid: Txid,
}

/// A completed deposit requiring backfill for an active operator.
#[derive(Debug)]
pub(crate) struct AggregatorDepositBackfillJob {
    pub job: AggregatorDepositJob,
    pub ready_at: Instant,
}

/// A signer operation whose latest failure is exposed by deposit tracking.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum DepositSignerOperation {
    Availability,
    SignReimburse,
    SaveReimburseBundle,
    FinalizeMoveTx,
}

impl DepositSignerOperation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Availability => "availability",
            Self::SignReimburse => "sign_reimburse",
            Self::SaveReimburseBundle => "save_reimburse_bundle",
            Self::FinalizeMoveTx => "finalize_move_tx",
        }
    }

    fn from_str(value: &str) -> Result<Self, BridgeError> {
        match value {
            "availability" => Ok(Self::Availability),
            "sign_reimburse" => Ok(Self::SignReimburse),
            "save_reimburse_bundle" => Ok(Self::SaveReimburseBundle),
            "finalize_move_tx" => Ok(Self::FinalizeMoveTx),
            _ => Err(eyre::eyre!("invalid stored deposit signer operation {value}").into()),
        }
    }
}

/// The last failed attempt for one signer and one deposit-signing operation.
#[derive(Clone, Debug)]
pub(crate) struct AggregatorDepositSignerError {
    pub operator_xonly_pk: Option<XOnlyPublicKey>,
    pub signer_xonly_pk: XOnlyPublicKey,
    pub operation: DepositSignerOperation,
    pub error: String,
}

impl Database {
    /// Queues an accepted deposit for asynchronous signing. Completed jobs remain complete.
    pub(crate) async fn enqueue_aggregator_deposit_job(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_id: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO aggregator_deposit_jobs (deposit_id)
             VALUES ($1)
             ON CONFLICT (deposit_id) DO UPDATE
             SET next_attempt_at = now(),
                 last_error = NULL,
                 updated_at = now()
             WHERE aggregator_deposit_jobs.completed_at IS NULL;",
        )
        .bind(i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?);

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Returns up to `limit` due deposit jobs, oldest first, except the `in_progress` deposits.
    pub(crate) async fn get_due_aggregator_deposit_jobs(
        &self,
        limit: usize,
        in_progress: &[u32],
    ) -> Result<Vec<AggregatorDepositJob>, BridgeError> {
        let in_progress = in_progress
            .iter()
            .map(|&deposit_id| i32::try_from(deposit_id))
            .collect::<Result<Vec<_>, _>>()
            .wrap_err("deposit id exceeds i32")?;
        let rows = sqlx::query_as::<_, (i32, TxidDB)>(
            "SELECT d.deposit_id, d.move_to_vault_txid
             FROM aggregator_deposit_jobs j
             JOIN deposits d ON d.deposit_id = j.deposit_id
             WHERE j.completed_at IS NULL
               AND j.next_attempt_at <= now()
               AND j.deposit_id <> ALL($2)
             ORDER BY j.next_attempt_at, j.deposit_id
             LIMIT $1;",
        )
        .bind(i64::try_from(limit).wrap_err("deposit job limit exceeds i64")?)
        .bind(&in_progress)
        .fetch_all(&self.connection)
        .await?;

        rows.into_iter()
            .map(|(deposit_id, move_txid)| {
                Ok(AggregatorDepositJob {
                    deposit_id: u32::try_from(deposit_id)
                        .wrap_err("failed to convert deposit id to u32")?,
                    move_txid: move_txid.0,
                })
            })
            .collect()
    }

    /// Finds completed deposits requiring backfill for any active operator.
    pub(crate) async fn get_completed_deposit_jobs_requiring_operator_backfill(
        &self,
        operators: &[XOnlyPublicKey],
        signers: &[XOnlyPublicKey],
    ) -> Result<Vec<AggregatorDepositBackfillJob>, BridgeError> {
        if operators.is_empty() || signers.is_empty() {
            return Ok(Vec::new());
        }
        let operator_keys = operators
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let signer_keys = signers.iter().map(ToString::to_string).collect::<Vec<_>>();
        let signer_count = i64::try_from(signers.len()).wrap_err("too many signers")?;
        let results = sqlx::query_as::<_, (i32, TxidDB, i64)>(
            "SELECT d.deposit_id,
                    d.move_to_vault_txid,
                    GREATEST(
                        CEIL(EXTRACT(EPOCH FROM (j.next_attempt_at - now())) * 1000),
                        0
                    )::bigint
             FROM aggregator_deposit_jobs j
             JOIN deposits d ON d.deposit_id = j.deposit_id
             WHERE j.completed_at IS NOT NULL
               AND EXISTS (
                   SELECT 1
                   FROM unnest($1::text[]) AS o(operator_xonly_pk)
                   WHERE NOT EXISTS (
                       SELECT 1 FROM deposit_signatures s
                       WHERE s.move_to_vault_txid = d.move_to_vault_txid
                         AND s.operator_xonly_pk = o.operator_xonly_pk
                   )
                   OR (
                       SELECT COUNT(DISTINCT s.signer_xonly_pk)
                       FROM aggregator_deposit_signer_saves s
                       WHERE s.move_to_vault_txid = d.move_to_vault_txid
                         AND s.operator_xonly_pk = o.operator_xonly_pk
                         AND s.signer_xonly_pk = ANY($2)
                   ) < $3
               )
               AND (
                   SELECT COUNT(DISTINCT s.signer_xonly_pk)
                   FROM aggregator_deposit_signer_sigs s
                   WHERE s.move_to_vault_txid = d.move_to_vault_txid
               ) = $3
               AND (
                   SELECT COUNT(DISTINCT s.signer_xonly_pk)
                   FROM aggregator_deposit_signer_sigs s
                   WHERE s.move_to_vault_txid = d.move_to_vault_txid
                     AND s.signer_xonly_pk = ANY($2)
               ) = $3
             ORDER BY j.next_attempt_at;",
        )
        .bind(&operator_keys)
        .bind(&signer_keys)
        .bind(signer_count)
        .fetch_all(&self.connection)
        .await?;

        results
            .into_iter()
            .map(|(deposit_id, move_txid, retry_after_ms)| {
                let retry_after = Duration::from_millis(
                    u64::try_from(retry_after_ms).wrap_err("negative deposit retry delay")?,
                );
                Ok(AggregatorDepositBackfillJob {
                    job: AggregatorDepositJob {
                        deposit_id: u32::try_from(deposit_id)
                            .wrap_err("failed to convert deposit id to u32")?,
                        move_txid: move_txid.0,
                    },
                    ready_at: Instant::now()
                        .checked_add(retry_after)
                        .ok_or_else(|| eyre::eyre!("deposit retry delay is too large"))?,
                })
            })
            .collect()
    }

    /// Marks a deposit job complete after its move transaction has been queued.
    pub(crate) async fn complete_aggregator_deposit_job(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_id: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE aggregator_deposit_jobs
             SET completed_at = now(),
                 last_error = NULL,
                 updated_at = now()
             WHERE deposit_id = $1;",
        )
        .bind(i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?);

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Records a failed job and delays its next retry to avoid a tight retry loop.
    pub(crate) async fn fail_aggregator_deposit_job(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_id: u32,
        error: &str,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE aggregator_deposit_jobs
             SET last_error = $2,
                 next_attempt_at = now() + $3,
                 updated_at = now()
             WHERE deposit_id = $1;",
        )
        .bind(i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?)
        .bind(error)
        .bind(DEPOSIT_RETRY_DELAY);

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Gets a job's completion state and its most recent deposit-wide error.
    pub(crate) async fn get_aggregator_deposit_job_status(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_id: u32,
    ) -> Result<Option<(bool, Option<String>)>, BridgeError> {
        let query = sqlx::query_as::<_, (bool, Option<String>)>(
            "SELECT completed_at IS NOT NULL, last_error
             FROM aggregator_deposit_jobs
             WHERE deposit_id = $1;",
        )
        .bind(i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?);

        Ok(execute_query_with_tx!(
            self.connection,
            tx,
            query,
            fetch_optional
        )?)
    }

    /// Records that one signer stored an operator's complete deposit signature bundle.
    pub(crate) async fn insert_aggregator_deposit_signer_save_if_not_exists(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
        signer_xonly_pk: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO aggregator_deposit_signer_saves
             (move_to_vault_txid, operator_xonly_pk, signer_xonly_pk)
             VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING;",
        )
        .bind(TxidDB(move_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(signer_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Returns the signers known to have stored one operator's signature bundle.
    pub(crate) async fn get_aggregator_deposit_signer_saves(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<HashSet<XOnlyPublicKey>, BridgeError> {
        let query = sqlx::query_as::<_, (XOnlyPublicKeyDB,)>(
            "SELECT signer_xonly_pk
             FROM aggregator_deposit_signer_saves
             WHERE move_to_vault_txid = $1 AND operator_xonly_pk = $2;",
        )
        .bind(TxidDB(move_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?
                .into_iter()
                .map(|(signer,)| signer.0)
                .collect(),
        )
    }

    /// Invalidates all bundle acknowledgements for a signer that reports missing local data.
    pub(crate) async fn delete_aggregator_deposit_signer_saves(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txid: Txid,
        signer_xonly_pk: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "DELETE FROM aggregator_deposit_signer_saves
             WHERE move_to_vault_txid = $1 AND signer_xonly_pk = $2;",
        )
        .bind(TxidDB(move_txid))
        .bind(XOnlyPublicKeyDB(signer_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Atomically replaces the current signer failures for one operation scope.
    pub(crate) async fn replace_aggregator_deposit_signer_errors(
        &self,
        deposit_id: u32,
        operator_xonly_pk: Option<XOnlyPublicKey>,
        operation: DepositSignerOperation,
        failures: &HashMap<XOnlyPublicKey, String>,
    ) -> Result<(), BridgeError> {
        let deposit_id = i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?;
        let operator_xonly_pk = operator_xonly_pk
            .map(|key| key.to_string())
            .unwrap_or_default();
        let mut tx = self.begin_transaction().await?;
        sqlx::query(
            "DELETE FROM aggregator_deposit_signer_errors
             WHERE deposit_id = $1 AND operator_xonly_pk = $2 AND operation = $3;",
        )
        .bind(deposit_id)
        .bind(&operator_xonly_pk)
        .bind(operation.as_str())
        .execute(&mut *tx)
        .await?;

        if !failures.is_empty() {
            let mut query = QueryBuilder::<sqlx::Postgres>::new(
                "INSERT INTO aggregator_deposit_signer_errors
                 (deposit_id, operator_xonly_pk, signer_xonly_pk, operation, error) ",
            );
            query.push_values(failures, |mut row, (signer, error)| {
                row.push_bind(deposit_id)
                    .push_bind(&operator_xonly_pk)
                    .push_bind(XOnlyPublicKeyDB(*signer))
                    .push_bind(operation.as_str())
                    .push_bind(error);
            });
            query.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Retrieves all stored signer-operation failures for a deposit.
    pub(crate) async fn get_aggregator_deposit_signer_errors(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_id: u32,
    ) -> Result<Vec<AggregatorDepositSignerError>, BridgeError> {
        let query = sqlx::query_as::<_, (String, XOnlyPublicKeyDB, String, String)>(
            "SELECT operator_xonly_pk, signer_xonly_pk, operation, error
             FROM aggregator_deposit_signer_errors
             WHERE deposit_id = $1;",
        )
        .bind(i32::try_from(deposit_id).wrap_err("deposit id exceeds i32")?);

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(|(operator_xonly_pk, signer_xonly_pk, operation, error)| {
                let operator_xonly_pk = if operator_xonly_pk.is_empty() {
                    None
                } else {
                    Some(
                        XOnlyPublicKey::from_str(&operator_xonly_pk)
                            .wrap_err("invalid stored aggregator deposit operator key")?,
                    )
                };
                Ok(AggregatorDepositSignerError {
                    operator_xonly_pk,
                    signer_xonly_pk: signer_xonly_pk.0,
                    operation: DepositSignerOperation::from_str(&operation)?,
                    error,
                })
            })
            .collect()
    }

    /// Sets a signed emergency stop transaction for a given move transaction ID
    pub async fn insert_signed_emergency_stop_tx_if_not_exists(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txid: &Txid,
        encrypted_emergency_stop_tx: &[u8],
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO emergency_stop_sigs (move_txid, emergency_stop_tx) VALUES ($1, $2)
             ON CONFLICT (move_txid) DO NOTHING;",
        )
        .bind(TxidDB(*move_txid))
        .bind(encrypted_emergency_stop_tx);

        execute_query_with_tx!(self.connection, tx, query, execute)?;

        Ok(())
    }

    /// Gets emergency stop transactions for a list of move transaction IDs
    pub async fn get_emergency_stop_txs(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txids: Vec<Txid>,
    ) -> Result<Vec<(Txid, Vec<u8>)>, BridgeError> {
        if move_txids.is_empty() {
            return Ok(Vec::new());
        }

        let mut query_builder = QueryBuilder::new(
            "SELECT move_txid, emergency_stop_tx FROM emergency_stop_sigs WHERE move_txid IN (",
        );

        let mut separated = query_builder.separated(", ");
        for txid in &move_txids {
            separated.push_bind(TxidDB(*txid));
        }
        query_builder.push(")");

        let query = query_builder.build_query_as::<(TxidDB, Vec<u8>)>();

        let results: Vec<(TxidDB, Vec<u8>)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?;

        Ok(results
            .into_iter()
            .map(|(txid, tx_data)| Ok((txid.0, tx_data)))
            .collect::<Result<_, eyre::Report>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ids::TransactionType;
    use crate::{protocol::TxHandlerBuilder, test::common::*};
    use bitcoin::{
        consensus::{self},
        hashes::Hash,
        Transaction, Txid,
    };
    fn create_test_transaction() -> Transaction {
        let tx_handler = TxHandlerBuilder::new(TransactionType::MoveToVault).finalize();
        tx_handler.transaction().clone()
    }

    #[tokio::test]
    async fn test_set_get_emergency_stop_tx() {
        let config = create_test_config_with_thread_name().await;
        let database = Database::new(&config).await.unwrap();

        let move_txid = Txid::from_byte_array([1u8; 32]);
        let emergency_stop_tx = create_test_transaction();
        database
            .insert_signed_emergency_stop_tx_if_not_exists(
                None,
                &move_txid,
                &consensus::serialize(&emergency_stop_tx),
            )
            .await
            .unwrap();

        let results = database
            .get_emergency_stop_txs(None, vec![move_txid])
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, move_txid);
        assert_eq!(results[0].1, consensus::serialize(&emergency_stop_tx));

        // Test getting non-existent tx
        let non_existent_txid = Txid::from_byte_array([2u8; 32]);
        let results = database
            .get_emergency_stop_txs(None, vec![non_existent_txid])
            .await
            .unwrap();
        assert!(results.is_empty());

        // Test getting multiple txs
        let move_txid2 = Txid::from_byte_array([3u8; 32]);
        let emergency_stop_tx2 = create_test_transaction();
        database
            .insert_signed_emergency_stop_tx_if_not_exists(
                None,
                &move_txid2,
                &consensus::serialize(&emergency_stop_tx2),
            )
            .await
            .unwrap();

        let results = database
            .get_emergency_stop_txs(None, vec![move_txid, move_txid2])
            .await
            .unwrap();

        assert_eq!(results.len(), 2);
        let mut results = results;
        results.sort_by_key(|a| a.0);
        assert_eq!(results[0].0, move_txid);
        assert_eq!(results[0].1, consensus::serialize(&emergency_stop_tx));
        assert_eq!(results[1].0, move_txid2);
        assert_eq!(results[1].1, consensus::serialize(&emergency_stop_tx2));

        // Test updating existing tx
        let updated_tx = create_test_transaction();
        database
            .insert_signed_emergency_stop_tx_if_not_exists(
                None,
                &move_txid,
                &consensus::serialize(&updated_tx),
            )
            .await
            .unwrap();

        let results = database
            .get_emergency_stop_txs(None, vec![move_txid])
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, move_txid);
        assert_eq!(results[0].1, consensus::serialize(&updated_tx));
    }
}
