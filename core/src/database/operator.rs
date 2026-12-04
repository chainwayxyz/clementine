//! # Operator Related Database Operations
//!
//! This module includes database functions which are mainly used by an operator.

use super::{
    wrapper::{DepositParamsDB, OutPointDB, SignaturesDB, TxidDB, XOnlyPublicKeyDB},
    Database, DatabaseTransaction,
};
use crate::{config::protocol::ProtocolParamset, protocol::deposit::DepositData};
use crate::{execute_query_with_tx, proto::OrderedSignatures};
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use eyre::{eyre, Context};

impl Database {
    /// Pins the collateral the operator started on. An existing pin is kept.
    pub async fn pin_operator_collateral(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        operator_xonly_pk: XOnlyPublicKey,
        collateral_funding_outpoint: OutPoint,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO operator_collateral (operator_xonly_pk, collateral_funding_outpoint)
             VALUES ($1, $2)
             ON CONFLICT (operator_xonly_pk) DO NOTHING;",
        )
        .bind(XOnlyPublicKeyDB(operator_xonly_pk))
        .bind(OutPointDB(collateral_funding_outpoint));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// The collateral the operator started on, if it started before.
    pub async fn get_pinned_operator_collateral(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Option<OutPoint>, BridgeError> {
        let query = sqlx::query_as::<_, (OutPointDB,)>(
            "SELECT collateral_funding_outpoint FROM operator_collateral
             WHERE operator_xonly_pk = $1;",
        )
        .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
                .map(|(outpoint,): (OutPointDB,)| outpoint.0),
        )
    }

    /// Saves deposit infos, and returns the deposit_id
    /// This function additionally checks if the deposit data already exists in the db.
    /// As we don't want to overwrite deposit data on the db, this function should give an error if deposit data is changed.
    pub async fn insert_deposit_data_if_not_exists(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        deposit_data: &DepositData,
        paramset: &'static ProtocolParamset,
    ) -> Result<u32, BridgeError> {
        let move_to_vault_txid = deposit_data.calc_move_txid(paramset)?;

        let query = sqlx::query_as::<_, (i32,)>(
            "INSERT INTO deposits (deposit_outpoint, deposit_params, move_to_vault_txid)
                VALUES ($1, $2, $3)
                ON CONFLICT (deposit_outpoint) DO NOTHING
                RETURNING deposit_id",
        )
        .bind(OutPointDB(deposit_data.get_deposit_outpoint()))
        .bind(DepositParamsDB(deposit_data.clone().into()))
        .bind(TxidDB(move_to_vault_txid));

        let result =
            execute_query_with_tx!(self.connection, tx.as_deref_mut(), query, fetch_optional)?;

        // If we got a deposit_id back, that means we successfully inserted new data
        if let Some((deposit_id,)) = result {
            return Ok(u32::try_from(deposit_id).wrap_err("Failed to convert deposit id to u32")?);
        }

        // If no rows were returned, data already exists - check if it matches
        let existing_query = sqlx::query_as::<_, (i32, DepositParamsDB, TxidDB)>(
            "SELECT deposit_id, deposit_params, move_to_vault_txid FROM deposits WHERE deposit_outpoint = $1"
        )
        .bind(OutPointDB(deposit_data.get_deposit_outpoint()));

        let (existing_deposit_id, existing_deposit_params, existing_move_txid): (
            i32,
            DepositParamsDB,
            TxidDB,
        ) = execute_query_with_tx!(self.connection, tx, existing_query, fetch_one)?;

        let existing_deposit_data: DepositData = existing_deposit_params
            .0
            .try_into()
            .map_err(|e| eyre::eyre!("Invalid deposit params {e}"))?;

        if existing_deposit_data != *deposit_data {
            tracing::error!(
                "Deposit data mismatch: Existing {:?}, New {:?}",
                existing_deposit_data,
                deposit_data
            );
            return Err(BridgeError::DepositDataMismatch(
                deposit_data.get_deposit_outpoint(),
            ));
        }

        if existing_move_txid.0 != move_to_vault_txid {
            // This should never happen, only a sanity check
            tracing::error!(
                "Move to vault txid mismatch in set_deposit_data: Existing {:?}, New {:?}",
                existing_move_txid.0,
                move_to_vault_txid
            );
            return Err(BridgeError::DepositDataMismatch(
                deposit_data.get_deposit_outpoint(),
            ));
        }

        // If data matches, return the existing deposit_id
        Ok(u32::try_from(existing_deposit_id).wrap_err("Failed to convert deposit id to u32")?)
    }

    pub async fn get_deposit_data_with_move_tx(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
    ) -> Result<Option<DepositData>, BridgeError> {
        let query = sqlx::query_as::<_, (DepositParamsDB,)>(
            "SELECT deposit_params FROM deposits WHERE move_to_vault_txid = $1;",
        )
        .bind(TxidDB(move_to_vault_txid));

        let result: Option<(DepositParamsDB,)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;

        match result {
            Some((deposit_params,)) => Ok(Some(
                deposit_params
                    .0
                    .try_into()
                    .map_err(|e| eyre::eyre!("Invalid deposit params {e}"))?,
            )),
            None => Ok(None),
        }
    }

    pub async fn get_deposit_data(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_outpoint: OutPoint,
    ) -> Result<Option<(u32, DepositData)>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT deposit_id, deposit_params FROM deposits WHERE deposit_outpoint = $1;",
        )
        .bind(OutPointDB(deposit_outpoint));

        let result: Option<(i32, DepositParamsDB)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;

        match result {
            Some((deposit_id, deposit_params)) => Ok(Some((
                u32::try_from(deposit_id).wrap_err("Failed to convert deposit id to u32")?,
                deposit_params
                    .0
                    .try_into()
                    .map_err(|e| eyre::eyre!("Invalid deposit params {e}"))?,
            ))),
            None => Ok(None),
        }
    }

    /// Saves a complete ordered deposit signature bundle for one operator.
    ///
    /// Existing bundles are treated as authoritative; callers must validate
    /// signatures before the first insert, and retries must not rewrite them.
    pub async fn insert_deposit_signature_bundle_if_not_exists(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
        signatures: OrderedSignatures,
    ) -> Result<(), BridgeError> {
        if self
            .get_deposit_signature_bundle(tx.as_deref_mut(), move_to_vault_txid, operator_xonly_pk)
            .await?
            .is_some()
        {
            return Ok(());
        }

        let query = sqlx::query(
            "INSERT INTO deposit_signatures (move_to_vault_txid, operator_xonly_pk, signatures)
             VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING;",
        )
        .bind(TxidDB(move_to_vault_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk))
        .bind(SignaturesDB(signatures));

        let result = execute_query_with_tx!(self.connection, tx.as_deref_mut(), query, execute)?;
        if result.rows_affected() == 0 {
            self
                .get_deposit_signature_bundle(tx, move_to_vault_txid, operator_xonly_pk)
                .await?
                .ok_or_else(|| {
                    BridgeError::from(eyre!(
                        "deposit signature bundle insert raced but no row exists for move tx {move_to_vault_txid} and operator {operator_xonly_pk}"
                    ))
                })?;
        }
        Ok(())
    }

    /// Retrieves the complete ordered deposit signature bundle for one operator.
    pub async fn get_deposit_signature_bundle(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Option<OrderedSignatures>, BridgeError> {
        let query = sqlx::query_as::<_, (SignaturesDB,)>(
            "SELECT signatures
             FROM deposit_signatures
             WHERE move_to_vault_txid = $1
               AND operator_xonly_pk = $2;",
        )
        .bind(TxidDB(move_to_vault_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        let result: Result<(SignaturesDB,), sqlx::Error> =
            execute_query_with_tx!(self.connection, tx, query, fetch_one);

        match result {
            Ok((SignaturesDB(signatures),)) => Ok(Some(signatures)),
            Err(sqlx::Error::RowNotFound) => Ok(None),
            Err(e) => Err(BridgeError::DatabaseError(e)),
        }
    }

    pub async fn has_complete_deposit_signature_bundle(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
        expected_signature_count: usize,
    ) -> Result<bool, BridgeError> {
        Ok(self
            .get_deposit_signature_bundle(tx, move_to_vault_txid, operator_xonly_pk)
            .await?
            .is_some_and(|bundle| bundle.signatures.len() == expected_signature_count))
    }

    pub async fn insert_aggregator_deposit_signer_sigs_if_not_exists(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
        signer_xonly_pk: XOnlyPublicKey,
        signatures: OrderedSignatures,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO aggregator_deposit_signer_sigs
                (move_to_vault_txid, operator_xonly_pk, signer_xonly_pk, signatures)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING;",
        )
        .bind(TxidDB(move_to_vault_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(signer_xonly_pk))
        .bind(SignaturesDB(signatures));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    pub async fn get_aggregator_deposit_signer_sigs(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Vec<(XOnlyPublicKey, OrderedSignatures)>, BridgeError> {
        let query = sqlx::query_as::<_, (XOnlyPublicKeyDB, SignaturesDB)>(
            "SELECT signer_xonly_pk, signatures
             FROM aggregator_deposit_signer_sigs
             WHERE move_to_vault_txid = $1
               AND operator_xonly_pk = $2
             ORDER BY signer_xonly_pk;",
        )
        .bind(TxidDB(move_to_vault_txid))
        .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(|(signer, signatures)| Ok((signer.0, signatures.0)))
            .collect()
    }

    /// Stores verified finalization signatures; the first accepted signatures are authoritative.
    pub async fn insert_deposit_finalization_signatures_if_not_exists(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
        signer_xonly_pk: XOnlyPublicKey,
        move_to_vault_signature: Vec<u8>,
        emergency_stop_signature: Vec<u8>,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO deposit_finalization_signatures
                (move_to_vault_txid, signer_xonly_pk, move_to_vault_signature, emergency_stop_signature)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING;",
        )
        .bind(TxidDB(move_to_vault_txid))
        .bind(XOnlyPublicKeyDB(signer_xonly_pk))
        .bind(move_to_vault_signature)
        .bind(emergency_stop_signature);

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    pub async fn get_deposit_finalization_signatures(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_to_vault_txid: Txid,
    ) -> Result<Vec<(XOnlyPublicKey, Vec<u8>, Vec<u8>)>, BridgeError> {
        let query = sqlx::query_as::<_, (XOnlyPublicKeyDB, Vec<u8>, Vec<u8>)>(
            "SELECT signer_xonly_pk, move_to_vault_signature, emergency_stop_signature
             FROM deposit_finalization_signatures
             WHERE move_to_vault_txid = $1
             ORDER BY signer_xonly_pk;",
        )
        .bind(TxidDB(move_to_vault_txid));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(|(signer, move_sig, emergency_sig)| Ok((signer.0, move_sig, emergency_sig)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::proto::OrderedSignatures;
    use crate::{database::Database, test::common::*};
    use bitcoin::hashes::Hash;
    use bitcoin::Txid;

    #[tokio::test]
    async fn the_first_collateral_stays_pinned() {
        let config = create_test_config_with_thread_name().await;
        let database = Database::new(&config).await.unwrap();

        let operator_xonly_pk = generate_random_xonly_pk();
        let first = bitcoin::OutPoint::new(Txid::from_slice(&[0x11; 32]).unwrap(), 0);
        let second = bitcoin::OutPoint::new(Txid::from_slice(&[0x22; 32]).unwrap(), 1);

        database
            .pin_operator_collateral(None, operator_xonly_pk, first)
            .await
            .unwrap();
        database
            .pin_operator_collateral(None, operator_xonly_pk, second)
            .await
            .unwrap();
        assert_eq!(
            database
                .get_pinned_operator_collateral(None, operator_xonly_pk)
                .await
                .unwrap(),
            Some(first)
        );
    }

    #[tokio::test]
    async fn upsert_get_deposit_signature_bundle() {
        let config = create_test_config_with_thread_name().await;
        let database = Database::new(&config).await.unwrap();

        let operator_xonly_pk = generate_random_xonly_pk();
        let unset_operator_xonly_pk = generate_random_xonly_pk();
        let move_txid = Txid::from_slice(&[0x45; 32]).unwrap();
        let signatures = OrderedSignatures {
            signatures: vec![vec![0x1F; 64], vec![0x2F; 64]],
        };

        database
            .insert_deposit_signature_bundle_if_not_exists(
                None,
                move_txid,
                operator_xonly_pk,
                signatures.clone(),
            )
            .await
            .unwrap();
        // Setting this twice should not cause any issues
        database
            .insert_deposit_signature_bundle_if_not_exists(
                None,
                move_txid,
                operator_xonly_pk,
                signatures.clone(),
            )
            .await
            .unwrap();
        // A different valid retry bundle is ignored because existing rows are authoritative.
        database
            .insert_deposit_signature_bundle_if_not_exists(
                None,
                move_txid,
                operator_xonly_pk,
                OrderedSignatures {
                    signatures: vec![vec![0x3F; 64]],
                },
            )
            .await
            .unwrap();

        let result = database
            .get_deposit_signature_bundle(None, move_txid, operator_xonly_pk)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, signatures);

        let non_existent = database
            .get_deposit_signature_bundle(None, Txid::all_zeros(), operator_xonly_pk)
            .await
            .unwrap();
        assert!(non_existent.is_none());

        let non_existent = database
            .get_deposit_signature_bundle(None, move_txid, unset_operator_xonly_pk)
            .await
            .unwrap();
        assert!(non_existent.is_none());
    }
}
