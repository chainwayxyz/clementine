//! Operator withdrawal and payout challenge-evidence persistence.

use crate::database::{
    wrapper::{OutPointDB, TxidDB},
    Database, DatabaseTransaction,
};
use crate::execute_query_with_tx;
use bitcoin::{OutPoint, Txid};
use circuits_lib::common::receipt::Receipt;
use circuits_lib::common::storage_proof::StorageProof;
use clementine_errors::BridgeError;
use eyre::Context;

/// Advisory lock key that serializes payout-wallet selection. Each operator has its own database,
/// so one key is enough.
const PAYOUT_WALLET_LOCK_KEY: i64 = 0x_7061_796f_7574_0001;

/// A verified withdrawal tracked until its payout reaches a terminal decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrackedWithdrawal {
    pub deposit_index: u32,
    pub tracked_move_txid: Txid,
    /// L1 height of the verified Citrea checkpoint that showed `tracked_move_txid`. An older
    /// checkpoint can show a move that this one already replaced.
    pub tracked_move_l1_height: u32,
    pub outpoint: OutPoint,
}

/// LCP-backed Bridge storage proof retained before dispatching a kickoff.
#[derive(Clone, Debug)]
pub struct OperatorKickoffMoveEvidence {
    pub move_txid: Txid,
    pub deposit_index: u32,
    pub lcp_receipt: Receipt,
    pub storage_proof: StorageProof,
    pub l1_height: u32,
}

type TrackedWithdrawalRow = (i32, TxidDB, i32, OutPointDB);
type OperatorKickoffMoveEvidenceRow = (TxidDB, i32, Vec<u8>, Vec<u8>, i32);

fn tracked_withdrawal_from_row(
    (deposit_index, tracked_move_txid, tracked_move_l1_height, withdrawal_outpoint): TrackedWithdrawalRow,
) -> Result<TrackedWithdrawal, BridgeError> {
    Ok(TrackedWithdrawal {
        deposit_index: u32::try_from(deposit_index)
            .wrap_err("tracked withdrawal index is negative")?,
        tracked_move_txid: tracked_move_txid.0,
        tracked_move_l1_height: u32::try_from(tracked_move_l1_height)
            .wrap_err("tracked move L1 height is negative")?,
        outpoint: withdrawal_outpoint.0,
    })
}

fn kickoff_move_evidence_from_row(
    (move_txid, deposit_index, receipt, storage_proof, l1_height): OperatorKickoffMoveEvidenceRow,
) -> Result<OperatorKickoffMoveEvidence, BridgeError> {
    Ok(OperatorKickoffMoveEvidence {
        move_txid: move_txid.0,
        deposit_index: u32::try_from(deposit_index)
            .wrap_err("stored kickoff deposit index is negative")?,
        lcp_receipt: borsh::from_slice(&receipt)
            .wrap_err("stored kickoff LCP receipt is invalid")?,
        storage_proof: borsh::from_slice(&storage_proof)
            .wrap_err("stored kickoff storage proof is invalid")?,
        l1_height: u32::try_from(l1_height).wrap_err("stored kickoff L1 height is negative")?,
    })
}

impl Database {
    /// Serializes payout-wallet selection across concurrent payouts of this operator.
    ///
    /// The lock is released when the caller's transaction ends, so a crash mid-payout cannot
    /// leave it held.
    pub async fn lock_operator_payout_wallet(
        &self,
        tx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(PAYOUT_WALLET_LOCK_KEY);
        execute_query_with_tx!(self.connection, Some(tx), query, execute)?;
        Ok(())
    }

    /// Atomically records a payout and its reserved funding outpoint.
    pub async fn insert_operator_payout(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        withdrawal: TrackedWithdrawal,
        payout_wallet_outpoint: OutPoint,
        payout_parent_txid: Txid,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO operator_withdrawals (
                deposit_idx, tracked_move_txid, tracked_move_l1_height, withdrawal_outpoint,
                payout_wallet_outpoint, payout_parent_txid
             ) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(i32::try_from(withdrawal.deposit_index).wrap_err("deposit index does not fit i32")?)
        .bind(TxidDB(withdrawal.tracked_move_txid))
        .bind(
            i32::try_from(withdrawal.tracked_move_l1_height)
                .wrap_err("tracked move L1 height does not fit i32")?,
        )
        .bind(OutPointDB(withdrawal.outpoint))
        .bind(OutPointDB(payout_wallet_outpoint))
        .bind(TxidDB(payout_parent_txid));
        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Loads the queued payout transaction id for a withdrawal.
    pub async fn get_operator_payout_txid(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
    ) -> Result<Option<Txid>, BridgeError> {
        let query = sqlx::query_as::<_, (TxidDB,)>(
            "SELECT payout_parent_txid
             FROM operator_withdrawals
             WHERE deposit_idx = $1",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?);
        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
                .map(|(txid,)| txid.0),
        )
    }

    /// Returns payout-wallet outpoints reserved by queued transactions.
    pub async fn get_reserved_payout_wallet_outpoints(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Vec<OutPoint>, BridgeError> {
        let query = sqlx::query_as::<_, (OutPointDB,)>(
            "SELECT payout_wallet_outpoint
             FROM operator_withdrawals
             WHERE NOT payout_detected
               AND NOT replacement_check_done
               AND payout_wallet_outpoint IS NOT NULL",
        );
        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?
                .into_iter()
                .map(|(outpoint,)| outpoint.0)
                .collect(),
        )
    }

    /// Returns withdrawals whose finalized payout has not yet been detected.
    pub async fn get_unresolved_operator_withdrawals(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Vec<TrackedWithdrawal>, BridgeError> {
        let query = sqlx::query_as::<_, TrackedWithdrawalRow>(
            "SELECT deposit_idx, tracked_move_txid, tracked_move_l1_height, withdrawal_outpoint
             FROM operator_withdrawals
             WHERE NOT payout_detected
               AND NOT replacement_check_done
             ORDER BY deposit_idx",
        );
        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(tracked_withdrawal_from_row)
            .collect()
    }

    /// Returns paid withdrawals that still require Bridge move replacement checks.
    pub async fn get_operator_withdrawals_for_replacement_check(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Vec<TrackedWithdrawal>, BridgeError> {
        let query = sqlx::query_as::<_, TrackedWithdrawalRow>(
            "SELECT deposit_idx, tracked_move_txid, tracked_move_l1_height, withdrawal_outpoint
             FROM operator_withdrawals
             WHERE payout_detected
               AND NOT replacement_check_done
             ORDER BY deposit_idx",
        );
        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(tracked_withdrawal_from_row)
            .collect()
    }

    /// Marks a tracked withdrawal's finalized payout as detected.
    ///
    /// Clears `payout_wallet_outpoint` when the confirmed payout transaction did not spend the
    /// reserved outpoint so the unspent outpoint can be selected by future withdrawals.
    pub async fn mark_operator_payout_detected(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
        spent_outpoints: &[OutPoint],
    ) -> Result<(), BridgeError> {
        let spent_outpoints: Vec<OutPointDB> =
            spent_outpoints.iter().copied().map(OutPointDB).collect();
        let query = sqlx::query(
            "UPDATE operator_withdrawals
             SET payout_detected = true,
                 payout_wallet_outpoint = CASE
                     WHEN payout_wallet_outpoint = ANY($2) THEN payout_wallet_outpoint
                     ELSE NULL
                 END
             WHERE deposit_idx = $1",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?)
        .bind(spent_outpoints);
        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() != 1 {
            return Err(
                eyre::eyre!("tracked operator withdrawal {deposit_index} does not exist").into(),
            );
        }
        Ok(())
    }

    /// Returns a tracked withdrawal after its finalized payout has been detected.
    pub async fn get_retained_operator_withdrawal(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
    ) -> Result<Option<TrackedWithdrawal>, BridgeError> {
        let query = sqlx::query_as::<_, TrackedWithdrawalRow>(
            "SELECT deposit_idx, tracked_move_txid, tracked_move_l1_height, withdrawal_outpoint
             FROM operator_withdrawals
             WHERE deposit_idx = $1
               AND payout_detected",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?);
        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(tracked_withdrawal_from_row)
            .transpose()
    }

    /// Persistently stops replacement polling after finalized operator reimbursement.
    pub async fn mark_operator_replacement_check_done(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE operator_withdrawals
             SET replacement_check_done = true
             WHERE deposit_idx = $1 AND payout_detected",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?);
        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() != 1 {
            return Err(
                eyre::eyre!("retained operator withdrawal {deposit_index} does not exist").into(),
            );
        }
        Ok(())
    }

    /// Updates the move currently monitored by the payout checker and the L1 height of the
    /// checkpoint that showed it.
    pub async fn update_operator_tracked_move(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
        new_move_txid: Txid,
        new_move_l1_height: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE operator_withdrawals
             SET tracked_move_txid = $2, tracked_move_l1_height = $3
             WHERE deposit_idx = $1",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?)
        .bind(TxidDB(new_move_txid))
        .bind(
            i32::try_from(new_move_l1_height)
                .wrap_err("tracked move L1 height does not fit i32")?,
        );
        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() != 1 {
            return Err(
                eyre::eyre!("tracked operator withdrawal {deposit_index} does not exist").into(),
            );
        }
        Ok(())
    }

    /// Persists one LCP-backed Bridge storage proof for a kickoff move.
    pub async fn save_operator_kickoff_move_evidence(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        evidence: &OperatorKickoffMoveEvidence,
    ) -> Result<(), BridgeError> {
        let receipt = borsh::to_vec(&evidence.lcp_receipt)
            .wrap_err("failed to encode kickoff LCP receipt")?;
        let storage_proof = borsh::to_vec(&evidence.storage_proof)
            .wrap_err("failed to encode kickoff storage proof")?;
        let l1_height =
            i32::try_from(evidence.l1_height).wrap_err("kickoff L1 height does not fit i32")?;
        let move_txid = TxidDB(evidence.move_txid);
        let deposit_index =
            i32::try_from(evidence.deposit_index).wrap_err("deposit index does not fit i32")?;
        let query = sqlx::query(
            "INSERT INTO operator_kickoff_move_evidence
                (move_txid, deposit_idx, lcp_receipt, storage_proof, l1_height)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (move_txid) DO NOTHING",
        )
        .bind(move_txid.clone())
        .bind(deposit_index)
        .bind(receipt.clone())
        .bind(storage_proof.clone())
        .bind(l1_height);
        let result = execute_query_with_tx!(self.connection, tx.as_deref_mut(), query, execute)?;
        if result.rows_affected() > 0 {
            return Ok(());
        }

        let query = sqlx::query_as::<_, OperatorKickoffMoveEvidenceRow>(
            "SELECT move_txid, deposit_idx, lcp_receipt, storage_proof, l1_height
             FROM operator_kickoff_move_evidence
             WHERE move_txid = $1",
        )
        .bind(move_txid.clone());
        let existing = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .ok_or_else(|| {
                eyre::eyre!(
                    "kickoff move evidence for {} conflicted but could not be loaded",
                    evidence.move_txid
                )
            })?;
        let expected = (move_txid, deposit_index, receipt, storage_proof, l1_height);
        if existing != expected {
            return Err(eyre::eyre!(
                "kickoff move evidence for {} is immutable and differs from the stored record",
                evidence.move_txid
            )
            .into());
        }
        Ok(())
    }

    /// Loads pre-acquired evidence for one kickoff move txid.
    pub async fn get_operator_kickoff_move_evidence(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        move_txid: Txid,
    ) -> Result<Option<OperatorKickoffMoveEvidence>, BridgeError> {
        let query = sqlx::query_as::<_, OperatorKickoffMoveEvidenceRow>(
            "SELECT move_txid, deposit_idx, lcp_receipt, storage_proof, l1_height
             FROM operator_kickoff_move_evidence
             WHERE move_txid = $1",
        )
        .bind(TxidDB(move_txid));
        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(kickoff_move_evidence_from_row)
            .transpose()
    }

    /// Removes a withdrawal after an immutable terminal payout decision.
    pub async fn delete_operator_withdrawal(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        deposit_index: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "DELETE FROM operator_withdrawals
             WHERE deposit_idx = $1",
        )
        .bind(i32::try_from(deposit_index).wrap_err("deposit index does not fit i32")?);
        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;

    use super::*;
    use crate::test::common::create_test_config_with_thread_name;

    #[tokio::test]
    async fn operator_withdrawal_evidence_workflow() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();
        // `Bridge.withdraw` stores `outputId` as `bytes4`, so vout can be `u32::MAX`.
        let first = TrackedWithdrawal {
            deposit_index: 0,
            tracked_move_txid: Txid::from_byte_array([2; 32]),
            tracked_move_l1_height: 40,
            outpoint: OutPoint::new(Txid::from_byte_array([3; 32]), u32::MAX),
        };
        let second = TrackedWithdrawal {
            deposit_index: 1,
            tracked_move_txid: Txid::from_byte_array([5; 32]),
            tracked_move_l1_height: 41,
            outpoint: OutPoint::new(Txid::from_byte_array([6; 32]), 1),
        };

        let first_wallet_outpoint = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        let second_wallet_outpoint = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
        db.insert_operator_payout(
            None,
            first,
            first_wallet_outpoint,
            Txid::from_byte_array([8; 32]),
        )
        .await
        .unwrap();
        db.insert_operator_payout(
            None,
            second,
            second_wallet_outpoint,
            Txid::from_byte_array([10; 32]),
        )
        .await
        .unwrap();
        assert_eq!(
            db.get_unresolved_operator_withdrawals(None).await.unwrap(),
            vec![first, second]
        );

        let receipt = Receipt::mock([7; 8], b"operator database roundtrip".to_vec());
        db.mark_operator_payout_detected(
            None,
            first.deposit_index,
            &[first.outpoint, first_wallet_outpoint],
        )
        .await
        .unwrap();
        db.mark_operator_payout_detected(
            None,
            first.deposit_index,
            &[first.outpoint, first_wallet_outpoint],
        )
        .await
        .unwrap();
        assert!(db
            .mark_operator_payout_detected(None, 99, &[])
            .await
            .is_err());

        // When the confirmed payout spent the reserved wallet outpoint, it stays unique.
        let reuse_spent = TrackedWithdrawal {
            deposit_index: 2,
            tracked_move_txid: Txid::from_byte_array([11; 32]),
            tracked_move_l1_height: 42,
            outpoint: OutPoint::new(Txid::from_byte_array([12; 32]), 0),
        };
        assert!(db
            .insert_operator_payout(
                None,
                reuse_spent,
                first_wallet_outpoint,
                Txid::from_byte_array([13; 32]),
            )
            .await
            .is_err());

        assert_eq!(
            db.get_unresolved_operator_withdrawals(None).await.unwrap(),
            vec![second]
        );
        assert_eq!(
            db.get_retained_operator_withdrawal(None, first.deposit_index)
                .await
                .unwrap(),
            Some(first)
        );

        db.save_operator_kickoff_move_evidence(
            None,
            &OperatorKickoffMoveEvidence {
                move_txid: first.tracked_move_txid,
                deposit_index: first.deposit_index,
                lcp_receipt: receipt.clone(),
                storage_proof: StorageProof::default(),
                l1_height: 42,
            },
        )
        .await
        .unwrap();
        let stored_move = db
            .get_operator_kickoff_move_evidence(None, first.tracked_move_txid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_move.move_txid, first.tracked_move_txid);
        assert_eq!(stored_move.deposit_index, first.deposit_index);
        assert_eq!(stored_move.storage_proof, StorageProof::default());
        assert_eq!(stored_move.l1_height, 42);

        // Idempotent retries are accepted, but the move-keyed record cannot be replaced.
        let initial_move_evidence = OperatorKickoffMoveEvidence {
            move_txid: first.tracked_move_txid,
            deposit_index: first.deposit_index,
            lcp_receipt: receipt.clone(),
            storage_proof: StorageProof::default(),
            l1_height: 42,
        };
        db.save_operator_kickoff_move_evidence(None, &initial_move_evidence)
            .await
            .unwrap();
        assert!(db
            .save_operator_kickoff_move_evidence(
                None,
                &OperatorKickoffMoveEvidence {
                    l1_height: 43,
                    ..initial_move_evidence
                },
            )
            .await
            .is_err());
        assert_eq!(
            db.get_operator_kickoff_move_evidence(None, first.tracked_move_txid)
                .await
                .unwrap()
                .unwrap()
                .l1_height,
            42
        );

        assert_eq!(
            db.get_operator_withdrawals_for_replacement_check(None)
                .await
                .unwrap(),
            vec![first]
        );

        let replacement_move_txid = Txid::from_byte_array([7; 32]);
        db.update_operator_tracked_move(None, first.deposit_index, replacement_move_txid, 43)
            .await
            .unwrap();
        assert!(db
            .update_operator_tracked_move(None, 99, replacement_move_txid, 43)
            .await
            .is_err());
        db.save_operator_kickoff_move_evidence(
            None,
            &OperatorKickoffMoveEvidence {
                move_txid: replacement_move_txid,
                deposit_index: first.deposit_index,
                lcp_receipt: receipt,
                storage_proof: StorageProof::default(),
                l1_height: 43,
            },
        )
        .await
        .unwrap();
        let replacement = db
            .get_operator_kickoff_move_evidence(None, replacement_move_txid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replacement.l1_height, 43);

        let mut swapped = first;
        swapped.tracked_move_txid = replacement_move_txid;
        swapped.tracked_move_l1_height = 43;
        assert_eq!(
            db.get_operator_withdrawals_for_replacement_check(None)
                .await
                .unwrap(),
            vec![swapped]
        );
        // The paid withdrawal stays keyed by the stable deposit index across the swap.
        assert!(db
            .get_retained_operator_withdrawal(None, first.deposit_index)
            .await
            .unwrap()
            .is_some());

        db.mark_operator_replacement_check_done(None, first.deposit_index)
            .await
            .unwrap();
        assert!(db
            .get_operator_withdrawals_for_replacement_check(None)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .get_retained_operator_withdrawal(None, first.deposit_index)
            .await
            .unwrap()
            .is_some());

        // A finalized payout that did not spend the reserved wallet outpoint clears the column so
        // the unspent outpoint can be reused by subsequent withdrawals.
        db.mark_operator_payout_detected(None, second.deposit_index, &[second.outpoint])
            .await
            .unwrap();
        assert!(db
            .get_reserved_payout_wallet_outpoints(None)
            .await
            .unwrap()
            .is_empty());
        let reused = TrackedWithdrawal {
            deposit_index: 3,
            tracked_move_txid: Txid::from_byte_array([14; 32]),
            tracked_move_l1_height: 44,
            outpoint: OutPoint::new(Txid::from_byte_array([15; 32]), 0),
        };
        db.insert_operator_payout(
            None,
            reused,
            second_wallet_outpoint,
            Txid::from_byte_array([16; 32]),
        )
        .await
        .unwrap();
        assert_eq!(
            db.get_reserved_payout_wallet_outpoints(None).await.unwrap(),
            vec![second_wallet_outpoint]
        );
        // Multiple rows may clear `payout_wallet_outpoint` to NULL without violating UNIQUE.
        db.mark_operator_payout_detected(None, reused.deposit_index, &[reused.outpoint])
            .await
            .unwrap();

        db.delete_operator_withdrawal(None, second.deposit_index)
            .await
            .unwrap();
        assert!(db
            .get_unresolved_operator_withdrawals(None)
            .await
            .unwrap()
            .is_empty());
    }
}
