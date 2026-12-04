//! Persistent cache of the latest verified Citrea L2 checkpoint.
//!
//! Used on safe paths when the Citrea LCP is unavailable or serves an older checkpoint.

use crate::citrea::state::VerifiedL2Checkpoint;
use crate::database::wrapper::BlockHashDB;
use crate::database::{Database, DatabaseTransaction};
use crate::execute_query_with_tx;
use circuits_lib::common::receipt::Receipt;
use clementine_errors::BridgeError;
use eyre::Context;

impl Database {
    /// Stores `checkpoint` if no checkpoint is saved yet, if it is strictly newer in L1 height,
    /// or if the same L1 height has a different block hash (a reorg) or L2 state root (for mock
    /// test updates).
    pub(crate) async fn upsert_latest_verified_l2_checkpoint(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        checkpoint: &VerifiedL2Checkpoint,
    ) -> Result<(), BridgeError> {
        let (l1_height, l2_height, lcp_receipt) = checkpoint_columns(checkpoint)?;
        let query = sqlx::query(
            "INSERT INTO latest_verified_l2_checkpoint (
                l1_height, l1_block_hash, l2_height, l2_state_root, lcp_receipt
             )
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE
             SET l1_height = EXCLUDED.l1_height,
                 l1_block_hash = EXCLUDED.l1_block_hash,
                 l2_height = EXCLUDED.l2_height,
                 l2_state_root = EXCLUDED.l2_state_root,
                 lcp_receipt = EXCLUDED.lcp_receipt,
                 updated_at = now()
             WHERE EXCLUDED.l1_height > latest_verified_l2_checkpoint.l1_height
                OR (
                    EXCLUDED.l1_height = latest_verified_l2_checkpoint.l1_height
                    AND (
                        EXCLUDED.l1_block_hash <> latest_verified_l2_checkpoint.l1_block_hash
                        OR EXCLUDED.l2_state_root <> latest_verified_l2_checkpoint.l2_state_root
                    )
                );",
        )
        .bind(l1_height)
        .bind(BlockHashDB(checkpoint.l1_block_hash))
        .bind(l2_height)
        .bind(checkpoint.l2_state_root.as_slice())
        .bind(lcp_receipt);

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Replaces the stored checkpoint `stale` with `checkpoint`, even if `checkpoint` is older.
    /// Does nothing if the stored checkpoint is no longer `stale`.
    pub(crate) async fn replace_latest_verified_l2_checkpoint(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        stale: &VerifiedL2Checkpoint,
        checkpoint: &VerifiedL2Checkpoint,
    ) -> Result<(), BridgeError> {
        let (l1_height, l2_height, lcp_receipt) = checkpoint_columns(checkpoint)?;
        let (stale_l1_height, _, _) = checkpoint_columns(stale)?;
        let query = sqlx::query(
            "UPDATE latest_verified_l2_checkpoint
             SET l1_height = $1,
                 l1_block_hash = $2,
                 l2_height = $3,
                 l2_state_root = $4,
                 lcp_receipt = $5,
                 updated_at = now()
             WHERE l1_height = $6 AND l1_block_hash = $7;",
        )
        .bind(l1_height)
        .bind(BlockHashDB(checkpoint.l1_block_hash))
        .bind(l2_height)
        .bind(checkpoint.l2_state_root.as_slice())
        .bind(lcp_receipt)
        .bind(stale_l1_height)
        .bind(BlockHashDB(stale.l1_block_hash));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Returns the newest verified Citrea L2 checkpoint persisted in this database, if any.
    pub(crate) async fn get_latest_verified_l2_checkpoint(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Option<VerifiedL2Checkpoint>, BridgeError> {
        let query = sqlx::query_as::<_, (i32, BlockHashDB, i64, Vec<u8>, Vec<u8>)>(
            "SELECT l1_height, l1_block_hash, l2_height, l2_state_root, lcp_receipt
             FROM latest_verified_l2_checkpoint;",
        );
        let Some((l1_height, BlockHashDB(l1_block_hash), l2_height, l2_state_root, lcp_receipt)) =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
        else {
            return Ok(None);
        };

        let l1_height =
            u32::try_from(l1_height).wrap_err("stored checkpoint l1_height is negative")?;
        let l2_height =
            u64::try_from(l2_height).wrap_err("stored checkpoint l2_height is negative")?;
        let l2_state_root: [u8; 32] = l2_state_root.try_into().map_err(|bytes: Vec<u8>| {
            eyre::eyre!(
                "stored checkpoint l2_state_root has {} bytes, expected 32",
                bytes.len()
            )
        })?;
        let lcp_receipt: Receipt =
            borsh::from_slice(&lcp_receipt).wrap_err(BridgeError::BorshError)?;

        Ok(Some(VerifiedL2Checkpoint {
            l1_height,
            l1_block_hash,
            l2_height,
            l2_state_root,
            lcp_receipt,
        }))
    }
}

/// The L1 height, L2 height and encoded LCP receipt of `checkpoint` as database values.
fn checkpoint_columns(
    checkpoint: &VerifiedL2Checkpoint,
) -> Result<(i32, i64, Vec<u8>), BridgeError> {
    let l1_height =
        i32::try_from(checkpoint.l1_height).wrap_err("checkpoint l1_height exceeds i32")?;
    let l2_height =
        i64::try_from(checkpoint.l2_height).wrap_err("checkpoint l2_height exceeds i64")?;
    let lcp_receipt = borsh::to_vec(&checkpoint.lcp_receipt).wrap_err(BridgeError::BorshError)?;
    Ok((l1_height, l2_height, lcp_receipt))
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;
    use bitcoin::BlockHash;
    use circuits_lib::common::receipt::Receipt;

    use crate::citrea::state::VerifiedL2Checkpoint;
    use crate::database::Database;
    use crate::test::common::create_test_config_with_thread_name;

    fn dummy_checkpoint(l1_height: u32, l2_height: u64, root_byte: u8) -> VerifiedL2Checkpoint {
        VerifiedL2Checkpoint {
            l1_height,
            l1_block_hash: BlockHash::from_byte_array([root_byte; 32]),
            l2_height,
            l2_state_root: [root_byte; 32],
            lcp_receipt: Receipt::mock([0; 8], vec![root_byte; 8]),
        }
    }

    #[tokio::test]
    async fn latest_verified_l2_checkpoint_advances_monotonically() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        assert!(db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .is_none());

        let cp_10 = dummy_checkpoint(10, 100, 1);
        db.upsert_latest_verified_l2_checkpoint(None, &cp_10)
            .await
            .unwrap();
        let stored = db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.l1_height, 10);
        assert_eq!(stored.l1_block_hash, cp_10.l1_block_hash);
        assert_eq!(stored.l2_height, 100);
        assert_eq!(stored.l2_state_root, [1; 32]);

        // An older checkpoint must not overwrite a newer one.
        let cp_9 = dummy_checkpoint(9, 90, 9);
        db.upsert_latest_verified_l2_checkpoint(None, &cp_9)
            .await
            .unwrap();
        let stored = db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.l1_height, 10);
        assert_eq!(stored.l2_state_root, [1; 32]);

        // A newer checkpoint replaces the stored row.
        let cp_11 = dummy_checkpoint(11, 110, 2);
        db.upsert_latest_verified_l2_checkpoint(None, &cp_11)
            .await
            .unwrap();
        let stored = db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.l1_height, 11);
        assert_eq!(stored.l2_height, 110);
        assert_eq!(stored.l2_state_root, [2; 32]);

        // A replacement moves the row back only if it still holds the stale checkpoint.
        db.replace_latest_verified_l2_checkpoint(None, &cp_10, &cp_9)
            .await
            .unwrap();
        let stored = db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.l1_height, 11);
        db.replace_latest_verified_l2_checkpoint(None, &cp_11, &cp_9)
            .await
            .unwrap();
        let stored = db
            .get_latest_verified_l2_checkpoint(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.l1_height, 9);
        assert_eq!(stored.l1_block_hash, cp_9.l1_block_hash);
        assert_eq!(stored.l2_state_root, [9; 32]);
    }
}
