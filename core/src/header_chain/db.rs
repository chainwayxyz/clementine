//! # Header Chain Prover Related Database Operations
//!
//! This module includes database functions which are mainly used by the header
//! chain prover.

use crate::database::{
    wrapper::{BlockHashDB, BlockHeaderDB},
    Database, DatabaseTransaction,
};
use crate::execute_query_with_tx;
use bitcoin::{
    block::{self, Header},
    BlockHash,
};
use circuits_lib::common::receipt::Receipt;
use clementine_errors::BridgeError;
use eyre::{eyre, Context};

impl Database {
    /// Adds a new finalized block to the database, later to be updated with a
    /// proof.
    pub async fn save_unproven_finalized_block(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        block_hash: block::BlockHash,
        block_header: block::Header,
        block_height: u64,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
                "INSERT INTO header_chain_proofs (block_hash, block_header, prev_block_hash, height) VALUES ($1, $2, $3, $4)
                ON CONFLICT (block_hash) DO NOTHING",
            )
            .bind(BlockHashDB(block_hash)).bind(BlockHeaderDB(block_header)).bind(BlockHashDB(block_header.prev_blockhash)).bind(block_height as i64);

        execute_query_with_tx!(self.connection, tx, query, execute)?;

        Ok(())
    }

    /// Returns block hash and header for a given range of heights. Ranges are
    /// inclusive on both ends.
    pub async fn get_block_info_from_range(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        start_height: u64,
        end_height: u64,
    ) -> Result<Vec<(BlockHash, Header)>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT block_hash, block_header
            FROM header_chain_proofs
            WHERE height >= $1 AND height <= $2
            ORDER BY height ASC;",
        )
        .bind(start_height as i64)
        .bind(end_height as i64);

        let result: Vec<(BlockHashDB, BlockHeaderDB)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?;

        let result = result
            .iter()
            .map(|result| (result.0 .0, result.1 .0))
            .collect::<Vec<_>>();

        Ok(result)
    }

    /// Returns the previous block hash and header for a given block hash.
    ///
    /// # Returns
    ///
    /// Returns `None` if the block hash is not found.
    ///
    /// - [`BlockHash`] - Previous block's hash
    /// - [`Header`] - Block's header
    /// - [`u32`] - Block's height
    pub async fn get_block_info_from_hash_hcp(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        block_hash: BlockHash,
    ) -> Result<Option<(BlockHash, Header, u32)>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT prev_block_hash, block_header, height FROM header_chain_proofs WHERE block_hash = $1",
        )
        .bind(BlockHashDB(block_hash));
        let result: Option<(BlockHashDB, BlockHeaderDB, i64)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        result
            .map(|result| -> Result<(BlockHash, Header, u32), BridgeError> {
                let height = result.2.try_into().wrap_err("Can't convert i64 to u32")?;
                Ok((result.0 .0, result.1 .0, height))
            })
            .transpose()
    }

    /// Returns latest finalized blocks height from the database.
    pub async fn get_latest_finalized_block_height(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Option<u64>, BridgeError> {
        let query =
            sqlx::query_as("SELECT height FROM header_chain_proofs ORDER BY height DESC LIMIT 1;");

        let result: Option<(i64,)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;

        Ok(result.map(|height| height.0 as u64))
    }

    /// Returns the hash and height of the latest finalized block in the database.
    pub async fn get_latest_finalized_block(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Option<(BlockHash, u64)>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT block_hash, height FROM header_chain_proofs ORDER BY height DESC LIMIT 1;",
        );

        let result: Option<(BlockHashDB, i64)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;

        Ok(result.map(|(block_hash, height)| (block_hash.0, height as u64)))
    }

    /// Deletes the blocks above `height`, with their proofs, and returns how many it deleted.
    pub async fn delete_header_chain_blocks_above(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        height: u32,
    ) -> Result<u64, BridgeError> {
        let query = sqlx::query("DELETE FROM header_chain_proofs WHERE height > $1")
            .bind(i64::from(height));
        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(result.rows_affected())
    }

    /// Gets the latest block's info that it's proven.
    ///
    /// # Returns
    ///
    /// Returns `None` if no block is proven.
    ///
    /// - [`BlockHash`] - Hash of the block
    /// - [`Header`] - Header of the block
    /// - [`u64`] - Height of the block
    pub async fn get_latest_proven_block_info(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
    ) -> Result<Option<(BlockHash, Header, u64)>, BridgeError> {
        self.get_latest_proven_block_info_until_height(tx, u32::MAX)
            .await
    }

    /// Gets the latest block's info that it's proven and has height less than or equal to the given height.
    ///
    /// # Returns
    ///
    /// Returns `None` if no block is proven.
    ///
    /// - [`BlockHash`] - Hash of the block
    /// - [`Header`] - Header of the block
    /// - [`u64`] - Height of the block
    pub async fn get_latest_proven_block_info_until_height(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        height: u32,
    ) -> Result<Option<(BlockHash, Header, u64)>, BridgeError> {
        let query = sqlx::query_as(
            "SELECT block_hash, block_header, height
            FROM header_chain_proofs
            WHERE proof IS NOT NULL AND height <= $1
            ORDER BY height DESC
            LIMIT 1;",
        )
        .bind(height as i64);

        let result: Option<(BlockHashDB, BlockHeaderDB, i64)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;

        let result = match result {
            Some(result) => {
                let height = result.2.try_into().wrap_err("Can't convert i64 to u64")?;
                Some((result.0 .0, result.1 .0, height))
            }
            None => None,
        };

        Ok(result)
    }

    /// Sets an existing block's (in database) proof by referring to it by it's
    /// hash.
    pub async fn set_block_proof(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        hash: block::BlockHash,
        proof: Receipt,
    ) -> Result<(), BridgeError> {
        let proof = borsh::to_vec(&proof).wrap_err(BridgeError::BorshError)?;

        let query = sqlx::query("UPDATE header_chain_proofs SET proof = $1 WHERE block_hash = $2")
            .bind(proof)
            .bind(BlockHashDB(hash));

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() != 1 {
            return Err(eyre!(
                "Header chain proof update affected {} rows for block hash {hash}, expected 1",
                result.rows_affected()
            )
            .into());
        }

        Ok(())
    }

    /// Gets a block's proof by referring to it by it's hash.
    pub async fn get_block_proof_by_hash(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        hash: block::BlockHash,
    ) -> Result<Option<Receipt>, BridgeError> {
        let query = sqlx::query_as("SELECT proof FROM header_chain_proofs WHERE block_hash = $1")
            .bind(BlockHashDB(hash));

        let receipt: (Option<Vec<u8>>,) =
            execute_query_with_tx!(self.connection, tx, query, fetch_one)?;
        let receipt = match receipt.0 {
            Some(r) => r,
            None => return Ok(None),
        };

        let receipt: Receipt = borsh::from_slice(&receipt).wrap_err(BridgeError::BorshError)?;

        Ok(Some(receipt))
    }
}

#[cfg(test)]
mod tests {
    use crate::database::Database;
    use crate::test::common::*;
    use bitcoin::block::{self, Header, Version};
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, CompactTarget, TxMerkleNode};
    use circuits_lib::common::receipt::Receipt;

    /// A receipt to store; these tests do not read its contents.
    fn test_receipt() -> Receipt {
        Receipt::mock([1; 8], vec![2; 8])
    }

    #[tokio::test]
    async fn save_get_new_block() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        assert!(db
            .get_latest_finalized_block_height(None)
            .await
            .unwrap()
            .is_none());

        let block = block::Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::default(),
                nonce: 0,
            },
            txdata: vec![],
        };
        let block_hash = block.block_hash();
        let height = 1;
        db.save_unproven_finalized_block(None, block_hash, block.header, height)
            .await
            .unwrap();
        assert_eq!(
            db.get_latest_finalized_block_height(None)
                .await
                .unwrap()
                .unwrap(),
            height
        );
        let receipt = test_receipt();
        db.set_block_proof(None, block_hash, receipt).await.unwrap();
        let latest_proven_block = db
            .get_latest_proven_block_info(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest_proven_block.0, block_hash);
        assert_eq!(latest_proven_block.1, block.header);
        assert_eq!(latest_proven_block.2, height);
    }

    #[tokio::test]
    pub async fn save_get_block_proof() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        // Save dummy block.
        let block = block::Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0x1F,
                bits: CompactTarget::default(),
                nonce: 0x45,
            },
            txdata: vec![],
        };
        let block_hash = block.block_hash();
        let height = 0x45;
        db.save_unproven_finalized_block(None, block_hash, block.header, height)
            .await
            .unwrap();

        // Requesting proof for an existing block without a proof should
        // return `None`.
        let read_receipt = db.get_block_proof_by_hash(None, block_hash).await.unwrap();
        assert!(read_receipt.is_none());

        // Update it with a proof.
        let receipt = test_receipt();
        db.set_block_proof(None, block_hash, receipt.clone())
            .await
            .unwrap();

        let read_receipt = db
            .get_block_proof_by_hash(None, block_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt, read_receipt);
    }

    #[tokio::test]
    async fn get_block_info_from_range() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let start_height = 0x45;
        let end_height = 0x55;
        assert!(db
            .get_block_info_from_range(None, start_height, end_height)
            .await
            .unwrap()
            .is_empty());

        let mut infos = Vec::new();

        for height in start_height..end_height {
            let block = block::Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 0x1F,
                    bits: CompactTarget::default(),
                    nonce: height as u32,
                },
                txdata: vec![],
            };
            let block_hash = block.block_hash();

            db.save_unproven_finalized_block(None, block_hash, block.header, height)
                .await
                .unwrap();
            infos.push((block_hash, block.header));

            let res = db
                .get_block_info_from_range(None, start_height, height)
                .await
                .unwrap();
            assert_eq!(res.len() as u64, height - start_height + 1);
            assert_eq!(infos, res);
        }
    }

    #[tokio::test]
    async fn get_latest_proven_block_info() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();
        let proof = test_receipt();

        assert!(db
            .get_latest_proven_block_info(None)
            .await
            .unwrap()
            .is_none());

        let block = block::Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0x1F,
                bits: CompactTarget::default(),
                nonce: 0x45,
            },
            txdata: vec![],
        };
        let mut block_hash = block.block_hash();
        let mut height = 0x45;
        db.save_unproven_finalized_block(None, block_hash, block.header, height)
            .await
            .unwrap();
        assert!(db
            .get_latest_proven_block_info(None)
            .await
            .unwrap()
            .is_none());

        for i in 0..3 {
            let block = block::Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: block_hash,
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 0x1F,
                    bits: CompactTarget::default(),
                    nonce: 0x45 + i,
                },
                txdata: vec![],
            };
            block_hash = block.block_hash();
            height += 1;

            db.save_unproven_finalized_block(None, block_hash, block.header, height)
                .await
                .unwrap();
            db.set_block_proof(None, block_hash, proof.clone())
                .await
                .unwrap();

            let latest_proven_block = db
                .get_latest_proven_block_info(None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(latest_proven_block.0, block_hash);
            assert_eq!(latest_proven_block.1, block.header);
            assert_eq!(latest_proven_block.2, height);
        }
    }

    #[tokio::test]
    async fn set_block_proof_requires_existing_row() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();
        let proof = test_receipt();

        let err = db
            .set_block_proof(None, BlockHash::all_zeros(), proof)
            .await
            .expect_err("proof update must fail when no header row exists");
        assert!(err
            .to_string()
            .contains("Header chain proof update affected 0 rows"));
    }
}
