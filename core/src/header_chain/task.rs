use crate::config::protocol::ProtocolParamset;
use crate::database::Database;
use crate::finalized_block_fetcher::FinalizedBlockCursor;
use crate::header_chain::HeaderChainProver;
use crate::task::{Task, TaskVariant};
use bitcoincore_rpc::RpcApi;
use clementine_config::FinalityDepth;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::{eyre, Context as _};
use tonic::async_trait;

/// The finalized-block cursor consumer the header chain prover advances.
const HCP_PROVER_CONSUMER_ID: &str = "hcp_prover";

/// Automation task that saves finalized block headers for on-demand HCP proving.
#[derive(Debug)]
pub struct HcpProverTask {
    finalized_block_cursor: FinalizedBlockCursor,
    header_chain_prover: HeaderChainProver,
    db: Database,
    finality_depth: FinalityDepth,
}

impl HcpProverTask {
    /// Creates an HCP prover task positioned at its persisted finalized-block cursor.
    pub async fn new(
        db: Database,
        rpc: ExtendedBitcoinRpc,
        paramset: &'static ProtocolParamset,
        finality_depth: FinalityDepth,
        header_chain_prover: HeaderChainProver,
    ) -> Result<Self, BridgeError> {
        // `HeaderChainProver::new` stores the headers up to an assumption tip without moving the
        // cursor. Starting the cursor at the stored tip lets its reorg check cover those headers.
        if let Some((block_hash, height)) = db.get_latest_finalized_block(None).await? {
            let height = u32::try_from(height).wrap_err("Height exceeds u32")?;
            let progress = db
                .get_finalized_block_progress(None, HCP_PROVER_CONSUMER_ID)
                .await?;
            if progress.is_none_or(|progress| progress.last_processed_height < height) {
                db.upsert_finalized_block_progress(
                    None,
                    HCP_PROVER_CONSUMER_ID,
                    height,
                    block_hash,
                )
                .await?;
            }
        }
        let finalized_block_cursor = FinalizedBlockCursor::new(
            db.clone(),
            rpc,
            HCP_PROVER_CONSUMER_ID.to_string(),
            paramset,
            finality_depth,
        )
        .await?;

        Ok(Self {
            finalized_block_cursor,
            header_chain_prover,
            db,
            finality_depth,
        })
    }

    /// After a reorg deeper than the finality depth, deletes the stored blocks above the fork,
    /// with their proofs, moves the cursor back to the fork, and returns an error that describes
    /// the rewind, so the task reports it. Returns `Ok` without changes unless the best chain has
    /// finalized a different block at the stored tip's height.
    async fn rewind_after_reorg(&mut self) -> Result<(), BridgeError> {
        let rpc = &self.header_chain_prover.rpc;
        let (tip_hash, tip_height) = self.header_chain_prover.finalized_tip().await?;
        // A node that is behind, or on a fork shorter than the finality depth, has not finalized
        // a block at the stored tip's height, so it cannot replace the stored chain.
        let tip_height = u32::try_from(tip_height).wrap_err("Height exceeds u32")?;
        let chain_height = rpc.get_current_chain_height().await?;
        if !self
            .finality_depth
            .is_block_finalized(tip_height, chain_height)
        {
            return Ok(());
        }

        // Follows the stored headers down to the best chain, as the node may not know the
        // reorged blocks.
        let mut fork_hash = tip_hash;
        let fork_height = loop {
            let (parent_hash, _header, height) = self
                .db
                .get_block_info_from_hash_hcp(None, fork_hash)
                .await?
                .ok_or_else(|| eyre!("The stored chain has no block on the best chain"))?;
            let best_hash = rpc
                .get_block_hash(height.into())
                .await
                .wrap_err("Failed to get a best-chain block hash")?;
            if best_hash == fork_hash {
                break height;
            }
            fork_hash = parent_hash;
        };
        if fork_hash == tip_hash {
            return Ok(());
        }

        let mut dbtx = self.db.begin_transaction().await?;
        let deleted_blocks = self
            .db
            .delete_header_chain_blocks_above(Some(&mut dbtx), fork_height)
            .await?;
        self.finalized_block_cursor
            .save_progress(&mut dbtx, fork_height, fork_hash)
            .await?;
        dbtx.commit().await?;
        self.finalized_block_cursor
            .record_processed(fork_height, fork_hash);
        Err(eyre!("A Bitcoin reorg went deeper than the finality depth. Rewound the header chain to block {fork_hash} at height {fork_height} and deleted {deleted_blocks} blocks. Other state taken from the removed blocks is not undone").into())
    }
}

#[async_trait]
impl Task for HcpProverTask {
    const VARIANT: TaskVariant = TaskVariant::HcpProver;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        let mut did_work = false;
        let mut fetch_error = None;

        let finalized_tip = match self.finalized_block_cursor.finalized_tip().await {
            Ok(finalized_tip) => finalized_tip,
            Err(error) => {
                self.rewind_after_reorg().await?;
                return Err(error);
            }
        };
        if let Some(finalized_tip) = finalized_tip {
            while fetch_error.is_none() {
                let batch = self
                    .finalized_block_cursor
                    .next_headers_through(finalized_tip)
                    .await?;
                fetch_error = batch.fetch_error;
                let Some(&(last_height, last_header)) = batch.headers.last() else {
                    break;
                };
                let last_hash = last_header.block_hash();

                let mut dbtx = self.db.begin_transaction().await?;
                for (height, header) in batch.headers {
                    self.header_chain_prover
                        .save_unproven_header(Some(&mut dbtx), header, height)
                        .await?;
                }
                self.finalized_block_cursor
                    .save_progress(&mut dbtx, last_height, last_hash)
                    .await?;
                dbtx.commit().await?;
                self.finalized_block_cursor
                    .record_processed(last_height, last_hash);
                did_work = true;
            }
        }

        match fetch_error {
            Some(error) => Err(error),
            None => Ok(did_work),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_chain::save_block_infos_within_range;
    use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};

    #[tokio::test]
    async fn rewinds_to_the_fork_after_a_reorg_deeper_than_finality() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let (rpc, db) = (regtest.rpc().clone(), Database::new(&config).await.unwrap());
        let prover = HeaderChainProver::new(&config, rpc.clone(), db.clone())
            .await
            .unwrap();
        // Stores the headers up to the tip, as an assumption file does, before the cursor has
        // processed any of them.
        let (paramset, depth) = (config.protocol_paramset(), config.finality_depth);
        let tip_height = u32::try_from(rpc.get_block_count().await.unwrap()).unwrap();
        save_block_infos_within_range(&db, None, &rpc, paramset.genesis_height, tip_height)
            .await
            .unwrap();
        let mut task = HcpProverTask::new(db.clone(), rpc.clone(), paramset, depth, prover)
            .await
            .unwrap();

        let fork_height = u64::from(tip_height) - 10;
        rpc.invalidate_block(&rpc.get_block_hash(fork_height + 1).await.unwrap())
            .await
            .unwrap();
        // A node that is behind has not finalized a block at the stored height, so nothing is
        // deleted.
        let stored_tip = || db.get_latest_finalized_block_height(None);
        let tip = stored_tip().await.unwrap();
        assert!(task.run_once().await.is_err());
        assert_eq!(stored_tip().await.unwrap(), tip);
        rpc.generate_to_address(20, &rpc.get_new_wallet_address().await.unwrap())
            .await
            .unwrap();
        // The rewind is reported as an error.
        assert!(task.run_once().await.is_err());
        assert_eq!(stored_tip().await.unwrap(), Some(fork_height));

        while task.run_once().await.unwrap() {}
        let stored = db
            .get_block_info_from_range(None, 0, u32::MAX.into())
            .await
            .unwrap();
        assert!(stored.len() as u64 > fork_height + 1);
        for (height, (hash, _header)) in (0..).zip(stored) {
            assert_eq!(hash, rpc.get_block_hash(height).await.unwrap());
        }
    }
}
