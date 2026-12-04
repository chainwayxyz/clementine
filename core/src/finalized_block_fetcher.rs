use crate::{
    config::protocol::ProtocolParamset,
    database::{Database, DatabaseTransaction},
};
use bitcoin::{block::Header, BlockHash};
use bitcoincore_rpc::RpcApi;
use clementine_config::FinalityDepth;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context as _;
use std::time::Duration;

pub const FINALIZED_BLOCK_CURSOR_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(250)
} else {
    Duration::from_secs(30)
};

/// Most headers one [`FinalizedBlockCursor::next_headers_through`] call returns, so a batch's
/// database transaction stays small.
pub const MAX_HEADERS_PER_BATCH: u32 = 100;

/// Headers returned by [`FinalizedBlockCursor::next_headers_through`].
#[derive(Debug)]
pub struct HeaderBatch {
    /// Headers in height order, each building on the one before it.
    pub headers: Vec<(u32, Header)>,
    /// The RPC error that ended the batch after `headers` were fetched. `headers` are still valid
    /// and can be committed before the error is returned.
    pub fetch_error: Option<BridgeError>,
}

/// Stateful finalized-block reader for one logical consumer.
///
/// The cursor owns progress persistence and hash checks so callers only need to
/// process a returned block or header, save progress in their transaction, and
/// then record the committed height in memory.
#[derive(Debug, Clone)]
pub struct FinalizedBlockCursor {
    db: Database,
    rpc: ExtendedBitcoinRpc,
    consumer_handle: String,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
    next_finalized_height: u32,
    last_processed: Option<(u32, BlockHash)>,
}

impl FinalizedBlockCursor {
    /// Loads persisted progress for a consumer and returns a cursor positioned at
    /// the next finalized block to process.
    ///
    /// The progress does not depend on `finality_depth`, so a node that restarts with a deeper
    /// one waits until its processed blocks are final again, and one with a shallower one catches
    /// up to the higher finalized tip.
    pub async fn new(
        db: Database,
        rpc: ExtendedBitcoinRpc,
        consumer_handle: String,
        paramset: &'static ProtocolParamset,
        finality_depth: FinalityDepth,
    ) -> Result<Self, BridgeError> {
        let progress = db
            .get_finalized_block_progress(None, &consumer_handle)
            .await?;

        let next_finalized_height = next_height_after_processed(
            paramset,
            progress.as_ref().map(|p| p.last_processed_height),
        );
        let last_processed =
            progress.map(|p| (p.last_processed_height, p.last_processed_block_hash));

        tracing::debug!(
            consumer_handle,
            next_finalized_height,
            "Creating finalized block cursor"
        );

        Ok(Self {
            db,
            rpc,
            consumer_handle,
            paramset,
            finality_depth,
            next_finalized_height,
            last_processed,
        })
    }

    /// Returns the highest finalized height, or `None` when the next block to process is not
    /// finalized yet.
    ///
    /// Verifies persisted progress first, before callers perform any state mutation. Call it once
    /// per pass, then fetch the blocks up to the returned height with
    /// [`Self::next_headers_through`].
    pub async fn finalized_tip(&mut self) -> Result<Option<u32>, BridgeError> {
        self.ensure_latest_processed_block_is_still_canonical()
            .await?;
        let current_tip_height = self.rpc.get_current_chain_height().await?;
        Ok(self
            .finality_depth
            .latest_finalized_height(current_tip_height)
            .filter(|finalized_tip| self.next_finalized_height <= *finalized_tip))
    }

    /// Fetches the next headers, in height order, up to `finalized_tip` and at most
    /// [`MAX_HEADERS_PER_BATCH`] of them. The batch is empty when there is nothing to fetch.
    ///
    /// Each header must build on the one before it, and the first on the last processed block,
    /// which [`Self::finalized_tip`] verified at the start of the pass. A header that does not
    /// is an error, and the whole batch is dropped because either side may be stale. An RPC
    /// error ends the batch early instead, in [`HeaderBatch::fetch_error`].
    ///
    /// The cursor does not advance here. Call `save_progress` and `record_processed` with the
    /// last header after the batch has been successfully handled and committed.
    pub async fn next_headers_through(
        &self,
        finalized_tip: u32,
    ) -> Result<HeaderBatch, BridgeError> {
        let first_height = self.next_finalized_height;
        let last_height = finalized_tip.min(first_height.saturating_add(MAX_HEADERS_PER_BATCH - 1));

        let mut previous = self.last_processed;
        let mut headers = Vec::new();
        for block_height in first_height..=last_height {
            let header = match self
                .rpc
                .get_block_info_by_height(block_height.into())
                .await
                .wrap_err_with(|| {
                    format!("Failed to fetch finalized block header at height {block_height}")
                }) {
                Ok((_block_hash, header)) => header,
                Err(error) => {
                    return Ok(HeaderBatch {
                        headers,
                        fetch_error: Some(error.into()),
                    })
                }
            };

            if let Some((previous_height, previous_hash)) = previous {
                if previous_height.checked_add(1) == Some(block_height)
                    && header.prev_blockhash != previous_hash
                {
                    return Err(eyre::eyre!(
                        "Finalized block reorg detected for consumer {}: block at height {} builds on {}, expected hash at height {} is {}",
                        self.consumer_handle,
                        block_height,
                        header.prev_blockhash,
                        previous_height,
                        previous_hash
                    )
                    .into());
                }
            }

            previous = Some((block_height, header.block_hash()));
            headers.push((block_height, header));
        }

        Ok(HeaderBatch {
            headers,
            fetch_error: None,
        })
    }

    /// Persists the processed finalized height and block hash in the supplied
    /// transaction.
    pub async fn save_progress(
        &self,
        dbtx: DatabaseTransaction<'_>,
        block_height: u32,
        block_hash: BlockHash,
    ) -> Result<(), BridgeError> {
        self.db
            .upsert_finalized_block_progress(
                Some(dbtx),
                &self.consumer_handle,
                block_height,
                block_hash,
            )
            .await
    }

    /// Advances the in-memory cursor after the caller has committed block
    /// processing and progress persistence.
    pub fn record_processed(&mut self, block_height: u32, block_hash: BlockHash) {
        self.last_processed = Some((block_height, block_hash));
        self.next_finalized_height = block_height.saturating_add(1);
    }

    /// Verifies that the latest processed finalized block is still canonical.
    ///
    /// Cursors created without DB I/O hydrate progress here before polling.
    /// A hash mismatch is treated as unrecoverable.
    async fn ensure_latest_processed_block_is_still_canonical(
        &mut self,
    ) -> Result<(), BridgeError> {
        if self.last_processed.is_none() {
            let Some(progress) = self
                .db
                .get_finalized_block_progress(None, &self.consumer_handle)
                .await?
            else {
                if self.next_finalized_height == first_height_to_process(self.paramset) {
                    return Ok(());
                }
                return Err(eyre::eyre!(
                    "Missing finalized block cursor progress for consumer {}",
                    self.consumer_handle
                )
                .into());
            };

            let progress_next =
                next_height_after_processed(self.paramset, Some(progress.last_processed_height));
            if progress_next != self.next_finalized_height {
                return Err(eyre::eyre!(
                    "Finalized block cursor progress mismatch for consumer {}: cursor next height {}, persisted next height {}",
                    self.consumer_handle,
                    self.next_finalized_height,
                    progress_next
                )
                .into());
            }

            self.last_processed = Some((
                progress.last_processed_height,
                progress.last_processed_block_hash,
            ));
        }

        let (last_processed_height, last_processed_hash) =
            self.last_processed.expect("checked above");
        let current_hash = progress_block_hash(&self.rpc, last_processed_height).await?;

        if current_hash != last_processed_hash {
            let error = format!(
                "Finalized block reorg detected for consumer {} at height {}: stored hash {}, current hash {}",
                self.consumer_handle,
                last_processed_height,
                last_processed_hash,
                current_hash
            );
            return Err(eyre::eyre!("{error}").into());
        }

        Ok(())
    }
}

/// Fetches the canonical block hash used for progress persistence and reorg
/// checks.
async fn progress_block_hash(
    rpc: &ExtendedBitcoinRpc,
    height: u32,
) -> Result<BlockHash, BridgeError> {
    rpc.get_block_hash(height.into())
        .await
        .wrap_err_with(|| {
            format!("Failed to fetch block hash at finalized progress height {height}")
        })
        .map_err(Into::into)
}

/// Returns the first height that still needs to be processed.
///
/// The genesis-height block is the tip of the HCP genesis chain state, so a
/// cursor with no progress starts at `genesis_height + 1`.
fn next_height_after_processed(
    paramset: &ProtocolParamset,
    last_processed_height: Option<u32>,
) -> u32 {
    last_processed_height
        .filter(|height| *height >= paramset.genesis_height)
        .map(|height| height.saturating_add(1))
        .unwrap_or_else(|| first_height_to_process(paramset))
}

fn first_height_to_process(paramset: &ProtocolParamset) -> u32 {
    paramset.genesis_height.saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::{
        database::FinalizedBlockProgress,
        test::common::{
            create_regtest_rpc, create_test_config_with_thread_name, WithProcessCleanup,
        },
    };
    use bitcoin::hashes::Hash as _;

    #[test]
    fn fresh_cursor_starts_after_the_genesis_block() {
        let mut paramset = REGTEST_PARAMSET;
        paramset.genesis_height = 10;
        assert_eq!(next_height_after_processed(&paramset, None), 11);
        assert_eq!(next_height_after_processed(&paramset, Some(9)), 11);
        assert_eq!(next_height_after_processed(&paramset, Some(10)), 11);
        assert_eq!(next_height_after_processed(&paramset, Some(15)), 16);
    }

    struct CursorTest {
        config: crate::config::BridgeConfig,
        finality_depth: FinalityDepth,
        regtest: WithProcessCleanup,
        db: Database,
    }

    fn set_test_genesis_height(config: &mut crate::config::BridgeConfig, genesis_height: u32) {
        let mut paramset = *config.protocol_paramset();
        paramset.genesis_height = genesis_height;
        config.protocol_paramset = Box::leak(Box::new(paramset));
    }

    impl CursorTest {
        async fn new(genesis_height: u32, finality_depth: u32) -> Self {
            let mut config = create_test_config_with_thread_name().await;
            set_test_genesis_height(&mut config, genesis_height);
            let regtest = create_regtest_rpc(&mut config).await;
            let db = Database::new(&config).await.unwrap();
            Self {
                config,
                finality_depth: FinalityDepth::new(finality_depth).unwrap(),
                regtest,
                db,
            }
        }

        async fn cursor(&self, consumer_handle: &str) -> FinalizedBlockCursor {
            self.cursor_with_depth(consumer_handle, self.finality_depth)
                .await
        }

        async fn cursor_with_depth(
            &self,
            consumer_handle: &str,
            finality_depth: FinalityDepth,
        ) -> FinalizedBlockCursor {
            FinalizedBlockCursor::new(
                self.db.clone(),
                self.regtest.rpc().clone(),
                consumer_handle.to_string(),
                self.config.protocol_paramset(),
                finality_depth,
            )
            .await
            .unwrap()
        }

        async fn progress(&self, consumer_handle: &str) -> Option<FinalizedBlockProgress> {
            self.db
                .get_finalized_block_progress(None, consumer_handle)
                .await
                .unwrap()
        }

        async fn save_progress(&self, consumer_handle: &str, height: u32, block_hash: BlockHash) {
            self.db
                .upsert_finalized_block_progress(None, consumer_handle, height, block_hash)
                .await
                .unwrap();
        }
    }

    async fn next_header(cursor: &mut FinalizedBlockCursor) -> (u32, Header) {
        let finalized_tip = cursor.finalized_tip().await.unwrap().unwrap();
        cursor
            .next_headers_through(finalized_tip)
            .await
            .unwrap()
            .headers[0]
    }

    async fn save_processed(
        db: &Database,
        cursor: &mut FinalizedBlockCursor,
        height: u32,
        block_hash: BlockHash,
    ) {
        let mut dbtx = db.begin_transaction().await.unwrap();
        cursor
            .save_progress(&mut dbtx, height, block_hash)
            .await
            .unwrap();
        dbtx.commit().await.unwrap();
        cursor.record_processed(height, block_hash);
    }

    fn assert_is_reorg_error(err: BridgeError) {
        assert!(
            format!("{err:?}").contains("Finalized block reorg detected"),
            "unexpected error: {err:?}"
        );
    }

    async fn assert_reorg_error(cursor: &mut FinalizedBlockCursor) {
        assert_is_reorg_error(cursor.finalized_tip().await.unwrap_err());
    }

    #[tokio::test]
    async fn cursor_no_work_before_finality() {
        let test = CursorTest::new(1_000, 2).await;
        let mut cursor = test.cursor("test_no_work").await;
        assert!(cursor.finalized_tip().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn cursor_errors_when_next_header_does_not_build_on_last_processed() {
        let test = CursorTest::new(1, 1).await;
        let mut cursor = test.cursor("test_unlinked_header").await;
        let finalized_tip = cursor.finalized_tip().await.unwrap().unwrap();
        cursor.record_processed(2, BlockHash::all_zeros());
        assert_is_reorg_error(
            cursor
                .next_headers_through(finalized_tip)
                .await
                .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn cursor_returns_one_linked_batch_up_to_the_finalized_tip() {
        let test = CursorTest::new(1, 1).await;
        let mut cursor = test.cursor("test_linked_batch").await;
        let finalized_tip = cursor.finalized_tip().await.unwrap().unwrap();

        let batch = cursor.next_headers_through(finalized_tip).await.unwrap();
        assert!(batch.fetch_error.is_none());
        let headers = batch.headers;
        assert_eq!(headers.first().unwrap().0, 2);
        assert_eq!(
            headers.last().unwrap().0,
            finalized_tip.min(1 + MAX_HEADERS_PER_BATCH)
        );
        assert!(headers.windows(2).all(|pair| {
            pair[1].0 == pair[0].0 + 1 && pair[1].1.prev_blockhash == pair[0].1.block_hash()
        }));

        let (last_height, last_header) = *headers.last().unwrap();
        cursor.record_processed(last_height, last_header.block_hash());
        assert!(cursor
            .next_headers_through(last_height)
            .await
            .unwrap()
            .headers
            .is_empty());
    }

    #[tokio::test]
    async fn cursor_keeps_fetched_headers_when_rpc_fails_mid_batch() {
        let test = CursorTest::new(1, 1).await;
        let mut cursor = test.cursor("test_partial_batch").await;
        let chain_tip = test.regtest.rpc().get_current_chain_height().await.unwrap();
        cursor.next_finalized_height = chain_tip - 1;
        cursor.last_processed = None;

        // Heights above the chain tip do not exist, so `getblockhash` fails there.
        let batch = cursor.next_headers_through(chain_tip + 2).await.unwrap();
        let heights: Vec<u32> = batch.headers.iter().map(|(height, _)| *height).collect();
        assert_eq!(heights, vec![chain_tip - 1, chain_tip]);
        assert!(batch.fetch_error.is_some());
    }

    #[tokio::test]
    async fn cursor_processes_one_block_and_resumes() {
        let test = CursorTest::new(1, 2).await;
        let mut cursor = test.cursor("test_resume").await;
        let (height, header) = next_header(&mut cursor).await;

        assert_eq!(height, 2);
        save_processed(&test.db, &mut cursor, height, header.block_hash()).await;
        assert_eq!(
            test.progress("test_resume")
                .await
                .unwrap()
                .last_processed_height,
            2
        );

        let mut resumed_cursor = test.cursor("test_resume").await;
        let (height, _) = next_header(&mut resumed_cursor).await;
        assert_eq!(height, 3);
    }

    #[tokio::test]
    async fn cursor_does_not_persist_progress_until_saved() {
        let test = CursorTest::new(1, 2).await;
        let mut cursor = test.cursor("test_no_persist_before_save").await;
        let (height, header) = next_header(&mut cursor).await;

        assert!(test.progress("test_no_persist_before_save").await.is_none());
        save_processed(&test.db, &mut cursor, height, header.block_hash()).await;

        assert_eq!(
            test.progress("test_no_persist_before_save")
                .await
                .unwrap()
                .last_processed_height,
            height
        );
    }

    #[tokio::test]
    async fn cursor_errors_on_in_memory_finalized_reorg_mismatch() {
        let test = CursorTest::new(1, 1).await;
        let mut cursor = test.cursor("test_reorg").await;
        cursor.next_finalized_height = 2;
        cursor.last_processed = Some((1, BlockHash::all_zeros()));
        assert_reorg_error(&mut cursor).await;
    }

    #[tokio::test]
    async fn cursor_errors_on_persisted_finalized_reorg_mismatch() {
        let test = CursorTest::new(1, 1).await;
        test.save_progress("test_persisted_reorg", 1, BlockHash::all_zeros())
            .await;
        assert_reorg_error(&mut test.cursor("test_persisted_reorg").await).await;
    }

    /// A node that restarts with a deeper finality depth keeps its progress and waits until the
    /// blocks after it are final under the new depth.
    #[tokio::test]
    async fn cursor_waits_after_the_finality_depth_increases() {
        let test = CursorTest::new(1, 2).await;
        let rpc = test.regtest.rpc();
        let tip = rpc.get_current_chain_height().await.unwrap();
        let processed = tip - 1;
        test.save_progress(
            "test_deeper_finality",
            processed,
            rpc.get_block_hash(processed.into()).await.unwrap(),
        )
        .await;
        assert!(test
            .cursor("test_deeper_finality")
            .await
            .finalized_tip()
            .await
            .unwrap()
            .is_none());

        let deeper = FinalityDepth::new(5).unwrap();
        let mut cursor = test.cursor_with_depth("test_deeper_finality", deeper).await;
        assert!(cursor.finalized_tip().await.unwrap().is_none());

        // The next block is the old tip, final under depth 5 once it has 5 confirmations.
        rpc.mine_blocks(3).await.unwrap();
        assert!(cursor.finalized_tip().await.unwrap().is_none());
        rpc.mine_blocks(1).await.unwrap();
        assert_eq!(cursor.finalized_tip().await.unwrap(), Some(processed + 1));
        assert_eq!(next_header(&mut cursor).await.0, processed + 1);
    }

    /// A node that restarts with a shallower finality depth resumes from its progress and goes up
    /// to the higher finalized tip.
    #[tokio::test]
    async fn cursor_catches_up_after_the_finality_depth_decreases() {
        let test = CursorTest::new(1, 5).await;
        let rpc = test.regtest.rpc();
        let tip = rpc.get_current_chain_height().await.unwrap();
        let processed = tip - 4;
        test.save_progress(
            "test_shallower_finality",
            processed,
            rpc.get_block_hash(processed.into()).await.unwrap(),
        )
        .await;
        assert!(test
            .cursor("test_shallower_finality")
            .await
            .finalized_tip()
            .await
            .unwrap()
            .is_none());

        let shallower = FinalityDepth::new(1).unwrap();
        let mut cursor = test
            .cursor_with_depth("test_shallower_finality", shallower)
            .await;
        assert_eq!(cursor.finalized_tip().await.unwrap(), Some(tip));
        let batch = cursor.next_headers_through(tip).await.unwrap();
        assert_eq!(
            batch
                .headers
                .iter()
                .map(|(height, _)| *height)
                .collect::<Vec<_>>(),
            (processed + 1..=tip).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn cursor_checks_persisted_hash_before_finality_gate() {
        let test = CursorTest::new(1, 10_000).await;
        test.save_progress(
            "test_persisted_reorg_before_finality",
            1,
            BlockHash::all_zeros(),
        )
        .await;
        assert_reorg_error(&mut test.cursor("test_persisted_reorg_before_finality").await).await;
    }
}
