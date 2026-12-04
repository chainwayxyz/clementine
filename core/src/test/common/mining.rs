//! Block mining helpers that keep the test actors in sync.

use async_trait::async_trait;
use bitcoincore_rpc::RpcApi;
use clementine_extended_rpc::{BitcoinRPCError, ExtendedBitcoinRpc};
use eyre::Context;
use std::collections::{HashMap, HashSet};

type Result<T> = std::result::Result<T, BitcoinRPCError>;

pub const MINE_BLOCK_COUNT: u64 = 1;
const MINE_BLOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);

/// Copies `source`'s current mempool transactions (including 1p1c V3 packages) into `target`
/// before disconnecting the two nodes, so the simulated reorg replaces block hashes and forks
/// in-flight follow-ups without censoring transactions that were already broadcast before the fork.
async fn sync_mempool_to_peer(
    source: &ExtendedBitcoinRpc,
    target: &ExtendedBitcoinRpc,
) -> Result<()> {
    let txids = source
        .get_raw_mempool()
        .await
        .wrap_err("Failed to query source mempool")?;
    if txids.is_empty() {
        return Ok(());
    }

    let mut entries = Vec::with_capacity(txids.len());
    for txid in &txids {
        let Ok(entry) = source.get_mempool_entry(txid).await else {
            continue;
        };
        let Ok(tx) = source.get_raw_transaction(txid, None).await else {
            continue;
        };
        entries.push((*txid, entry, tx));
    }

    let by_txid: HashMap<bitcoin::Txid, &bitcoin::Transaction> =
        entries.iter().map(|(txid, _, tx)| (*txid, tx)).collect();
    let mut packaged = HashSet::new();

    for (txid, entry, child_tx) in &entries {
        if entry.depends.len() == 1 {
            let parent_txid = entry.depends[0];
            if let Some(parent_tx) = by_txid.get(&parent_txid) {
                let _ = target
                    .submit_package(&[*parent_tx, child_tx], Some(bitcoin::Amount::ZERO), None)
                    .await;
                packaged.insert(parent_txid);
                packaged.insert(*txid);
            }
        }
    }

    entries.sort_by_key(|(_, entry, _)| entry.ancestor_count);
    for (txid, _, tx) in &entries {
        if !packaged.contains(txid) {
            let _ = target.send_raw_transaction(tx).await;
        }
    }

    Ok(())
}

/// Extension trait for test-only RPC methods that depend on core test infrastructure.
#[async_trait]
pub trait TestRpcExtensions {
    /// A helper fn to safely mine blocks while waiting for all actors to be synced.
    async fn mine_blocks_while_synced<C: crate::citrea::CitreaClientT>(
        &self,
        block_num: u64,
        actors: &crate::test::common::test_actors::TestActors<C>,
        e2e: Option<&crate::test::common::citrea::CitreaE2EData<'_>>,
    ) -> Result<Vec<bitcoin::BlockHash>>;
}

#[async_trait]
impl TestRpcExtensions for ExtendedBitcoinRpc {
    async fn mine_blocks_while_synced<C: crate::citrea::CitreaClientT>(
        &self,
        block_num: u64,
        actors: &crate::test::common::test_actors::TestActors<C>,
        e2e: Option<&crate::test::common::citrea::CitreaE2EData<'_>>,
    ) -> Result<Vec<bitcoin::BlockHash>> {
        match e2e {
            Some(e2e) if e2e.bitcoin_nodes.iter().count() > 1 => {
                use bitcoin::secp256k1::rand::{thread_rng, Rng};
                let reorg_blocks =
                    thread_rng().gen_range(0..u64::from(e2e.config.finality_depth.get()));
                if reorg_blocks == 0 {
                    let mut mined_blocks = Vec::new();
                    while mined_blocks.len() < block_num as usize {
                        crate::test::common::wait_until_ready_to_mine(self, actors).await?;
                        let num_mine_blocks = std::cmp::min(
                            MINE_BLOCK_COUNT,
                            block_num.saturating_sub(mined_blocks.len() as u64),
                        );
                        mined_blocks.extend(self.mine_blocks(num_mine_blocks).await?);
                    }
                    return Ok(mined_blocks);
                }

                let da0 = e2e.bitcoin_rpcs.first().expect("node 0 should exist");
                let da1 = e2e.bitcoin_rpcs.get(1).expect("node 1 should exist");
                crate::test::common::wait_until_ready_to_mine(self, actors).await?;
                sync_mempool_to_peer(da0, da1).await?;

                e2e.bitcoin_nodes
                    .disconnect_nodes()
                    .await
                    .map_err(|e| eyre::eyre!("Failed to disconnect nodes: {}", e))?;

                let mut mined_blocks = Vec::new();
                while mined_blocks.len() < reorg_blocks as usize {
                    crate::test::common::wait_until_ready_to_mine(self, actors).await?;
                    let num_mine_blocks = std::cmp::min(
                        MINE_BLOCK_COUNT,
                        reorg_blocks.saturating_sub(mined_blocks.len() as u64),
                    );
                    da0.mine_blocks(num_mine_blocks)
                        .await
                        .wrap_err("Failed to generate blocks")?;
                    let new_blocks = da1
                        .mine_blocks(num_mine_blocks)
                        .await
                        .wrap_err("Failed to generate blocks")?;
                    mined_blocks.extend(new_blocks);
                }
                mined_blocks.extend(
                    da1.mine_blocks(1)
                        .await
                        .wrap_err("Failed to generate blocks")?,
                );
                // Bitcoind wallet RPC can be briefly unreachable after disconnect+mine.
                let mut connect_err = None;
                for _ in 0..10 {
                    match e2e.bitcoin_nodes.connect_nodes().await {
                        Ok(()) => {
                            connect_err = None;
                            break;
                        }
                        Err(e) => {
                            connect_err = Some(e);
                            tokio::time::sleep(MINE_BLOCK_POLL_INTERVAL).await;
                        }
                    }
                }
                if let Some(e) = connect_err {
                    return Err(eyre::eyre!("Failed to connect nodes: {e}").into());
                }
                e2e.bitcoin_nodes
                    .wait_for_sync(None)
                    .await
                    .map_err(|e| eyre::eyre!("Failed to wait for sync: {}", e))?;
                while mined_blocks.len() != (reorg_blocks + block_num + 1) as usize {
                    crate::test::common::wait_until_ready_to_mine(self, actors).await?;
                    let num_mine_blocks = std::cmp::min(
                        MINE_BLOCK_COUNT,
                        (reorg_blocks + block_num + 1).saturating_sub(mined_blocks.len() as u64),
                    );
                    mined_blocks.extend(self.mine_blocks(num_mine_blocks).await?);
                }
                Ok(mined_blocks)
            }
            _ => {
                let mut mined_blocks = Vec::new();
                while mined_blocks.len() < block_num as usize {
                    crate::test::common::wait_until_ready_to_mine(self, actors).await?;
                    let num_mine_blocks = std::cmp::min(
                        MINE_BLOCK_COUNT,
                        block_num.saturating_sub(mined_blocks.len() as u64),
                    );
                    let new_blocks = self.mine_blocks(num_mine_blocks).await?;
                    mined_blocks.extend(new_blocks);
                }
                Ok(mined_blocks)
            }
        }
    }
}
