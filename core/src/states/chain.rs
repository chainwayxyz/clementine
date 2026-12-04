use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use bitcoin::Block;
use bitcoin::{BlockHash, OutPoint, Txid};
use clementine_errors::BridgeError;

use clementine_extended_rpc::{ConfirmedSpend, ExtendedBitcoinRpc};

/// What one machine can see of the chain during one pass.
///
/// It holds the finalized spender of every outpoint that machine watches, and the finalized
/// height the scan covered. A handler asks this instead of reading a block.
#[derive(Debug, Clone)]
pub struct ChainView {
    finalized_height: u32,
    spends: HashMap<OutPoint, ConfirmedSpend>,
}

impl ChainView {
    /// Highest finalized height this view covers.
    pub fn finalized_height(&self) -> u32 {
        self.finalized_height
    }

    /// The finalized spender of `outpoint`.
    ///
    /// `None` means no spender at or below `finalized_height`. A spend in the mempool, and a
    /// spend in a higher block, both read as `None`.
    pub fn spend(&self, outpoint: &OutPoint) -> Option<&ConfirmedSpend> {
        self.spends.get(outpoint)
    }
}

#[cfg(test)]
impl ChainView {
    /// Index of every spend in `blocks`, for tests that describe the chain as blocks.
    pub fn from_blocks(blocks: &[(u32, Block)], finalized_height: u32) -> Self {
        let mut spends = HashMap::new();
        for (height, block) in blocks {
            if *height > finalized_height {
                continue;
            }
            for tx in &block.txdata {
                let tx = Arc::new(tx.clone());
                let spend = ConfirmedSpend::new(tx.compute_txid(), *height, tx)
                    .expect("txid is computed from the same transaction");
                for input in &spend.tx().input {
                    if input.previous_output == OutPoint::null() {
                        continue;
                    }
                    spends.insert(input.previous_output, spend.clone());
                }
            }
        }
        Self {
            finalized_height,
            spends,
        }
    }
}

/// Every finalized spend this manager has learned, kept across polls.
///
/// A spend at or below a finalized height is immutable, so an answer here is never asked for a
/// second time. A poll that fails part way keeps what it already paid for, and a poll on an
/// unchanged chain costs no request at all.
pub struct SpendCache {
    rpc: ExtendedBitcoinRpc,
    spends: HashMap<OutPoint, ConfirmedSpend>,
    /// Outpoints with no spender at or below `unspent_at`. Discarded when the finalized height
    /// moves, because a higher one can answer differently.
    unspent: HashSet<OutPoint>,
    unspent_at: u32,
}

impl std::fmt::Debug for SpendCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendCache")
            .field("spends", &self.spends.len())
            .field("unspent", &self.unspent.len())
            .field("unspent_at", &self.unspent_at)
            .finish_non_exhaustive()
    }
}

/// One `gettxspendingprevout` covers this many unanswered outpoints.
const SPEND_QUERY_CHUNK: usize = 2_000;

impl SpendCache {
    pub fn new(rpc: ExtendedBitcoinRpc) -> Self {
        Self {
            rpc,
            spends: HashMap::new(),
            unspent: HashSet::new(),
            unspent_at: 0,
        }
    }

    /// Makes the cache able to answer for every outpoint in `watched`, as of `finalized_height`.
    ///
    /// Records unspent answers as soon as the metadata returns, then fetches each distinct
    /// spending transaction and inserts its outpoints before asking for the next body.
    pub async fn resolve(
        &mut self,
        finalized_height: u32,
        watched: &[OutPoint],
    ) -> Result<(), BridgeError> {
        // Only the negative answers expire. A confirmed spend is kept, because once a block has
        // been `finality_depth` deep we assume it is never reorged out — the assumption this
        // codebase makes everywhere it acts on a finalized height.
        if finalized_height != self.unspent_at {
            self.unspent.clear();
            self.unspent_at = finalized_height;
        }

        let mut seen = HashSet::new();
        let unanswered: Vec<OutPoint> = watched
            .iter()
            .copied()
            .filter(|outpoint| {
                seen.insert(*outpoint)
                    && !self.spends.contains_key(outpoint)
                    && !self.unspent.contains(outpoint)
            })
            .collect();

        for chunk in unanswered.chunks(SPEND_QUERY_CHUNK) {
            let refs = self
                .rpc
                .confirmed_spender_refs(chunk, Some(finalized_height))
                .await?;

            let mut groups: HashMap<(Txid, BlockHash), (u32, Vec<OutPoint>)> = HashMap::new();
            for outpoint in chunk {
                match refs.get(outpoint) {
                    Some(spender) => groups
                        .entry((spender.txid, spender.blockhash))
                        .or_insert((spender.height, Vec::new()))
                        .1
                        .push(*outpoint),
                    None => {
                        self.unspent.insert(*outpoint);
                    }
                }
            }

            for ((txid, blockhash), (height, outpoints)) in groups {
                let spend = self
                    .rpc
                    .confirmed_spend(txid, height, blockhash, &outpoints)
                    .await?;
                for outpoint in outpoints {
                    self.spends.insert(outpoint, spend.clone());
                }
            }
        }
        Ok(())
    }

    /// What one machine can see, for the outpoints it watches. All must be resolved.
    ///
    /// A cached spend above the current finalized height is held back rather than dropped, so a
    /// tip that moves backwards hides it until the height recovers, without costing a re-query.
    pub fn view_of(&self, outpoints: &[OutPoint]) -> ChainView {
        debug_assert!(
            outpoints.iter().all(|outpoint| {
                self.spends.contains_key(outpoint) || self.unspent.contains(outpoint)
            }),
            "view_of called before resolve"
        );
        ChainView {
            finalized_height: self.unspent_at,
            spends: outpoints
                .iter()
                .filter_map(|outpoint| {
                    self.spends
                        .get(outpoint)
                        .filter(|spend| spend.height() <= self.unspent_at)
                        .map(|spend| (*outpoint, spend.clone()))
                })
                .collect(),
        }
    }

    /// Drops answers for outpoints that no machine watches any more.
    pub fn retain_watched(&mut self, watched: &HashSet<OutPoint>) {
        self.spends.retain(|outpoint, _| watched.contains(outpoint));
        self.unspent.retain(|outpoint| watched.contains(outpoint));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};
    use bitcoin::{Amount, Transaction};
    use bitcoincore_rpc::json::CreateRawTransactionInput;
    use bitcoincore_rpc::RpcApi;
    use std::collections::HashMap;
    use std::sync::Arc;

    async fn signed_wallet_spend(
        rpc: &ExtendedBitcoinRpc,
        prevouts: &[OutPoint],
        value: Amount,
    ) -> Transaction {
        let address = rpc.get_new_wallet_address().await.unwrap();
        let mut outputs = HashMap::new();
        outputs.insert(address.to_string(), value);
        let inputs: Vec<CreateRawTransactionInput> = prevouts
            .iter()
            .map(|prevout| CreateRawTransactionInput {
                txid: prevout.txid,
                vout: prevout.vout,
                sequence: None,
                weight: None,
            })
            .collect();
        let raw_tx = rpc
            .create_raw_transaction(&inputs, &outputs, None, Some(false))
            .await
            .unwrap();
        let signed = rpc
            .sign_raw_transaction_with_wallet(&raw_tx, None, None)
            .await
            .unwrap();
        assert!(
            signed.complete,
            "wallet failed to sign: {:?}",
            signed.errors
        );
        signed.transaction().unwrap()
    }

    /// One transaction that spends several watched outpoints is fetched once and shared.
    ///
    /// `confirmed_spend` builds a fresh `Arc` per call, so one shared pointer across all three
    /// outpoints is proof that only one body was fetched.
    #[tokio::test]
    async fn resolve_fetches_one_shared_body() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let address = rpc.get_new_wallet_address().await.unwrap();
        let amount = Amount::from_sat(100_000);

        let first = rpc.send_to_address(&address, amount).await.unwrap();
        let second = rpc.send_to_address(&address, amount).await.unwrap();
        let third = rpc.send_to_address(&address, amount).await.unwrap();
        rpc.mine_blocks(1).await.unwrap();

        let spend =
            signed_wallet_spend(&rpc, &[first, second, third], Amount::from_sat(250_000)).await;
        rpc.send_raw_transaction(&spend).await.unwrap();
        rpc.mine_blocks(1).await.unwrap();
        let height = rpc.get_current_chain_height().await.unwrap();

        let mut cache = SpendCache::new(rpc.clone());
        cache
            .resolve(height, &[first, second, third])
            .await
            .unwrap();

        let view = cache.view_of(&[first, second, third]);
        let shared = view.spend(&first).unwrap().tx_arc();
        assert!(Arc::ptr_eq(shared, view.spend(&second).unwrap().tx_arc()));
        assert!(Arc::ptr_eq(shared, view.spend(&third).unwrap().tx_arc()));
        assert_eq!(view.spend(&first).unwrap().txid(), spend.compute_txid());
    }
}
