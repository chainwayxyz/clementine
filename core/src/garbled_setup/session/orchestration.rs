use std::collections::VecDeque;
use std::future::Future;

use bitcoin::secp256k1::XOnlyPublicKey;
use futures::stream::{FuturesUnordered, StreamExt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GarbledSetupPairWork {
    pub(crate) operator_index: usize,
    pub(crate) watchtower_index: usize,
    pub(crate) operator_xonly_pk: XOnlyPublicKey,
    pub(crate) watchtower_xonly_pk: XOnlyPublicKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarbledSetupPairRunResult {
    pub operator_xonly_pk: XOnlyPublicKey,
    pub watchtower_xonly_pk: XOnlyPublicKey,
    pub result: Result<GarbledSetupPairSuccess, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarbledSetupPairSuccess {
    pub completed_circuit_generated_tx_hex: String,
    pub warning: Option<String>,
}

pub(crate) async fn run_pair_work_with_limits<F, Fut>(
    pairs: Vec<GarbledSetupPairWork>,
    operator_count: usize,
    watchtower_count: usize,
    per_entity_limit: usize,
    run_pair: F,
) -> Vec<GarbledSetupPairRunResult>
where
    F: Fn(GarbledSetupPairWork) -> Fut + Clone,
    Fut: Future<Output = Result<GarbledSetupPairSuccess, String>>,
{
    let mut pending = VecDeque::from(pairs);
    let mut running = FuturesUnordered::new();
    let mut operator_running = vec![0usize; operator_count];
    let mut watchtower_running = vec![0usize; watchtower_count];
    let mut pair_results = Vec::new();

    while !pending.is_empty() || !running.is_empty() {
        let mut blocked = VecDeque::new();
        while let Some(pair) = pending.pop_front() {
            if operator_running[pair.operator_index] < per_entity_limit
                && watchtower_running[pair.watchtower_index] < per_entity_limit
            {
                operator_running[pair.operator_index] += 1;
                watchtower_running[pair.watchtower_index] += 1;
                running.push({
                    let run_pair = run_pair.clone();
                    async move {
                        let result = run_pair(pair).await;
                        (
                            pair.operator_index,
                            pair.watchtower_index,
                            GarbledSetupPairRunResult {
                                operator_xonly_pk: pair.operator_xonly_pk,
                                watchtower_xonly_pk: pair.watchtower_xonly_pk,
                                result,
                            },
                        )
                    }
                });
            } else {
                blocked.push_back(pair);
            }
        }

        pending = blocked;

        if let Some((operator_index, watchtower_index, result)) = running.next().await {
            operator_running[operator_index] -= 1;
            watchtower_running[watchtower_index] -= 1;
            pair_results.push(result);
        }
    }

    pair_results
}
