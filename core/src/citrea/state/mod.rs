//! Verified access to Citrea bridge state.

mod checkpoint;
mod contract_state;

use std::time::Duration;

use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use tonic::async_trait;

use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::task::{Task, TaskVariant};
use clementine_config::FinalityDepth;
use clementine_extended_rpc::ExtendedBitcoinRpc;

pub(crate) use checkpoint::VerifiedL2Checkpoint;
pub(crate) use contract_state::VerifiedBridgeState;

/// How often [`RefreshCitreaCheckpoint`] refreshes the persisted latest verified L2 checkpoint.
pub(crate) const CITREA_CHECKPOINT_REFRESH_INTERVAL: Duration = if cfg!(test) {
    Duration::from_secs(5)
} else {
    Duration::from_secs(60 * 60)
};

/// Resolves requested Citrea state directly from verified checkpoints and storage proofs.
#[derive(Clone, Debug)]
pub(crate) struct CitreaStateResolver<C: CitreaClientT> {
    client: C,
    bitcoin_rpc: ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
    db: Option<Database>,
}

impl<C: CitreaClientT> CitreaStateResolver<C> {
    pub(crate) fn new(
        client: C,
        bitcoin_rpc: ExtendedBitcoinRpc,
        config: &BridgeConfig,
        db: Option<Database>,
    ) -> Self {
        Self {
            client,
            bitcoin_rpc,
            paramset: config.protocol_paramset(),
            finality_depth: config.finality_depth,
            db,
        }
    }

    /// Resolves the newest available checkpoint up to the finalized Bitcoin tip. Never falls back
    /// to a cached checkpoint. Also persists it when a database is configured; a failed write is
    /// only logged, because the checkpoint is verified either way.
    pub(crate) async fn latest_checkpoint(&self) -> Result<VerifiedL2Checkpoint, BridgeError> {
        let checkpoint = self.fetch_latest_checkpoint().await?;
        if let Err(error) = self.persist_checkpoint(&checkpoint).await {
            tracing::warn!(
                l1_height = checkpoint.l1_height,
                error = %error,
                "Failed to persist the latest verified Citrea L2 checkpoint"
            );
        }
        Ok(checkpoint)
    }

    async fn fetch_latest_checkpoint(&self) -> Result<VerifiedL2Checkpoint, BridgeError> {
        checkpoint::latest_available(
            &self.client,
            &self.bitcoin_rpc,
            self.paramset,
            self.finality_depth,
        )
        .await
    }

    /// Persists `checkpoint` when a database is configured. The stored row moves back only if it
    /// is no longer final on Bitcoin under the current finality depth, for example after the
    /// depth was raised, so that the newest usable checkpoint is kept.
    async fn persist_checkpoint(
        &self,
        checkpoint: &VerifiedL2Checkpoint,
    ) -> Result<(), BridgeError> {
        let Some(db) = &self.db else {
            return Ok(());
        };
        if let Some(stored) = db.get_latest_verified_l2_checkpoint(None).await? {
            if stored.l1_height > checkpoint.l1_height
                && !checkpoint::is_final(&self.bitcoin_rpc, self.finality_depth, &stored).await?
            {
                db.replace_latest_verified_l2_checkpoint(None, &stored, checkpoint)
                    .await?;
            }
        }
        // If another writer changed the stale row first, the replace above does nothing, and
        // this still moves an older row forward to `checkpoint`.
        db.upsert_latest_verified_l2_checkpoint(None, checkpoint)
            .await
    }

    /// Resolves the newest verified checkpoint that is final under the current finality depth:
    /// the one from the LCP, or the persisted one if it is newer or the LCP is unavailable.
    ///
    /// Use only on paths where reading an older verified state root is safe (immutable
    /// withdrawals, operator collateral, and deposit contract checks).
    pub(crate) async fn latest_or_cached_checkpoint(
        &self,
    ) -> Result<VerifiedL2Checkpoint, BridgeError> {
        let fresh = self.latest_checkpoint().await;
        let newer_than = fresh.as_ref().ok().map(|checkpoint| checkpoint.l1_height);
        let cached = self
            .final_cached_checkpoint(newer_than)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(error = %error, "Failed to check the persisted Citrea L2 checkpoint");
                None
            });
        match (fresh, cached) {
            (Ok(fresh), Some(cached)) => {
                tracing::warn!(
                    fresh_l1_height = fresh.l1_height,
                    cached_l1_height = cached.l1_height,
                    "Persisted Citrea L2 checkpoint is newer than the LCP's; using the persisted checkpoint"
                );
                Ok(cached)
            }
            (Ok(fresh), None) => Ok(fresh),
            (Err(fresh_error), Some(cached)) => {
                tracing::warn!(
                    l1_height = cached.l1_height,
                    l2_height = cached.l2_height,
                    error = %fresh_error,
                    "Citrea LCP unavailable; falling back to latest verified L2 checkpoint"
                );
                Ok(cached)
            }
            (Err(fresh_error), None) => Err(fresh_error),
        }
    }

    /// The persisted checkpoint, if it is newer than `newer_than` and its Bitcoin block is final
    /// and still on the best chain.
    async fn final_cached_checkpoint(
        &self,
        newer_than: Option<u32>,
    ) -> Result<Option<VerifiedL2Checkpoint>, BridgeError> {
        let Some(db) = &self.db else {
            return Ok(None);
        };
        let Some(cached) = db.get_latest_verified_l2_checkpoint(None).await? else {
            return Ok(None);
        };
        if newer_than.is_some_and(|height| cached.l1_height <= height) {
            return Ok(None);
        }
        if !checkpoint::is_final(&self.bitcoin_rpc, self.finality_depth, &cached).await? {
            tracing::warn!(
                l1_height = cached.l1_height,
                "Persisted Citrea L2 checkpoint is not final on Bitcoin; ignoring it"
            );
            return Ok(None);
        }
        Ok(Some(cached))
    }

    pub(crate) async fn latest_bridge_state(
        &self,
        index: u32,
    ) -> Result<VerifiedBridgeState, BridgeError> {
        let checkpoint = self.latest_or_cached_checkpoint().await?;
        // Backyard retries OptimisticPayout only on this exact message with code `Internal`.
        contract_state::state_at_index(&self.client, &checkpoint, index)
            .await?
            .ok_or_else(|| eyre::eyre!("Withdrawal utxo is not set for deposit {index}").into())
    }

    /// Resolves Bridge state against an already verified checkpoint.
    pub(crate) async fn bridge_state_at_checkpoint(
        &self,
        checkpoint: &VerifiedL2Checkpoint,
        index: u32,
    ) -> Result<VerifiedBridgeState, BridgeError> {
        contract_state::state_at_index(&self.client, checkpoint, index)
            .await?
            .ok_or_else(|| eyre::eyre!("Bridge withdrawal index {index} does not exist").into())
    }

    /// Resolves the withdrawal associated with `move_txid` at the requested L1 checkpoint.
    pub(crate) async fn bridge_state_for_move_at_l1_height(
        &self,
        move_txid: Txid,
        l1_height: u32,
    ) -> Result<Option<VerifiedBridgeState>, BridgeError> {
        let checkpoint =
            checkpoint::at_l1_height(&self.client, &self.bitcoin_rpc, self.paramset, l1_height)
                .await?;
        contract_state::state_for_move(&self.client, &checkpoint, move_txid).await
    }

    /// Resolves `operator_key`'s registered collateral outpoint via a verified LCP storage proof.
    pub(crate) async fn verified_operator_collateral(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<OutPoint, BridgeError> {
        let checkpoint = self.latest_or_cached_checkpoint().await?;
        contract_state::operator_collateral(&self.client, &checkpoint, operator_key)
            .await?
            .ok_or_else(|| {
                eyre::eyre!(
                    "ClementineActors has no collateral outpoint for operator {operator_key}"
                )
                .into()
            })
    }
}

/// Periodically verifies and persists the latest Citrea L2 checkpoint so every actor keeps a warm
/// verified checkpoint for when the LCP is unavailable or behind.
#[derive(Clone, Debug)]
pub(crate) struct RefreshCitreaCheckpoint<C: CitreaClientT> {
    resolver: CitreaStateResolver<C>,
}

impl<C: CitreaClientT> RefreshCitreaCheckpoint<C> {
    pub(crate) fn new(
        client: C,
        bitcoin_rpc: ExtendedBitcoinRpc,
        config: &BridgeConfig,
        db: Database,
    ) -> Self {
        Self {
            resolver: CitreaStateResolver::new(client, bitcoin_rpc, config, Some(db)),
        }
    }
}

#[async_trait]
impl<C: CitreaClientT> Task for RefreshCitreaCheckpoint<C> {
    const VARIANT: TaskVariant = TaskVariant::CitreaCheckpointRefresh;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        let checkpoint = self.resolver.fetch_latest_checkpoint().await?;
        self.resolver.persist_checkpoint(&checkpoint).await?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
