use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use bitcoin::{BlockHash, Txid};
use clementine_errors::BridgeError;
use clementine_extended_rpc::{ActiveBlockInfo, ExtendedBitcoinRpc};
use eyre::eyre;
use tx_sender_types::{
    ActivationBlocker, ActivationBlockerReason, ActivationState, BitcoinTxStatus, TrackRequest,
    TrackResponse, TrackStatus, TxStatus,
};

use crate::confirmations::{get_tx_status_cached, TxChainStatus};
use crate::db::tx_sender::TryToSendTrackingRow;
use crate::{FeePayingType, TxSender, TxSenderDb};
#[cfg(feature = "citrea")]
use tx_sender_types::{CommitRevealKind, CommitRevealStatus, RevealStatus};

/// Send errors of the latest send pass by try_to_send id, kept in memory only.
///
/// Each pass replaces all entries, so a transaction that the latest pass sent without an error,
/// or did not try, has no entry.
#[derive(Clone, Debug, Default)]
pub(crate) struct LastSendErrors(Arc<Mutex<HashMap<u32, String>>>);

impl LastSendErrors {
    pub(crate) fn get(&self, try_to_send_id: u32) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&try_to_send_id)
            .cloned()
    }

    pub(crate) fn replace(&self, errors: HashMap<u32, String>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = errors;
    }
}

#[derive(Clone, Debug)]
pub struct TxSenderTracker {
    db: TxSenderDb,
    rpc: ExtendedBitcoinRpc,
    finality_depth: u32,
    last_errors: LastSendErrors,
}

struct TrackingContext<'a> {
    tracker: &'a TxSenderTracker,
    current_tip_height: u32,
    tx_cache: HashMap<Txid, TxChainStatus>,
    block_cache: HashMap<BlockHash, Option<ActiveBlockInfo>>,
}

impl<'a> TrackingContext<'a> {
    async fn new(tracker: &'a TxSenderTracker) -> Result<Self, BridgeError> {
        Ok(Self {
            tracker,
            current_tip_height: tracker
                .rpc
                .get_current_chain_height()
                .await
                .map_err(|e| BridgeError::Eyre(e.into()))?,
            tx_cache: HashMap::new(),
            block_cache: HashMap::new(),
        })
    }

    async fn tx_chain_status(&mut self, txid: Txid) -> Result<TxChainStatus, BridgeError> {
        get_tx_status_cached(
            &self.tracker.rpc,
            &mut self.tx_cache,
            &mut self.block_cache,
            txid,
        )
        .await
    }

    async fn bitcoin_tx_status(&mut self, txid: Txid) -> Result<BitcoinTxStatus, BridgeError> {
        let status = self.tx_chain_status(txid).await?;
        Ok(BitcoinTxStatus {
            txid: txid.to_string(),
            mined_at_height: status.mined_at_height(),
            in_mempool: matches!(status, TxChainStatus::InMempool),
        })
    }

    fn is_mined_height_finalized(&self, mined_at_height: Option<u32>) -> bool {
        mined_at_height.is_some_and(|height| {
            self.current_tip_height
                .saturating_add(1)
                .saturating_sub(height)
                >= self.tracker.finality_depth
        })
    }

    #[cfg(feature = "citrea")]
    fn is_active_chain_mined(&self, track: &TxStatus) -> bool {
        Txid::from_str(&track.tx_info.txid)
            .ok()
            .and_then(|txid| self.tx_cache.get(&txid))
            .is_some_and(|status| status.mined_at_height().is_some())
    }
}

impl TxSenderTracker {
    pub async fn track_request(&self, request: TrackRequest) -> Result<TrackResponse, BridgeError> {
        let mut ctx = TrackingContext::new(self).await?;
        match request {
            TrackRequest::TryToSend { try_to_send_id } => Ok(TrackResponse::Transaction(
                self.build_submission_status_by_id(&mut ctx, try_to_send_id)
                    .await?,
            )),
            TrackRequest::ByTxid { txid } => Ok(TrackResponse::Transaction(
                self.build_submission_status_by_txid(&mut ctx, &txid)
                    .await?,
            )),
            #[cfg(feature = "citrea")]
            TrackRequest::CommitReveal { insertion_id } => Ok(TrackResponse::CommitReveal(
                self.build_commit_reveal_status(&mut ctx, insertion_id)
                    .await?,
            )),
        }
    }

    async fn build_submission_status(
        &self,
        ctx: &mut TrackingContext<'_>,
        row: TryToSendTrackingRow,
    ) -> Result<TxStatus, BridgeError> {
        let try_to_send_id = row.id;

        let tx_info = self
            .select_submission_tx_info(ctx, try_to_send_id, &row)
            .await?;
        let tx_chain_status = ctx
            .tx_chain_status(Txid::from_str(&tx_info.txid).map_err(|e| {
                BridgeError::Eyre(eyre!("Invalid tracked txid {}: {e}", tx_info.txid))
            })?)
            .await?;
        let fee_payer_rows = self
            .db
            .list_fee_payer_tracking_rows(None, try_to_send_id)
            .await?;
        let mut fee_payer_tx_infos = Vec::new();
        for fee_payer in fee_payer_rows {
            let mut fee_payer_tx_info = ctx.bitcoin_tx_status(fee_payer.txid).await?;
            fee_payer_tx_info.mined_at_height = fee_payer_tx_info
                .mined_at_height
                .or(fee_payer.mined_at_height);
            fee_payer_tx_infos.push(fee_payer_tx_info);
        }

        let activation = self.build_activation_state(ctx, try_to_send_id).await?;

        let status = if row.input_spent_at_height.is_some() {
            if row.is_finalized {
                TrackStatus::Cancelled
            } else {
                TrackStatus::InProgress
            }
        } else if ctx.is_mined_height_finalized(tx_chain_status.mined_at_height())
            || row.is_finalized
        {
            TrackStatus::Finalized
        } else if tx_info.mined_at_height.is_some() || row.mined_at_height.is_some() {
            TrackStatus::Mined
        } else if self.is_submission_in_progress(&row, &tx_info, &fee_payer_tx_infos) {
            TrackStatus::InProgress
        } else {
            TrackStatus::Pending
        };

        // Do not show last error for mined or finalized transactions.
        let last_error = if matches!(status, TrackStatus::Mined | TrackStatus::Finalized) {
            None
        } else {
            self.last_errors.get(try_to_send_id)
        };

        Ok(TxStatus {
            status,
            activation,
            tx_info,
            fee_sat_kvb: row.fee_sat_kvb,
            fee_payer_txs: fee_payer_tx_infos,
            last_error,
        })
    }

    async fn build_submission_status_by_id(
        &self,
        ctx: &mut TrackingContext<'_>,
        try_to_send_id: u32,
    ) -> Result<TxStatus, BridgeError> {
        let row = self
            .db
            .get_try_to_send_tracking_row(None, try_to_send_id)
            .await?
            .ok_or_else(|| BridgeError::Eyre(eyre!("Unknown try_to_send_id {try_to_send_id}")))?;
        self.build_submission_status(ctx, row).await
    }

    async fn build_submission_status_by_txid(
        &self,
        ctx: &mut TrackingContext<'_>,
        txid: &str,
    ) -> Result<TxStatus, BridgeError> {
        let txid = Txid::from_str(txid)
            .map_err(|e| BridgeError::Eyre(eyre!("Invalid try_to_send txid {txid}: {e}")))?;
        let row = if let Some(row) = self
            .db
            .get_try_to_send_tracking_row_by_txid(None, txid)
            .await?
        {
            row
        } else {
            let try_to_send_id = self
                .db
                .find_try_to_send_id_by_rbf_txid(None, txid)
                .await?
                .ok_or_else(|| BridgeError::Eyre(eyre!("Unknown try_to_send txid {txid}")))?;
            self.db
                .get_try_to_send_tracking_row(None, try_to_send_id)
                .await?
                .ok_or_else(|| {
                    BridgeError::Eyre(eyre!(
                        "Missing try_to_send row {try_to_send_id} for tracked txid {txid}"
                    ))
                })?
        };
        self.build_submission_status(ctx, row).await
    }

    async fn build_activation_state(
        &self,
        ctx: &TrackingContext<'_>,
        try_to_send_id: u32,
    ) -> Result<ActivationState, BridgeError> {
        let activations = self
            .db
            .list_activation_tracking_rows(None, try_to_send_id)
            .await?;
        if activations.is_empty() {
            return Ok(ActivationState::Active);
        }

        let mut blockers = Vec::new();

        for activation in activations {
            if activation.timelock == 0 {
                if activation.mined_at_height.is_none() && !activation.in_mempool {
                    blockers.push(ActivationBlocker {
                        txid: activation.txid.to_string(),
                        reason: ActivationBlockerReason::Missing,
                    });
                }
                continue;
            }

            match activation.mined_at_height {
                None => blockers.push(ActivationBlocker {
                    txid: activation.txid.to_string(),
                    reason: ActivationBlockerReason::Missing,
                }),
                Some(mined_at_height) => {
                    let unlock_height = mined_at_height.saturating_add(activation.timelock);
                    if unlock_height > ctx.current_tip_height {
                        blockers.push(ActivationBlocker {
                            txid: activation.txid.to_string(),
                            reason: ActivationBlockerReason::Timelocked {
                                mined_at_height,
                                required_blocks: activation.timelock,
                                remaining_blocks: unlock_height - ctx.current_tip_height,
                            },
                        });
                    }
                }
            }
        }

        if blockers.is_empty() {
            Ok(ActivationState::Active)
        } else {
            Ok(ActivationState::Waiting { blockers })
        }
    }

    fn is_submission_in_progress(
        &self,
        row: &TryToSendTrackingRow,
        tx_info: &BitcoinTxStatus,
        fee_payer_txs: &[BitcoinTxStatus],
    ) -> bool {
        if row.mined_at_height.is_some() || row.is_finalized {
            return true;
        }

        if tx_info.in_mempool {
            return true;
        }

        if !fee_payer_txs.is_empty() {
            return true;
        }

        matches!(
            row.fee_paying_type,
            FeePayingType::RBF | FeePayingType::RbfWtxidGrind
        ) && tx_info.txid != row.txid.to_string()
    }

    async fn select_submission_tx_info(
        &self,
        ctx: &mut TrackingContext<'_>,
        try_to_send_id: u32,
        row: &TryToSendTrackingRow,
    ) -> Result<BitcoinTxStatus, BridgeError> {
        if matches!(
            row.fee_paying_type,
            FeePayingType::RBF | FeePayingType::RbfWtxidGrind
        ) {
            let rbf_txids = self.db.list_rbf_txids_for_id(None, try_to_send_id).await?;
            if !rbf_txids.is_empty() {
                let mut latest_saved = None;
                let mut newest_in_mempool = None;

                for txid in rbf_txids {
                    if latest_saved.is_none() {
                        latest_saved = Some(txid);
                    }

                    let tx_info = ctx.bitcoin_tx_status(txid).await?;
                    if tx_info.mined_at_height.is_some() {
                        return Ok(tx_info);
                    }
                    if newest_in_mempool.is_none() && tx_info.in_mempool {
                        newest_in_mempool = Some(tx_info);
                    }
                }

                if let Some(tx_info) = newest_in_mempool {
                    return Ok(tx_info);
                }
                if let Some(txid) = latest_saved {
                    return ctx.bitcoin_tx_status(txid).await;
                }
            }
        }

        let mut tx_info = ctx.bitcoin_tx_status(row.txid).await?;
        tx_info.mined_at_height = tx_info.mined_at_height.or(row.mined_at_height);
        Ok(tx_info)
    }

    #[cfg(feature = "citrea")]
    async fn build_commit_reveal_status(
        &self,
        ctx: &mut TrackingContext<'_>,
        insertion_id: i64,
    ) -> Result<CommitRevealStatus, BridgeError> {
        let rows = self
            .db
            .get_citrea_rows_by_insertion_id(None, insertion_id)
            .await?;
        if rows.is_empty() {
            return Err(BridgeError::Eyre(eyre!(
                "Unknown citrea insertion_id {insertion_id}"
            )));
        }

        let commit_tx = match rows
            .iter()
            .filter(|row| !matches!(row.transaction_kind, CommitRevealKind::Aggregate))
            .find_map(|row| row.commit_outpoint)
        {
            Some(outpoint) => Some(ctx.bitcoin_tx_status(outpoint.txid).await?),
            None => None,
        };

        let mut reveal_statuses = Vec::new();
        let mut aggregate_commit_tx = None;
        let mut aggregate_finalized = false;

        for row in rows {
            if matches!(row.transaction_kind, CommitRevealKind::Aggregate) {
                aggregate_finalized = row.aggregate_finalized;
                if let Some(outpoint) = row.commit_outpoint {
                    aggregate_commit_tx = Some(ctx.bitcoin_tx_status(outpoint.txid).await?);
                }
                if let Some(try_to_send_id) = row.try_to_send_id {
                    let try_to_send_id = u32::try_from(try_to_send_id).map_err(|e| {
                        BridgeError::Eyre(eyre!(
                            "Invalid aggregate citrea try_to_send_id {try_to_send_id}: {e}"
                        ))
                    })?;
                    let mut aggregate_submission = self
                        .build_submission_status_by_id(ctx, try_to_send_id)
                        .await?;
                    if aggregate_finalized {
                        aggregate_submission.status = TrackStatus::Finalized;
                    }
                    reveal_statuses.push(RevealStatus {
                        kind: CommitRevealKind::Aggregate,
                        submission: Some(aggregate_submission),
                    });
                } else {
                    reveal_statuses.push(RevealStatus {
                        kind: CommitRevealKind::Aggregate,
                        submission: None,
                    });
                }
                continue;
            }

            let submission = if let Some(try_to_send_id) = row.try_to_send_id {
                let try_to_send_id = u32::try_from(try_to_send_id).map_err(|e| {
                    BridgeError::Eyre(eyre!("Invalid citrea try_to_send_id {try_to_send_id}: {e}"))
                })?;
                let submission = self
                    .build_submission_status_by_id(ctx, try_to_send_id)
                    .await?;
                Some(submission)
            } else {
                None
            };

            reveal_statuses.push(RevealStatus {
                kind: row.transaction_kind,
                submission,
            });
        }

        let status = if aggregate_finalized {
            TrackStatus::Finalized
        } else if let Some(aggregate_reveal) = reveal_statuses
            .iter()
            .find(|reveal| reveal.kind == CommitRevealKind::Aggregate)
            .and_then(|reveal| reveal.submission.as_ref())
        {
            // Never report Finalized before `aggregate_finalized` is set by `send_aggregate_txs`
            // (which checks chunk finality, body match, and ordering). Cap to Mined only while
            // the aggregate and every chunk are mined on the active chain; if a reorg unmines any
            // of them (even before DB confirmation sync clears stored heights), report InProgress.
            let all_chunks_mined = reveal_statuses
                .iter()
                .filter(|reveal| reveal.kind == CommitRevealKind::Chunk)
                .all(|reveal| {
                    reveal
                        .submission
                        .as_ref()
                        .is_some_and(|track| ctx.is_active_chain_mined(track))
                });

            match aggregate_reveal.status {
                TrackStatus::Cancelled => TrackStatus::Cancelled,
                TrackStatus::Mined | TrackStatus::Finalized
                    if ctx.is_active_chain_mined(aggregate_reveal) && all_chunks_mined =>
                {
                    TrackStatus::Mined
                }
                _ => TrackStatus::InProgress,
            }
        } else if reveal_statuses.len() == 1 {
            match reveal_statuses
                .first()
                .and_then(|reveal| reveal.submission.as_ref().map(|track| track.status))
            {
                Some(TrackStatus::Pending) | None if commit_tx.is_some() => TrackStatus::InProgress,
                Some(status) => status,
                None => TrackStatus::Pending,
            }
        } else if commit_tx.is_some()
            || aggregate_commit_tx.is_some()
            || reveal_statuses
                .iter()
                .filter(|reveal| !matches!(reveal.kind, CommitRevealKind::Aggregate))
                .any(|reveal| reveal.submission.is_some())
        {
            TrackStatus::InProgress
        } else {
            TrackStatus::Pending
        };

        Ok(CommitRevealStatus {
            status,
            commit_tx,
            reveals: reveal_statuses,
            aggregate_commit_tx,
        })
    }
}

impl TxSender {
    /// Returns a tracker that shares this sender's in-memory send errors.
    pub fn tracker(&self) -> TxSenderTracker {
        TxSenderTracker {
            db: self.db.clone(),
            rpc: self.rpc.clone(),
            finality_depth: self.finality_depth,
            last_errors: self.last_errors.clone(),
        }
    }
}
