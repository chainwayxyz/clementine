//! Duties: the actions a state machine asks its owner to take.
//!
//! A state machine never runs a duty. It writes one row into the `duties` table inside the state
//! manager transaction, and [`crate::states::duty_runner::DutyRunnerTask`] runs it later, outside
//! that transaction.

use crate::protocol::deposit::DepositData;
use crate::protocol::ids::{KickoffConnector, KickoffId, RoundIdx};

use bitcoin::OutPoint;
use bitcoin::Transaction;
use bitcoin::Witness;
use bitcoin::XOnlyPublicKey;
use tonic::async_trait;

use clementine_errors::BridgeError;
use tx_sender_types::TxMetadata;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
/// Duties are the actions a state machine asks its owner, an operator or a watchtower, to take in
/// response to a change in the contract state.
pub enum Duty {
    /// -- Kickoff watcher duties --
    /// Sent once the operator's EndRound is finalized, so a watchtower can queue the UnspentKickoff
    /// txs of the round's connectors. With `extended_round`, those of the extended round's
    /// connectors, sent only once the extended round is finalized too. The tx sender keeps a tx
    /// whose parent never appears forever, so neither batch is sent earlier.
    QueueUnspentKickoffs {
        round_idx: RoundIdx,
        operator_xonly_pk: XOnlyPublicKey,
        extended_round: bool,
    },
    /// Persists a finalized kickoff for asynchronous checking.
    QueueKickoffCheck {
        operator_xonly_pk: XOnlyPublicKey,
        kickoff_tx: Transaction,
        block_height: u32,
    },
    /// Queue the prebuilt challenge path transactions after CircuitGenerated appears.
    QueueGarbledChallengePathTxs { source_outpoint: OutPoint },
    /// Queue the transactions that spend a confirmed FreezeRound's freeze for this side.
    QueueGarbledFreezeTxs {
        source_outpoint: OutPoint,
        round_idx: RoundIdx,
    },
    /// Send PostChallenge once the delay after FreezeRound has passed and HCP has reached
    /// `min_hcp_height`.
    GarbledChallengeSendPostChallenge {
        source_outpoint: OutPoint,
        min_hcp_height: u32,
    },
    /// Send Assert using the PostChallenge witness, which contains the Winternitz material.
    GarbledChallengeSendAssert {
        source_outpoint: OutPoint,
        post_challenge_witness: Witness,
    },
    /// Process the on-chain Assert witness, which reveals the operator's proof labels.
    GarbledChallengeProcessAssert {
        source_outpoint: OutPoint,
        assert_witness: Witness,
    },
    /// Tells the operator to burn kickoff connectors that were not otherwise used.
    QueueBurnUnusedKickoffs {
        round_idx: RoundIdx,
        unused_connectors: Vec<KickoffConnector>,
    },
    /// Tells the operator to queue the ExtendedRound tx.
    QueueExtendedRound { round_idx: RoundIdx },
    /// Tells the operator to queue the EndRound tx.
    QueueEndRound { round_idx: RoundIdx },
    /// Tells the operator to queue the ReadyToReimburse tx after EndRound is mature.
    QueueReadyToReimburse { round_idx: RoundIdx },
    /// Tells the operator to queue the Round tx for the requested round.
    QueueRound { round_idx: RoundIdx },
    /// Tells the operator to queue Kickoff/Reimburse for an assigned request.
    StartKickoff {
        kickoff_id: KickoffId,
        deposit_data: Box<DepositData>,
    },
}

/// Names a duty and what it acts on, without its payload.
///
/// Several duties carry a witness or a transaction, which run to tens of kilobytes. Logging those
/// through `Debug` buries everything else, so log this instead and read the payload from the
/// `duties` row if it is ever needed.
impl std::fmt::Display for Duty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Duty::QueueUnspentKickoffs {
                round_idx,
                operator_xonly_pk,
                extended_round,
            } => write!(
                f,
                "QueueUnspentKickoffs(round {round_idx}, operator {operator_xonly_pk}, extended round {extended_round})"
            ),
            Duty::QueueKickoffCheck {
                operator_xonly_pk,
                kickoff_tx,
                block_height,
            } => write!(
                f,
                "QueueKickoffCheck(operator {operator_xonly_pk}, kickoff {}, block {block_height})",
                kickoff_tx.compute_txid()
            ),
            Duty::QueueGarbledChallengePathTxs { source_outpoint } => {
                write!(f, "QueueGarbledChallengePathTxs(source {source_outpoint})")
            }
            Duty::QueueGarbledFreezeTxs {
                source_outpoint,
                round_idx,
            } => write!(
                f,
                "QueueGarbledFreezeTxs(source {source_outpoint}, round {round_idx})"
            ),
            Duty::GarbledChallengeSendPostChallenge {
                source_outpoint,
                min_hcp_height,
            } => {
                write!(
                    f,
                    "GarbledChallengeSendPostChallenge(source {source_outpoint}, min_hcp_height {min_hcp_height})"
                )
            }
            Duty::GarbledChallengeSendAssert {
                source_outpoint, ..
            } => write!(f, "GarbledChallengeSendAssert(source {source_outpoint})"),
            Duty::GarbledChallengeProcessAssert {
                source_outpoint, ..
            } => write!(f, "GarbledChallengeProcessAssert(source {source_outpoint})"),
            Duty::QueueBurnUnusedKickoffs {
                round_idx,
                unused_connectors,
            } => write!(
                f,
                "QueueBurnUnusedKickoffs(round {round_idx}, {} unused connectors)",
                unused_connectors.len()
            ),
            Duty::QueueExtendedRound { round_idx } => {
                write!(f, "QueueExtendedRound(round {round_idx})")
            }
            Duty::QueueEndRound { round_idx } => write!(f, "QueueEndRound(round {round_idx})"),
            Duty::QueueReadyToReimburse { round_idx } => {
                write!(f, "QueueReadyToReimburse(round {round_idx})")
            }
            Duty::QueueRound { round_idx } => write!(f, "QueueRound(round {round_idx})"),
            Duty::StartKickoff { kickoff_id, .. } => write!(f, "StartKickoff({kickoff_id})"),
        }
    }
}

impl Duty {
    /// PostChallenge and Assert run SP1 proofs.
    /// These can take a while unless SP1_PROVER=mock, so we want to avoid mining on tests while they are in the queue.
    pub fn is_challenge_proving(&self) -> bool {
        matches!(
            self,
            Self::GarbledChallengeSendPostChallenge { .. }
                | Self::GarbledChallengeSendAssert { .. }
        )
    }
}

/// A signed transaction a duty produced, for the runner to queue.
#[derive(Clone, Debug)]
pub struct DutyTx {
    pub metadata: TxMetadata,
    pub tx: Transaction,
}

impl DutyTx {
    pub fn new(metadata: TxMetadata, tx: Transaction) -> Self {
        Self { metadata, tx }
    }
}

/// Runs the duties one owner is responsible for.
///
/// A handler is given no transaction. It opens its own, so that slow work such as proving never
/// holds one open.
///
/// A handler does not queue the transactions it builds; it returns them. The runner queues them in
/// the same transaction that deletes the duty row, so a duty can never queue its transactions
/// twice.
///
/// Every handler today builds transactions whose txid does not change between runs, and the tx
/// sender already deduplicates by txid, so this is defence in depth rather than a fix for a live
/// bug. It stops that from being the only thing standing between a re-run and a duplicate, which
/// would matter for a handler whose retry changes inputs or outputs.
///
/// A handler's other database writes are still its own, so it must remain idempotent for those.
#[async_trait]
pub trait DutyHandler: Clone + Send + Sync + 'static {
    async fn handle_duty(&self, duty: Duty) -> Result<Vec<DutyTx>, BridgeError>;
}
