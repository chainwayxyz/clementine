//! Shared tracking types for tx-sender JSON-RPC.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrackRequest {
    TryToSend {
        try_to_send_id: u32,
    },
    ByTxid {
        txid: String,
    },
    #[cfg(feature = "citrea")]
    CommitReveal {
        insertion_id: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrackStatus {
    Pending,
    InProgress,
    Mined,
    Finalized,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrackResponse {
    Transaction(TxStatus),
    #[cfg(feature = "citrea")]
    CommitReveal(CommitRevealStatus),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitcoinTxStatus {
    pub txid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mined_at_height: Option<u32>,
    pub in_mempool: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxStatus {
    pub status: TrackStatus,
    pub activation: ActivationState,
    pub tx_info: BitcoinTxStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_sat_kvb: Option<u64>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fee_payer_txs: Vec<BitcoinTxStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[cfg(feature = "citrea")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitRevealStatus {
    pub status: TrackStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_tx: Option<BitcoinTxStatus>,
    pub reveals: Vec<RevealStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate_commit_tx: Option<BitcoinTxStatus>,
}

#[cfg(feature = "citrea")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevealStatus {
    pub kind: CommitRevealKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submission: Option<TxStatus>,
}

/// Kind of a Citrea DA transaction.
#[cfg(feature = "citrea")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitRevealKind {
    /// Full body (< 400kb).
    Complete,
    /// Part of a body of >= 400kb.
    Chunk,
    /// A new batch proof method id.
    BatchProofMethodId,
    SequencerCommitment,
    /// The txids of the chunks of a body of >= 400kb.
    Aggregate,
    Unknown(u16),
}

#[cfg(feature = "citrea")]
impl CommitRevealKind {
    /// The kind's code in Citrea's DA format, as in
    /// `citrea/crates/bitcoin-da/src/helpers/mod.rs`.
    pub fn as_u16(self) -> u16 {
        match self {
            Self::Complete => 0,
            Self::Aggregate => 1,
            Self::Chunk => 2,
            Self::BatchProofMethodId => 3,
            Self::SequencerCommitment => 4,
            Self::Unknown(code) => code,
        }
    }

    pub fn from_u16(code: u16) -> Self {
        match code {
            0 => Self::Complete,
            1 => Self::Aggregate,
            2 => Self::Chunk,
            3 => Self::BatchProofMethodId,
            4 => Self::SequencerCommitment,
            code => Self::Unknown(code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivationState {
    Active,
    Waiting { blockers: Vec<ActivationBlocker> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationBlocker {
    pub txid: String,
    pub reason: ActivationBlockerReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivationBlockerReason {
    Missing,
    Timelocked {
        mined_at_height: u32,
        required_blocks: u32,
        remaining_blocks: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track_response_roundtrip() {
        let value = TrackResponse::Transaction(TxStatus {
            status: TrackStatus::InProgress,
            activation: ActivationState::Waiting {
                blockers: vec![ActivationBlocker {
                    txid: "abc".into(),
                    reason: ActivationBlockerReason::Missing,
                }],
            },
            tx_info: BitcoinTxStatus {
                txid: "deadbeef".into(),
                mined_at_height: None,
                in_mempool: true,
            },
            fee_sat_kvb: Some(2500),
            fee_payer_txs: vec![],
            last_error: None,
        });

        let encoded = serde_json::to_string(&value).expect("tracking response should serialize");
        let decoded: TrackResponse =
            serde_json::from_str(&encoded).expect("tracking response should deserialize");

        match decoded {
            TrackResponse::Transaction(track) => {
                assert_eq!(track.status, TrackStatus::InProgress);
            }
            #[cfg(feature = "citrea")]
            TrackResponse::CommitReveal(_) => panic!("expected Transaction variant"),
        }
    }
}
