//! Clementine-specific tx-sender types.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use bitcoin::{TapNodeHash, TapSighashType, Txid};

/// Activation condition based on a transaction ID.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ActivatedWithTxid {
    /// The transaction ID that must be seen.
    pub txid: Txid,
    /// Number of blocks that must pass after seeing the transaction.
    pub relative_block_height: u32,
}

/// Specifies the fee bumping strategy used for a transaction.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "fee_paying_type", rename_all = "lowercase")
)]
pub enum FeePayingType {
    /// Child-Pays-For-Parent: A new "child" transaction is created, spending an output
    /// from the original "parent" transaction. The child pays a high fee, sufficient
    /// to cover both its own cost and the parent's fee deficit, incentivizing miners
    /// to confirm both together. Specifically, we utilize "fee payer" UTXOs.
    CPFP,
    /// Replace-By-Fee: The original unconfirmed transaction is replaced with a new
    /// version that includes a higher fee. The original transaction must signal
    /// RBF enablement (e.g., via nSequence). Bitcoin Core's `bumpfee` RPC is often used.
    RBF,
    /// Replace-By-Fee (wtxid grind): Like RBF, but the transaction is re-signed / mutated
    /// as needed to achieve a desired wtxid prefix. This option will grind by changing the transaction locktime,
    /// so ensure that any transaction that uses this do not require a specific locktime.
    #[cfg_attr(feature = "sqlx", sqlx(rename = "rbf_wtxid_grind"))]
    RbfWtxidGrind,
    /// The transaction has already been funded and no fee is needed.
    /// Currently used for disprove tx as it has operator's collateral as input.
    NoFunding,
}

/// Spend path information for RBF signing.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub enum RbfSigningSpendPath {
    /// Key path spend with an optional merkle root for tweaking.
    KeyPath {
        tweak_merkle_root: Option<TapNodeHash>,
    },
    /// Script path spend with control block and tapscript.
    ScriptPath {
        control_block: Vec<u8>,
        script: Vec<u8>,
    },
}

/// Information to re-sign an RBF transaction.
///
/// This can be used for:
/// - **Key path spends**: via `RbfSigningSpendPath::KeyPath`
/// - **Script path spends**: via `RbfSigningSpendPath::ScriptPath`. This only supports scripts that only have a single signature in the witness.
///
/// - Not needed for SinglePlusAnyoneCanPay RBF txs.
/// - Not needed for CPFP.
///
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct RbfSigningInfo {
    /// The output index of the UTXO to be re-signed.
    pub vout: u32,
    /// Spend path description (key path or script path).
    pub spend_path: RbfSigningSpendPath,
    /// Taproot sighash type to use when signing.
    pub tap_sighash_type: TapSighashType,
}

impl RbfSigningInfo {
    pub fn new(
        vout: u32,
        spend_path: RbfSigningSpendPath,
        tap_sighash_type: TapSighashType,
    ) -> Self {
        Self {
            vout,
            spend_path,
            tap_sighash_type,
        }
    }
}

/// Metadata about a transaction, used in logs, errors, and DB inspection.
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TxMetadata {
    /// Transaction label, such as `Round(RoundIdx(0))` or `CitreaComplete`.
    pub tx_type: String,
    /// Optional caller-defined key-value context, such as `deposit`, `operator`, or `watchtower`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

impl TxMetadata {
    /// Creates metadata for a transaction of type `tx_type` with no tags attached.
    pub fn new(tx_type: impl fmt::Display) -> Self {
        Self {
            tx_type: tx_type.to_string(),
            tags: BTreeMap::new(),
        }
    }

    /// Attaches a `key` / `value` context tag to this metadata.
    pub fn with_tag(mut self, key: impl Into<String>, value: impl fmt::Display) -> Self {
        self.tags.insert(key.into(), value.to_string());
        self
    }
}

/// Parameters for inserting a transaction into the tx-sender queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InsertTryToSendParams {
    pub tx_metadata: Option<TxMetadata>,
    /// Signed tx encoded as hex.
    pub signed_tx_hex: String,
    pub fee_paying_type: FeePayingType,
    pub rbf_signing_info: Option<RbfSigningInfo>,
    pub activate_txids: Vec<ActivatedWithTxid>,
}
