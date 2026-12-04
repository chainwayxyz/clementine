//! Transaction sender configuration.

use crate::env::read_optional;
use clementine_errors::BridgeError;

/// Transaction sender limits and fee configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct TxSenderLimits {
    /// Hard cap on the target fee rate in sat/vB. A CPFP child that replaces a larger child can
    /// pay up to the cap's fee for a package with a 1000-vB child, so the package rate can exceed it.
    pub fee_rate_hard_cap: u64,
    /// Multiplier applied to mempool fee rate.
    pub mempool_fee_rate_multiplier: u64,
    /// Offset added to mempool fee rate in sat/kvB.
    pub mempool_fee_rate_offset_sat_kvb: u64,
    /// Time to wait before bumping the fee of a fee payer UTXO in seconds.
    /// We wait a bit because after bumping the fee, the unconfirmed change utxo that is in the bumped tx will not be able to be spent (so won't be used to create new fee payer utxos) until that fee payer tx confirms.
    pub cpfp_fee_payer_bump_wait_time_seconds: u64,
    /// The number of blocks after which to bump the fee a tx in tx sender queue if it's still not confirmed
    pub fee_bump_after_blocks: u32,
    /// Minimum fee bump increment in sat/kvB. If current fee rate is smaller than previously sent fee rate + min_bump_kvb, we do not bump at all. This is so that we do not do tiny fee bumps constantly.
    pub min_bump_kvb: u64,
}

impl TxSenderLimits {
    /// Reads tx-sender limits from environment variables, using defaults for omitted values.
    pub fn from_env() -> Result<Self, BridgeError> {
        let defaults = Self::default();
        Ok(Self {
            fee_rate_hard_cap: read_optional("TX_SENDER_FEE_RATE_HARD_CAP")?
                .unwrap_or(defaults.fee_rate_hard_cap),
            mempool_fee_rate_multiplier: read_optional("TX_SENDER_MEMPOOL_FEE_RATE_MULTIPLIER")?
                .unwrap_or(defaults.mempool_fee_rate_multiplier),
            mempool_fee_rate_offset_sat_kvb: read_optional(
                "TX_SENDER_MEMPOOL_FEE_RATE_OFFSET_SAT_KVB",
            )?
            .unwrap_or(defaults.mempool_fee_rate_offset_sat_kvb),
            cpfp_fee_payer_bump_wait_time_seconds: read_optional(
                "TX_SENDER_CPFP_FEE_PAYER_BUMP_WAIT_TIME_SECONDS",
            )?
            .unwrap_or(defaults.cpfp_fee_payer_bump_wait_time_seconds),
            fee_bump_after_blocks: read_optional("TX_SENDER_FEE_BUMP_AFTER_BLOCKS")?
                .unwrap_or(defaults.fee_bump_after_blocks),
            min_bump_kvb: read_optional("TX_SENDER_MIN_BUMP_KVB")?.unwrap_or(defaults.min_bump_kvb),
        })
    }
}

impl Default for TxSenderLimits {
    fn default() -> Self {
        Self {
            fee_rate_hard_cap: 100,
            mempool_fee_rate_multiplier: 1,
            mempool_fee_rate_offset_sat_kvb: 0,
            cpfp_fee_payer_bump_wait_time_seconds: 60 * 60, // 1 hour in seconds
            fee_bump_after_blocks: 10,
            // 0.2 sat/vB ~= 200 sat/kvB
            min_bump_kvb: 200,
        }
    }
}
