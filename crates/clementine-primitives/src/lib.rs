//! # Clementine Primitives
//!
//! Primitive types shared across clementine crates.
//!
//! This crate contains foundational types with no internal dependencies,
//! enabling them to be used by both `clementine-errors` and `clementine-core`.

use bitcoin::OutPoint;
use serde::{Deserialize, Serialize};
use std::{num::TryFromIntError, str::FromStr};

lazy_static::lazy_static! {
    /// Global secp context.
    pub static ref SECP: bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All> = bitcoin::secp256k1::Secp256k1::new();

    /// This is an unspendable pubkey.
    ///
    /// See https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#constructing-and-spending-taproot-outputs
    ///
    /// It is used to create a taproot address where the internal key is not spendable.
    /// Here are the other protocols that use this key:
    /// - Babylon:https://github.com/babylonlabs-io/btc-staking-ts/blob/v0.4.0-rc.2/src/constants/internalPubkey.ts
    /// - Ark: https://github.com/ark-network/ark/blob/cba48925bcc836cc55f9bb482f2cd1b76d78953e/common/tree/validation.go#L47
    /// - Best in Slot: https://github.com/bestinslot-xyz/brc20-programmable-module/blob/2113bdd73430a8c3757e537cb63124a6cb33dfab/src/evm/precompiles/get_locked_pkscript_precompile.rs#L53
    /// - https://github.com/BlockstreamResearch/options/blob/36a77175919101393b49f1211732db762cc7dfc1/src/options_lib/src/contract.rs#L132
    pub static ref UNSPENDABLE_XONLY_PUBKEY: bitcoin::secp256k1::XOnlyPublicKey =
        bitcoin::secp256k1::XOnlyPublicKey::from_str("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0").expect("this key is valid");
}

// ============================================================================
// Macro for TryFrom<Vec<u8>> implementations
// ============================================================================

macro_rules! impl_try_from_vec_u8 {
    ($name:ident, $size:expr) => {
        impl TryFrom<Vec<u8>> for $name {
            type Error = &'static str;

            fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
                if value.len() == $size {
                    Ok($name(value.try_into().unwrap()))
                } else {
                    Err(concat!("Expected a Vec<u8> of length ", stringify!($size)))
                }
            }
        }
    };
}

// ============================================================================
// Address Types
// ============================================================================

/// Type alias for 20-byte EVM address.
#[derive(Copy, Clone, Debug, PartialOrd, Ord, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EVMAddress(#[serde(with = "hex::serde")] pub [u8; 20]);

impl_try_from_vec_u8!(EVMAddress, 20);

// ============================================================================
// UTXO Types
// ============================================================================

/// A Bitcoin UTXO (Unspent Transaction Output).
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UTXO {
    pub outpoint: OutPoint,
    pub txout: bitcoin::TxOut,
}

use bitcoin::transaction::Version;
use bitcoin::{Amount, Sequence, Weight};

/// The minimum possible amount that a UTXO can have when created into a Taproot address.
pub const MIN_TAPROOT_AMOUNT: Amount = Amount::from_sat(330);

/// V3 transaction version.
pub const V3: Version = Version(3);

/// Default sequence for RBF-enabled transactions without locktime semantics.
pub const DEFAULT_SEQUENCE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

/// Fee rate expressed in satoshis per kilovbyte (sat/kvB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FeeRateKvb(u64);

impl FeeRateKvb {
    /// Creates a fee rate from sat/kvB.
    pub fn from_sat_per_kvb(sat_per_kvb: u64) -> Self {
        Self(sat_per_kvb)
    }

    /// Creates a fee rate from sat/vB, returning `None` on overflow.
    pub fn from_sat_per_vb(sat_per_vb: u64) -> Option<Self> {
        sat_per_vb.checked_mul(1000).map(Self)
    }

    /// Creates a fee rate from sat/vB without overflow checks.
    pub fn from_sat_per_vb_unchecked(sat_per_vb: u64) -> Self {
        Self(sat_per_vb * 1000)
    }

    /// Creates a fee rate from sat/kwu.
    ///
    /// Note: 1 kvB = 4 kwu.
    pub fn from_sat_per_kwu(sat_per_kwu: u64) -> Self {
        Self(sat_per_kwu.saturating_mul(4))
    }

    /// Returns the fee rate in sat/kvB.
    pub fn to_sat_per_kvb(self) -> u64 {
        self.0
    }

    /// Returns the fee rate in sat/vB, rounded up.
    pub fn to_sat_per_vb_ceil(self) -> u64 {
        self.0.div_ceil(1000)
    }

    /// Computes the fee for a given number of vbytes.
    pub fn fee_vb(self, vbytes: u64) -> Option<Amount> {
        let fee_sat = self.0.checked_mul(vbytes)?;
        Some(Amount::from_sat(fee_sat.div_ceil(1000)))
    }

    /// Multiplies the fee rate by a scalar, returning `None` on overflow.
    pub fn checked_mul(self, rhs: u64) -> Option<Self> {
        self.0.checked_mul(rhs).map(Self)
    }

    /// Computes the fee for a given weight (WU).
    pub fn fee_wu(self, weight: Weight) -> Option<Amount> {
        self.fee_vb(weight.to_vbytes_ceil())
    }
}

impl std::fmt::Display for FeeRateKvb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} sat/kvB", self.0)
    }
}

// ============================================================================
// Transaction Types
// ============================================================================

/// Taproot key-tweak information required to sign or verify an input sighash.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TapTweakData {
    /// Key-path spend with an optional merkle root for tweaking.
    KeyPath(Option<bitcoin::TapNodeHash>),
    /// Script-path spend with the untweaked key.
    ScriptPath,
}

/// Zero-based protocol round index used by transaction and kickoff identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct RoundIdx(pub usize);

impl std::fmt::Display for RoundIdx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Round({})", self.0)
    }
}

impl RoundIdx {
    pub fn new(value: usize) -> Self {
        Self(value)
    }

    pub fn next_round(self) -> Self {
        Self(self.0 + 1)
    }

    /// The round before this one, or `None` for the first round.
    pub fn previous_round(self) -> Option<Self> {
        self.0.checked_sub(1).map(Self)
    }

    /// Iterates over round indices from zero to `num_rounds` (exclusive).
    pub fn iter(num_rounds: usize) -> impl Iterator<Item = Self> {
        Self::iter_range(0, num_rounds)
    }

    /// Iterates over round indices in the given half-open range.
    pub fn iter_range(start: usize, end: usize) -> impl Iterator<Item = Self> {
        (start..end).map(Self)
    }

    /// Converts the round index to u32.
    pub fn into_u32(self) -> Result<u32, TryFromIntError> {
        u32::try_from(self.0)
    }

    /// Converts an i32 round index to [`RoundIdx`].
    pub fn from_i32(value: i32) -> Result<Self, TryFromIntError> {
        Ok(Self(usize::try_from(value)?))
    }

    /// Converts a u32 round index to [`RoundIdx`].
    pub fn from_u32(value: u32) -> Result<Self, TryFromIntError> {
        Ok(Self(usize::try_from(value)?))
    }
}

/// A regular or extended kickoff output within a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum KickoffSlot {
    Regular(usize),
    Extended(usize),
}

impl KickoffSlot {
    pub fn index(self) -> usize {
        match self {
            Self::Regular(index) | Self::Extended(index) => index,
        }
    }

    pub fn is_extended(self) -> bool {
        matches!(self, Self::Extended(_))
    }

    /// The round connector that a kickoff in this slot spends.
    pub fn connector(self) -> KickoffConnector {
        match self {
            Self::Regular(index) => KickoffConnector::Regular(index),
            Self::Extended(index) => KickoffConnector::Extended(index),
        }
    }
}

/// Identifies one regular or extended kickoff path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct KickoffId {
    pub round: RoundIdx,
    pub slot: KickoffSlot,
}

impl KickoffId {
    pub fn new(round: RoundIdx, slot: KickoffSlot) -> Self {
        Self { round, slot }
    }
}

impl std::fmt::Display for KickoffId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, index) = match self.slot {
            KickoffSlot::Regular(index) => ("Regular", index),
            KickoffSlot::Extended(index) => ("Extended", index),
        };

        write!(f, "KickoffId(round: {}, slot: {kind}({index}))", self.round)
    }
}

/// Identifies a round connector that must be consumed before the round ends, and that a watchtower
/// can otherwise slash the operator for with an UnspentKickoff transaction.
///
/// This covers the reimbursement connectors as well as the kickoff ones. A round's reimbursement
/// connectors belong to the kickoffs of the round before it, so leaving one unspent is the same
/// kind of loose end as leaving a kickoff connector unspent: it keeps a claim alive past the
/// point where the collateral can still be slashed for it.
///
/// The slashing only exists for the rounds an operator can take kickoffs in. The round after the
/// last of those carries the reimbursement connectors of its kickoffs and has no UnspentKickoff
/// presigned for anything, so those kickoffs rely on the challenge path alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum KickoffConnector {
    Regular(usize),
    ExtendedRoundGenerator,
    Extended(usize),
    Reimburse(usize),
    ExtendedReimburse(usize),
}

impl KickoffConnector {
    /// The connector that reimburses a kickoff taken from `slot`, in the round after it.
    pub fn reimburse_for(slot: KickoffSlot) -> Self {
        match slot {
            KickoffSlot::Regular(index) => Self::Reimburse(index),
            KickoffSlot::Extended(index) => Self::ExtendedReimburse(index),
        }
    }

    /// Whether this connector only exists once the round's extended round is opened.
    pub fn needs_extended_round(self) -> bool {
        matches!(self, Self::Extended(_) | Self::ExtendedReimburse(_))
    }
}

/// A collateral output of a round that a Slash spends, named by the transaction that creates it.
///
/// The collateral of a round is always in one of these outputs, so a Slash exists for each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum CollateralOutpoint {
    Round,
    EndRound,
    ReadyToReimburse,
}

impl CollateralOutpoint {
    pub const ALL: [Self; 3] = [Self::Round, Self::EndRound, Self::ReadyToReimburse];
}

/// Canonical transaction ID for the static protocol runtime.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum TransactionType {
    MoveToVault,
    EmergencyStop,
    Round(RoundIdx),
    ReadyToReimburse(RoundIdx),
    ExtendedRound(RoundIdx),
    Kickoff(KickoffId),
    EndRound(RoundIdx),
    UnspentKickoff(RoundIdx, KickoffConnector),
    BurnUnusedKickoffConnectors(RoundIdx, Vec<KickoffConnector>),
    Reimburse(KickoffId),
    Payout,
    OptimisticPayout,
    ReplacementDeposit,
    CircuitGenerated,
    /// Watchtower freeze of the operator's progress past `ReadyToReimburse` of a round.
    FreezeRound(RoundIdx),
    /// Zero-value connectors, created after EndRound, that burn the round's freezes.
    BurnConnectors(RoundIdx),
    /// Operator burn of a round's freeze with BurnConnectors connector `i`.
    BurnChallenge(RoundIdx, usize),
    Slash(RoundIdx, CollateralOutpoint),
    PostChallenge,
    Assert,
    ChallengeTimeout(RoundIdx),
    AssertTimeout,
    /// Watchtower spend of Assert's disprove connector with the key preimage of hidden instance `i`.
    Disprove(usize),
    DisproveTimeout(RoundIdx),
}

impl TransactionType {
    /// The round index in this transaction's id, or `None` for a transaction outside the rounds.
    ///
    /// This is the index the id carries, not always the round whose outputs the transaction
    /// spends: `Reimburse` spends a connector of the next round.
    pub fn round_idx(&self) -> Option<RoundIdx> {
        match self {
            Self::Round(round)
            | Self::ReadyToReimburse(round)
            | Self::ExtendedRound(round)
            | Self::EndRound(round)
            | Self::UnspentKickoff(round, _)
            | Self::BurnUnusedKickoffConnectors(round, _)
            | Self::FreezeRound(round)
            | Self::BurnConnectors(round)
            | Self::BurnChallenge(round, _)
            | Self::ChallengeTimeout(round)
            | Self::DisproveTimeout(round)
            | Self::Slash(round, _) => Some(*round),
            Self::Kickoff(kickoff) | Self::Reimburse(kickoff) => Some(kickoff.round),
            Self::MoveToVault
            | Self::EmergencyStop
            | Self::Payout
            | Self::OptimisticPayout
            | Self::ReplacementDeposit
            | Self::CircuitGenerated
            | Self::PostChallenge
            | Self::Assert
            | Self::AssertTimeout
            | Self::Disprove(_) => None,
        }
    }
}

impl std::fmt::Display for TransactionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_index_iteration_and_successor_are_zero_based() {
        assert_eq!(RoundIdx::new(0).next_round(), RoundIdx::new(1));
        assert_eq!(
            RoundIdx::iter(3).collect::<Vec<_>>(),
            vec![RoundIdx::new(0), RoundIdx::new(1), RoundIdx::new(2)]
        );
    }
}
