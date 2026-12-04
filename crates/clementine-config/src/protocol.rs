//! Protocol parameters for the clementine bridge.
//!
//! This module contains the protocol paramset definitions that control bridge behavior.

use bitcoin::{Amount, Network};
use clementine_errors::BridgeError;

/// Blocks per hour on average for Bitcoin (6 blocks per hour).
pub const BLOCKS_PER_HOUR: u16 = 6;

/// Blocks per day on average for Bitcoin.
pub const BLOCKS_PER_DAY: u16 = BLOCKS_PER_HOUR * 24;

/// Blocks per half day on average for Bitcoin.
pub const BLOCKS_PER_HALF_DAY: u16 = BLOCKS_PER_DAY / 2;

/// Number of bytes committed by the challenge connector Winternitz keys.
/// 128 bytes for g16 proof, 16 for total_work, 32 for kickoff_txid, 4 for block height of kickoff.
pub const CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN: u32 = 128 + 16 + 32 + 4; // 180 bytes total

/// Current bridge transaction/circuit compatibility version.
pub const BRIDGE_VERSION: u16 = 1;

/// Number of proof bits in each Assert adaptor-signature row.
///
/// It must equal `vsss::argo::ROW_BITS`, so each build supports exactly one
/// block size. The value is also carried in [`GarblingParams`] so actor
/// compatibility checks cover it.
pub const VSSS_BLOCK_SIZE: usize = 4;

/// The amount of the non-ephemeral P2A anchor output.
pub const NON_EPHEMERAL_ANCHOR_AMOUNT: Amount = Amount::from_sat(240);

/// Cut-and-choose and wire-layout parameters for garbled setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GarblingParams {
    /// Total number of Argo instances garbled per setup.
    pub circuit_count: usize,
    /// Number of instances opened and checked.
    pub cut_count: usize,
    /// Number of proof bits in each Assert adaptor-signature row.
    pub vsss_block_size: usize,
}

impl GarblingParams {
    /// Number of circuit instances left hidden after the cut.
    pub const fn remaining_count(self) -> usize {
        self.circuit_count - self.cut_count
    }

    /// Validates cut-and-choose counts and this build's garbled-wire layout.
    pub fn validate(&self) -> Result<(), BridgeError> {
        if self.circuit_count == 0 || self.cut_count == 0 || self.cut_count >= self.circuit_count {
            return Err(BridgeError::ConfigError(
                "garbling circuit_count must be greater than cut_count > 0".to_string(),
            ));
        }
        if self.circuit_count > u32::MAX as usize {
            return Err(BridgeError::ConfigError(format!(
                "garbling circuit_count ({}) exceeds the protocol maximum ({})",
                self.circuit_count,
                u32::MAX
            )));
        }
        if self.vsss_block_size != VSSS_BLOCK_SIZE {
            return Err(BridgeError::ConfigError(format!(
                "garbling vsss_block_size ({}) is unsupported by this build; expected {VSSS_BLOCK_SIZE}",
                self.vsss_block_size
            )));
        }
        Ok(())
    }
}

/// Small cut-and-choose used on regtest.
pub const REGTEST_GARBLING: GarblingParams = GarblingParams {
    circuit_count: 2,
    cut_count: 1,
    vsss_block_size: VSSS_BLOCK_SIZE,
};

/// Production cut-and-choose `(NCC, MCC) = (181, 7)`: 174 opened and 7 hidden instances.
pub const PRODUCTION_GARBLING: GarblingParams = GarblingParams {
    circuit_count: 181,
    cut_count: 174,
    vsss_block_size: VSSS_BLOCK_SIZE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Protocol parameters that affect the transactions in the contract (which also
/// change the pre-calculated txids and sighashes).
///
/// These parameters are used when generating the transactions and changing them
/// will break compatibility between actors, making deposits impossible. A
/// paramset is selected from [`ProtocolParamset::for_network`]. Actors compare
/// crate semver rather than these fields, so any paramset change requires a
/// semver bump.
pub struct ProtocolParamset {
    /// Bitcoin network to work on (mainnet, testnet, regtest).
    pub network: Network,
    /// Number of round transactions that the operator will create.
    pub num_round_txs: usize,
    /// Number of regular kickoff UTXOs per round transaction.
    pub num_kickoffs_per_round: usize,
    /// Number of zero-value kickoff UTXOs created by an extended round.
    pub extended_round_num_kickoffs: usize,
    /// Number of extended kickoffs signed per round for each deposit/operator pair.
    ///
    /// Selected deterministically from `0..extended_round_num_kickoffs` using the
    /// deposit outpoint, operator x-only key, and round index. Must not exceed
    /// `extended_round_num_kickoffs`.
    pub num_signed_extended_kickoffs_per_deposit: usize,
    /// Garbled setup cut-and-choose and wire-layout parameters.
    pub garbling: GarblingParams,
    /// Bridge deposit amount that users can deposit.
    pub bridge_amount: Amount,
    /// Amount used for the garbled challenge source UTXO.
    pub challenge_source_utxo_value: Amount,
    /// Collateral funding amount for operators used to fund the round transaction chain.
    pub collateral_funding_amount: Amount,
    /// Number of blocks after which user can take deposit back if deposit request fails.
    pub user_takes_after: u16,
    /// Blocks within which a transaction queued to the tx sender confirms once it is valid, as the
    /// threat model assumes. A decision that needs a transaction confirmed before a deadline
    /// reserves this much for each transaction that only becomes valid after the previous one
    /// confirms.
    ///
    /// It includes the node's own finality depth: a node sees an event once it is final for it,
    /// and its answer confirms within `max_confirmation_delay` minus its finality depth after
    /// that. See [`crate::FinalityDepth`].
    pub max_confirmation_delay: u16,
    /// Genesis height to sync the header chain proofs from.
    pub genesis_height: u32,
    /// Genesis chain state hash.
    pub genesis_chain_state_hash: [u8; 32],
    /// Timelock from EndRound to ReadyToReimburse.
    pub timelock_to_ready_to_reimburse: u16,
    /// Timelock from ReadyToReimburse to the next Round.
    pub timelock_to_round: u16,
    /// Timelock from EndRound to BurnConnectors, whose connectors burn the round's freezes.
    ///
    /// A freeze sent in time for a malicious kickoff slashes the collateral before this, so the
    /// burn only removes freezes that kept an honest operator from its next round.
    pub burn_connectors_timelock: u16,
    /// Number of zero-value connectors BurnConnectors creates, shared by all garbled setups of
    /// the operator.
    pub num_burn_connectors: usize,
    /// Number of BurnConnectors connectors each garbled setup presigns a BurnChallenge for, in
    /// every round. The setup's burn seed picks them.
    pub num_burn_connectors_per_setup: usize,
    /// Bridge transaction/circuit compatibility version.
    pub bridge_version: u16,
    /// Timelock after FreezeRound before the operator's ChallengeTimeout, if PostChallenge is not
    /// posted.
    pub challenge_timeout_timelock: u16,
    /// Timelock after FreezeRound before the watchtower can slash the ready-to-reimburse
    /// collateral.
    pub ready_to_reimburse_slash_timelock: u16,
    /// Timelock after FreezeRound before the watchtower can slash the collateral in a Round or
    /// EndRound output.
    ///
    /// An operator with a live freeze keeps its collateral in these outputs, so this must be
    /// longer than the slowest challenge the operator can settle.
    pub round_slash_timelock: u16,
    /// Timelock for watchtower timeout if Assert is not posted.
    pub assert_timeout_timelock: u16,
    /// Timelock for operator timeout if Disprove is not posted.
    pub disprove_timeout_timelock: u16,
    /// Base-2 logarithm of the Winternitz digit base.
    pub winternitz_log_d: u32,
}

impl ProtocolParamset {
    /// Returns the embedded paramset for `network`.
    ///
    /// Supported networks are regtest, Bitcoin mainnet, testnet4, and Citrea
    /// devnet (Bitcoin signet). Other Bitcoin networks are rejected.
    pub fn for_network(network: Network) -> Result<&'static Self, BridgeError> {
        match network {
            Network::Regtest => Ok(&REGTEST_PARAMSET),
            Network::Bitcoin => Ok(&MAINNET_PARAMSET),
            Network::Testnet4 => Ok(&TESTNET4_PARAMSET),
            Network::Signet => Ok(&DEVNET_PARAMSET),
            other => Err(BridgeError::ConfigError(format!(
                "no protocol paramset for network {other}"
            ))),
        }
    }

    /// Selects a paramset from a `NETWORK` env value.
    ///
    /// Accepts `regtest`, `bitcoin`/`mainnet`, `testnet4`, and `signet`/`devnet`.
    pub fn from_network_name(name: &str) -> Result<&'static Self, BridgeError> {
        let network = match name {
            "regtest" => Network::Regtest,
            "bitcoin" | "mainnet" => Network::Bitcoin,
            "testnet4" => Network::Testnet4,
            "signet" | "devnet" => Network::Signet,
            other => {
                return Err(BridgeError::ConfigError(format!(
                    "unsupported NETWORK '{other}'; expected regtest, bitcoin, testnet4, or devnet"
                )));
            }
        };
        Self::for_network(network)
    }

    /// Validates protocol parameters that would otherwise silently break deposits.
    pub fn validate(&self) -> Result<(), BridgeError> {
        if self.num_signed_extended_kickoffs_per_deposit > self.extended_round_num_kickoffs {
            return Err(BridgeError::ConfigError(format!(
                "num_signed_extended_kickoffs_per_deposit ({}) exceeds extended_round_num_kickoffs ({})",
                self.num_signed_extended_kickoffs_per_deposit, self.extended_round_num_kickoffs
            )));
        }
        if self
            .timelock_to_ready_to_reimburse
            .checked_add(self.timelock_to_round)
            .is_none()
        {
            return Err(BridgeError::ConfigError(
                "timelock_to_ready_to_reimburse + timelock_to_round exceeds a relative locktime"
                    .to_string(),
            ));
        }
        if self.num_burn_connectors_per_setup == 0
            || self.num_burn_connectors_per_setup > self.num_burn_connectors
        {
            return Err(BridgeError::ConfigError(format!(
                "num_burn_connectors_per_setup ({}) must be in 1..={} (num_burn_connectors)",
                self.num_burn_connectors_per_setup, self.num_burn_connectors
            )));
        }
        self.garbling.validate()?;
        Ok(())
    }

    /// Relative timelock, in blocks, on `Reimburse`'s kickoff input.
    ///
    /// It is the wait from `EndRound` to the next `Round`. An operator who kickoffs before
    /// `EndRound` is not delayed. A kickoff that confirms later cannot be reimbursed until this
    /// many blocks have passed.
    pub fn reimburse_kickoff_timelock(&self) -> u16 {
        self.timelock_to_ready_to_reimburse
            .checked_add(self.timelock_to_round)
            .expect("reimburse kickoff timelock fits in a relative locktime")
    }

    /// Bound, in blocks, for generating a challenge proof (`X` in `docs/timelocks.md`).
    pub const fn proving_time(&self) -> u16 {
        self.assert_timeout_timelock
            .saturating_sub(self.max_confirmation_delay)
    }

    /// Default watchtower `POST_CHALLENGE_DELAY`, in blocks: leaves room for proving and
    /// confirming `PostChallenge` before `ChallengeTimeout` opens.
    pub const fn default_post_challenge_delay(&self) -> u16 {
        self.challenge_timeout_timelock
            .saturating_sub(self.max_confirmation_delay)
            .saturating_sub(self.proving_time())
    }

    /// Returns true if this is a regtest network.
    pub fn is_regtest(&self) -> bool {
        self.network == Network::Regtest
    }
}

impl Default for ProtocolParamset {
    fn default() -> Self {
        REGTEST_PARAMSET
    }
}

impl Default for &'static ProtocolParamset {
    fn default() -> Self {
        &REGTEST_PARAMSET
    }
}

const REGTEST_GENESIS_CHAIN_STATE_HASH: [u8; 32] = [
    95, 115, 2, 173, 22, 200, 189, 158, 242, 243, 190, 0, 200, 25, 154, 134, 249, 224, 186, 134,
    20, 132, 171, 180, 175, 95, 126, 69, 127, 140, 34, 22,
];

/// Dummy value: genesis height is not determined yet.
pub const MAINNET_GENESIS_HEIGHT: u32 = 0;
/// Dummy value: genesis chain state hash is not determined yet.
pub const MAINNET_GENESIS_CHAIN_STATE_HASH: [u8; 32] = [0; 32];

/// Dummy value: genesis height is not determined yet.
pub const TESTNET4_GENESIS_HEIGHT: u32 = 0;
/// Dummy value: genesis chain state hash is not determined yet.
pub const TESTNET4_GENESIS_CHAIN_STATE_HASH: [u8; 32] = [0; 32];

/// Dummy value: genesis height is not determined yet.
pub const DEVNET_GENESIS_HEIGHT: u32 = 0;
/// Dummy value: genesis chain state hash is not determined yet.
pub const DEVNET_GENESIS_CHAIN_STATE_HASH: [u8; 32] = [0; 32];

/// Builds a paramset whose timelocks follow the recipe in `docs/timelocks.md`.
///
/// Each timelock is the shortest one that lets the honest party win its race. In the comments
/// below, one confirmation is `max_confirmation_delay`. It covers a reaction too: a node sees a
/// transaction once it is final under its own finality depth, and its answer confirms within the
/// rest of `max_confirmation_delay`.
#[allow(clippy::too_many_arguments)]
const fn timelocked_paramset(
    network: Network,
    max_confirmation_delay: u16,
    sp1_proving_time: u16,
    garbling: GarblingParams,
    genesis_height: u32,
    genesis_chain_state_hash: [u8; 32],
    num_round_txs: usize,
    num_kickoffs_per_round: usize,
    extended_round_num_kickoffs: usize,
) -> ProtocolParamset {
    // `sp1_proving_time` (`X` in `docs/timelocks.md`) is the bound for generating a challenge SP1
    // proof (one day on mainnet). Real proving takes much less; on mainnet the rest covers a
    // malicious watchtower that commits the work of a secret fork ahead of Bitcoin so Assert
    // first waits for Bitcoin to catch up.
    // The watchtower's bound for garbled-circuit evaluation (decryption) before sending Disprove.
    let decryption_time = max_confirmation_delay;
    // An honest reaction to a confirmed transaction: the finality wait, then its confirmation.
    let reaction = max_confirmation_delay;

    // If the operator delays ReadyToReimburse, the slash queued at the freeze opens when
    // ReadyToReimburse confirms, and needs one confirmation before the next Round.
    let timelock_to_round = max_confirmation_delay;
    // A freeze can land just after the honest operator broadcasts ReadyToReimburse. The slash must
    // not open before ReadyToReimburse confirms, `timelock_to_round` passes and the next Round
    // confirms.
    let ready_to_reimburse_slash =
        max_confirmation_delay + timelock_to_round + max_confirmation_delay;
    // The latest a freeze confirms after EndRound. The operator can send ExtendedRound until the
    // watchtower's UnspentKickoff, a reaction to EndRound, burns its generator. It can then kick
    // off from an extended connector until that connector's UnspentKickoff, a reaction to
    // ExtendedRound, confirms. The freeze is a reaction to that kickoff.
    let late_freeze = reaction + reaction + reaction;
    // EndRound to the next Round, which must fit a late freeze, the ReadyToReimburse slash
    // timelock and the slash's confirmation.
    let no_challenge_wait = late_freeze + ready_to_reimburse_slash + max_confirmation_delay;

    // Assert is the operator's reaction to PostChallenge, plus the proving time.
    let assert_timeout = reaction + sp1_proving_time;
    // Disprove is the watchtower's reaction to a bad Assert, plus the decryption time.
    let disprove_timeout = reaction + decryption_time;
    // The watchtower's claim covers the chain up to its PostChallenge deadline. Between the
    // deadline and ChallengeTimeout, the deadline height becomes final and PostChallenge confirms.
    let claim_to_challenge_timeout = reaction;
    // The work race. A malicious operator's proof needs a chain that differs from Bitcoin at or
    // below its kickoff's height, so it mines a private fork from the block before the kickoff.
    // PostChallenge confirms before ChallengeTimeout opens, so after the claim the operator mines
    // at most until ChallengeTimeout opens, then during the assert timeout and while AssertTimeout
    // confirms.
    let mining_after_claim = claim_to_challenge_timeout + assert_timeout + max_confirmation_delay;
    // The deadline counts from the freeze, which comes after the kickoff, so the claim covers at
    // least this delay. A later freeze adds blocks to both chains, which only helps the honest
    // side. The honest 55% over this delay must out-mine a 45% attacker over the delay plus
    // `mining_after_claim`, so the delay must exceed 0.45 / 0.10 = 4.5 times that. This is the
    // smallest block count above it.
    let post_challenge_delay = 9 * mining_after_claim / 2 + 1;
    let challenge_timeout = post_challenge_delay + claim_to_challenge_timeout;
    // An honest operator clears a malicious freeze before the round slash opens. It queues
    // ChallengeTimeout and DisproveTimeout when it sees the freeze, so neither waits for finality.
    // The watchtower can front-run ChallengeTimeout until it confirms, then the operator's Assert
    // (its reaction to PostChallenge, inside the assert timeout), the disprove timeout and
    // DisproveTimeout's confirmation follow.
    let round_slash = challenge_timeout
        + max_confirmation_delay
        + assert_timeout
        + disprove_timeout
        + max_confirmation_delay;
    // BurnConnectors must not burn a late freeze before a slash confirms. The EndRound slash opens
    // at the round slash timelock, but until it confirms the operator can move the collateral with
    // ReadyToReimburse. The ReadyToReimburse slash is then already open and needs one more
    // confirmation, before the next Round can move the collateral again.
    let burn_connectors = late_freeze + round_slash + 2 * max_confirmation_delay;

    ProtocolParamset {
        network,
        garbling,
        genesis_height,
        genesis_chain_state_hash,
        max_confirmation_delay,
        timelock_to_round,
        timelock_to_ready_to_reimburse: no_challenge_wait - timelock_to_round,
        burn_connectors_timelock: burn_connectors,
        num_burn_connectors: 128,
        num_burn_connectors_per_setup: 5,
        challenge_timeout_timelock: challenge_timeout,
        ready_to_reimburse_slash_timelock: ready_to_reimburse_slash,
        round_slash_timelock: round_slash,
        assert_timeout_timelock: assert_timeout,
        disprove_timeout_timelock: disprove_timeout,
        num_round_txs,
        num_kickoffs_per_round,
        extended_round_num_kickoffs,
        num_signed_extended_kickoffs_per_deposit: 1,
        bridge_amount: Amount::from_sat(1_000_000_000),
        challenge_source_utxo_value: Amount::from_sat(990),
        collateral_funding_amount: Amount::from_sat(600_000),
        user_takes_after: 200,
        bridge_version: BRIDGE_VERSION,
        winternitz_log_d: 4,
    }
}

/// The default regtest protocol paramset. `max_confirmation_delay` is 12 blocks, leaving room
/// above the 5-block test finality depth for two-step CPFP fee-payer confirmation and reorgs, and
/// `sp1_proving_time` is 3 blocks.
pub const REGTEST_PARAMSET: ProtocolParamset = timelocked_paramset(
    Network::Regtest,
    12,
    3,
    REGTEST_GARBLING,
    0,
    REGTEST_GENESIS_CHAIN_STATE_HASH,
    3,
    3,
    10,
);

/// Mainnet protocol paramset. `max_confirmation_delay` is half a day and `sp1_proving_time` is one
/// day.
///
/// Production values are dummy until the network's header-chain genesis is determined.
pub const MAINNET_PARAMSET: ProtocolParamset = timelocked_paramset(
    Network::Bitcoin,
    BLOCKS_PER_HALF_DAY,
    BLOCKS_PER_DAY,
    PRODUCTION_GARBLING,
    MAINNET_GENESIS_HEIGHT,
    MAINNET_GENESIS_CHAIN_STATE_HASH,
    100,
    1,
    85,
);

/// Testnet4 protocol paramset. `max_confirmation_delay` is half a day and `sp1_proving_time` is
/// one day.
///
/// Production values are dummy until the network's header-chain genesis is determined.
pub const TESTNET4_PARAMSET: ProtocolParamset = timelocked_paramset(
    Network::Testnet4,
    BLOCKS_PER_HALF_DAY,
    BLOCKS_PER_DAY,
    PRODUCTION_GARBLING,
    TESTNET4_GENESIS_HEIGHT,
    TESTNET4_GENESIS_CHAIN_STATE_HASH,
    100,
    1,
    85,
);

/// Citrea devnet protocol paramset (Bitcoin signet, 10s block time). `max_confirmation_delay` is
/// 16 blocks (2m 40s, leaving room above a 5-block finality depth) and `sp1_proving_time` is 180
/// blocks (30 minutes).
///
/// Production values are dummy until the network's header-chain genesis is determined.
pub const DEVNET_PARAMSET: ProtocolParamset = timelocked_paramset(
    Network::Signet,
    16,
    180,
    PRODUCTION_GARBLING,
    DEVNET_GENESIS_HEIGHT,
    DEVNET_GENESIS_CHAIN_STATE_HASH,
    100,
    1,
    85,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_signed_extended_kickoffs_above_extended_count() {
        let mut paramset = REGTEST_PARAMSET;
        paramset.num_signed_extended_kickoffs_per_deposit =
            paramset.extended_round_num_kickoffs + 1;
        assert!(paramset.validate().is_err());

        paramset.num_signed_extended_kickoffs_per_deposit = paramset.extended_round_num_kickoffs;
        assert!(paramset.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_garbling_params() {
        let mut paramset = REGTEST_PARAMSET;
        paramset.garbling.cut_count = paramset.garbling.circuit_count;
        assert!(paramset.validate().is_err());

        paramset.garbling = REGTEST_PARAMSET.garbling;
        paramset.garbling.vsss_block_size += 1;
        assert!(paramset.validate().is_err());
    }

    #[test]
    fn rejects_invalid_burn_connector_counts() {
        let mut paramset = REGTEST_PARAMSET;
        paramset.num_burn_connectors_per_setup = 0;
        assert!(paramset.validate().is_err());

        paramset.num_burn_connectors_per_setup = paramset.num_burn_connectors + 1;
        assert!(paramset.validate().is_err());

        paramset.num_burn_connectors_per_setup = paramset.num_burn_connectors;
        assert!(paramset.validate().is_ok());
    }

    /// The race inequalities C1 to C9 of `docs/timelocks.md`, checked against the recipe's
    /// independent inputs (`D = max_confirmation_delay`, per-network `X`, `Y = D`, and
    /// `P = ⌊4.5 · (X + 3D)⌋ + 1`) rather than values derived from the timelocks under test. Also
    /// checks C1 and C3 at the default watchtower delay (`T_CT - D - X`).
    #[test]
    fn timelocks_satisfy_the_race_inequalities() {
        for (paramset, x, default_full_proving_pct) in [
            (&REGTEST_PARAMSET, 3u32, 42u32),
            (&MAINNET_PARAMSET, u32::from(BLOCKS_PER_DAY), 42u32),
            (&TESTNET4_PARAMSET, u32::from(BLOCKS_PER_DAY), 42u32),
            (&DEVNET_PARAMSET, 180u32, 40u32),
        ] {
            paramset.validate().unwrap();
            let d = u32::from(paramset.max_confirmation_delay);
            let y = d;
            let p = (9 * (x + 3 * d)) / 2 + 1;
            let t_r = u32::from(paramset.timelock_to_round);
            let k = u32::from(paramset.reimburse_kickoff_timelock());
            let t_srr = u32::from(paramset.ready_to_reimburse_slash_timelock);
            let t_sr = u32::from(paramset.round_slash_timelock);
            let t_ct = u32::from(paramset.challenge_timeout_timelock);
            let t_at = u32::from(paramset.assert_timeout_timelock);
            let t_dt = u32::from(paramset.disprove_timeout_timelock);
            let t_bc = u32::from(paramset.burn_connectors_timelock);
            let p_default = u32::from(paramset.default_post_challenge_delay());

            assert_eq!(u32::from(paramset.proving_time()), x);

            let inequalities = [
                ("C1 PostChallenge before ChallengeTimeout", p + d <= t_ct),
                (
                    "C1 default PostChallenge with proving time",
                    p_default + x + d <= t_ct,
                ),
                ("C2 Disprove before DisproveTimeout", y + d <= t_dt),
                (
                    "C3 work race (45% at max delay)",
                    9 * (t_ct + t_at + d) < 11 * p,
                ),
                (
                    "C3 work race (at default delay with full proving time)",
                    default_full_proving_pct * (t_ct + t_at + d)
                        < (100 - default_full_proving_pct) * p_default,
                ),
                (
                    "C3 work race (44% at default delay with fast proving)",
                    44 * (p_default + t_at + 2 * d) < 56 * p_default,
                ),
                ("C4 slash after a delayed ReadyToReimburse", d <= t_r),
                ("C5 slash after a late kickoff", t_srr + 4 * d <= k),
                (
                    "C6 slash before BurnChallenge",
                    t_srr <= t_sr && t_sr + 5 * d <= t_bc,
                ),
                ("C7 Assert before AssertTimeout", x + d <= t_at),
                (
                    "C8 malicious freeze cleared before the round slash",
                    t_ct + x + t_dt + 3 * d <= t_sr,
                ),
                (
                    "C9 next Round after a freeze during ReadyToReimburse",
                    t_r + 2 * d <= t_srr,
                ),
            ];
            for (name, holds) in inequalities {
                assert!(holds, "{}: {name}", paramset.network);
            }
        }
    }

    #[test]
    fn embedded_paramsets_match_their_networks() {
        assert_eq!(
            ProtocolParamset::for_network(Network::Regtest).unwrap(),
            &REGTEST_PARAMSET
        );
        assert_eq!(
            ProtocolParamset::for_network(Network::Bitcoin).unwrap(),
            &MAINNET_PARAMSET
        );
        assert_eq!(
            ProtocolParamset::for_network(Network::Testnet4).unwrap(),
            &TESTNET4_PARAMSET
        );
        assert_eq!(
            ProtocolParamset::for_network(Network::Signet).unwrap(),
            &DEVNET_PARAMSET
        );
        assert_eq!(
            ProtocolParamset::from_network_name("devnet").unwrap(),
            &DEVNET_PARAMSET
        );
        assert_eq!(
            ProtocolParamset::from_network_name("mainnet").unwrap(),
            &MAINNET_PARAMSET
        );
        assert!(ProtocolParamset::for_network(Network::Testnet).is_err());
        assert!(ProtocolParamset::from_network_name("testnet").is_err());
    }
}
