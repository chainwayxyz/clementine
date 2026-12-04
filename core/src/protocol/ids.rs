pub use clementine_primitives::{
    CollateralOutpoint, KickoffConnector, KickoffId, KickoffSlot, RoundIdx, TransactionType,
};

use crate::protocol::deposit::DepositTreeLeaf;
use crate::protocol::tx;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Leaf {
    MoveToVault(tx::move_to_vault::MoveToVaultLeaf),
    EmergencyStop(tx::emergency_stop::EmergencyStopLeaf),
    CircuitGenerated(tx::circuit_generated::CircuitGeneratedLeaf),
    FreezeRound(tx::freeze_round::FreezeRoundLeaf),
    PostChallenge(tx::post_challenge::PostChallengeLeaf),
    Assert(tx::assert_tx::AssertLeaf),
    External(DepositTreeLeaf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    Round(tx::round::RoundInput),
    MoveToVault(tx::move_to_vault::MoveToVaultInput),
    EmergencyStop(tx::emergency_stop::EmergencyStopInput),
    ReadyToReimburse(tx::ready_to_reimburse::ReadyToReimburseInput),
    ExtendedRound(tx::extended_round::ExtendedRoundInput),
    Kickoff(tx::kickoff::KickoffInput),
    UnspentKickoff(tx::unspent_kickoff::UnspentKickoffInput),
    BurnUnusedKickoffConnectors(
        tx::burn_unused_kickoff_connectors::BurnUnusedKickoffConnectorsInput,
    ),
    Reimburse(tx::reimburse::ReimburseInput),
    Payout(tx::payout::PayoutInput),
    OptimisticPayout(tx::optimistic_payout::OptimisticPayoutInput),
    ReplacementDeposit(tx::replacement_deposit::ReplacementDepositInput),
    CircuitGenerated(tx::circuit_generated::CircuitGeneratedInput),
    FreezeRound(tx::freeze_round::FreezeRoundInput),
    BurnConnectors(tx::burn_connectors::BurnConnectorsInput),
    BurnChallenge(tx::burn_challenge::BurnChallengeInput),
    Slash(tx::slash::SlashInput),
    PostChallenge(tx::post_challenge::PostChallengeInput),
    Assert(tx::assert_tx::AssertInput),
    ChallengeTimeout(tx::challenge_timeout::ChallengeTimeoutInput),
    AssertTimeout(tx::assert_timeout::AssertTimeoutInput),
    Disprove(tx::disprove::DisproveInput),
    DisproveTimeout(tx::disprove_timeout::DisproveTimeoutInput),
    EndRound(tx::end_round::EndRoundInput),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Output {
    MoveToVault(tx::move_to_vault::MoveToVaultOutput),
    EmergencyStop(tx::emergency_stop::EmergencyStopOutput),
    Round(tx::round::RoundOutput),
    ReadyToReimburse(tx::ready_to_reimburse::ReadyToReimburseOutput),
    ExtendedRound(tx::extended_round::ExtendedRoundOutput),
    Kickoff(tx::kickoff::KickoffOutput),
    UnspentKickoff(tx::unspent_kickoff::UnspentKickoffOutput),
    BurnUnusedKickoffConnectors(
        tx::burn_unused_kickoff_connectors::BurnUnusedKickoffConnectorsOutput,
    ),
    Reimburse(tx::reimburse::ReimburseOutput),
    Payout(tx::payout::PayoutOutput),
    OptimisticPayout(tx::optimistic_payout::OptimisticPayoutOutput),
    ReplacementDeposit(tx::replacement_deposit::ReplacementDepositOutput),
    CircuitGenerated(tx::circuit_generated::CircuitGeneratedOutput),
    FreezeRound(tx::freeze_round::FreezeRoundOutput),
    BurnConnectors(tx::burn_connectors::BurnConnectorsOutput),
    BurnChallenge(tx::burn_challenge::BurnChallengeOutput),
    Slash(tx::slash::SlashOutput),
    PostChallenge(tx::post_challenge::PostChallengeOutput),
    Assert(tx::assert_tx::AssertOutput),
    ChallengeTimeout(tx::challenge_timeout::ChallengeTimeoutOutput),
    AssertTimeout(tx::assert_timeout::AssertTimeoutOutput),
    Disprove(tx::disprove::DisproveOutput),
    DisproveTimeout(tx::disprove_timeout::DisproveTimeoutOutput),
    EndRound(tx::end_round::EndRoundOutput),
}

impl From<tx::move_to_vault::MoveToVaultLeaf> for Leaf {
    fn from(value: tx::move_to_vault::MoveToVaultLeaf) -> Self {
        Self::MoveToVault(value)
    }
}

impl From<tx::emergency_stop::EmergencyStopLeaf> for Leaf {
    fn from(value: tx::emergency_stop::EmergencyStopLeaf) -> Self {
        Self::EmergencyStop(value)
    }
}

impl From<tx::circuit_generated::CircuitGeneratedLeaf> for Leaf {
    fn from(value: tx::circuit_generated::CircuitGeneratedLeaf) -> Self {
        Self::CircuitGenerated(value)
    }
}

impl From<tx::freeze_round::FreezeRoundLeaf> for Leaf {
    fn from(value: tx::freeze_round::FreezeRoundLeaf) -> Self {
        Self::FreezeRound(value)
    }
}

impl From<tx::post_challenge::PostChallengeLeaf> for Leaf {
    fn from(value: tx::post_challenge::PostChallengeLeaf) -> Self {
        Self::PostChallenge(value)
    }
}

impl From<tx::assert_tx::AssertLeaf> for Leaf {
    fn from(value: tx::assert_tx::AssertLeaf) -> Self {
        Self::Assert(value)
    }
}

impl From<DepositTreeLeaf> for Leaf {
    fn from(value: DepositTreeLeaf) -> Self {
        Self::External(value)
    }
}
