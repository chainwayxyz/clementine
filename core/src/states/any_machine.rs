//! One list for every kind of state machine the state manager runs.

use clementine_errors::BridgeError;
use eyre::Context as _;

use super::chain::ChainView;
use super::context::StateContext;
use super::garbled_challenge::GarbledChallengeStateMachine;
use super::kickoff_watcher::KickoffWatcher;
use super::machine::{StateMachine, StateMachineCore};
use super::round::RoundStateMachine;
use crate::states::db::StateMachineRecord;

/// A state machine of any kind, held in the state manager's single list of machines.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum AnyMachine {
    Round(StateMachine<RoundStateMachine>),
    GarbledChallenge(StateMachine<GarbledChallengeStateMachine>),
    KickoffWatcher(StateMachine<KickoffWatcher>),
}

/// Runs the same expression against the wrapped machine, whichever kind it is.
macro_rules! with_machine {
    ($target:expr, $machine:ident => $body:expr) => {
        match $target {
            AnyMachine::Round($machine) => $body,
            AnyMachine::GarbledChallenge($machine) => $body,
            AnyMachine::KickoffWatcher($machine) => $body,
        }
    };
}

impl AnyMachine {
    /// Identifies this kind of machine in the `state_machines` table.
    pub fn machine_type(&self) -> &'static str {
        match self {
            AnyMachine::Round(_) => RoundStateMachine::MACHINE_TYPE,
            AnyMachine::GarbledChallenge(_) => GarbledChallengeStateMachine::MACHINE_TYPE,
            AnyMachine::KickoffWatcher(_) => KickoffWatcher::MACHINE_TYPE,
        }
    }

    /// Identifies this machine among the others of its kind in the `state_machines` table.
    pub fn machine_key(&self) -> String {
        with_machine!(self, machine => machine.machine_key())
    }

    pub fn describe(&self) -> String {
        with_machine!(self, machine => machine.describe())
    }

    /// The highest finalized height whose events are all applied.
    pub fn scanned_through(&self) -> u32 {
        with_machine!(self, machine => machine.scanned_through())
    }

    pub fn set_scanned_through(&mut self, scanned_through: u32) {
        with_machine!(self, machine => machine.set_scanned_through(scanned_through))
    }

    /// Whether no event can be produced for this machine any more.
    pub fn is_idle(&self) -> bool {
        with_machine!(self, machine => machine.is_idle())
    }

    pub fn watched_outpoints(&self) -> Vec<bitcoin::OutPoint> {
        with_machine!(self, machine => machine.watched_outpoints())
    }

    pub fn as_round(&self) -> Option<&StateMachine<RoundStateMachine>> {
        match self {
            AnyMachine::Round(machine) => Some(machine),
            _ => None,
        }
    }

    pub fn as_round_mut(&mut self) -> Option<&mut StateMachine<RoundStateMachine>> {
        match self {
            AnyMachine::Round(machine) => Some(machine),
            _ => None,
        }
    }

    pub fn as_garbled_challenge(&self) -> Option<&StateMachine<GarbledChallengeStateMachine>> {
        match self {
            AnyMachine::GarbledChallenge(machine) => Some(machine),
            _ => None,
        }
    }

    /// Serializes this machine into the row that stores it.
    pub fn to_record(&self) -> eyre::Result<StateMachineRecord> {
        let state_json = with_machine!(self, machine => serde_json::to_string(machine))
            .wrap_err_with(|| format!("Failed to serialize {}", self.describe()))?;

        Ok(StateMachineRecord {
            machine_type: self.machine_type().to_string(),
            machine_key: self.machine_key(),
            state_json,
            scanned_through: self.scanned_through(),
            is_idle: self.is_idle(),
        })
    }

    /// Applies the earliest event this machine has in `view`, and says whether there was one.
    pub async fn apply_next_event(
        &mut self,
        view: &ChainView,
        context: &mut StateContext,
    ) -> Result<bool, BridgeError> {
        with_machine!(self, machine => machine.apply_next_event(view, context).await)
    }
}
