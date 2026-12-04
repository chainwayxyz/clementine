//! Database tables of the state machines and their duties.

mod duty;
mod state_machine;

pub use duty::{DutyBacklog, DutyRecord};
pub use state_machine::StateMachineRecord;
