//! Source-bound state primitives for deterministic garbled setup replay.
//!
//! This module contains the stable source binding, signed peer-message
//! envelope, replay hashes, and source-bound secret derivation used by the
//! participant setup run.

pub(crate) mod garbled_state;
pub(crate) mod messages;
pub(crate) mod replay;
pub(crate) mod secrets;

pub(crate) use garbled_state::GarbledState;
pub(crate) use secrets::{
    GarbledSetupSecretRoot, PersistedSetupEntropy, CHALLENGE_PURPOSE, GARBLER_SECRETS_PURPOSE,
};
