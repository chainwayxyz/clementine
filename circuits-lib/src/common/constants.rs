//! # Common Constants
//! Common constants used for SP1 circuits in the Clementine protocol.
//! These constants are used across various modules to ensure consistency and correctness in the circuit operations.
//! They include constants for the number of outputs, transaction assertions, and watchtowers.
//! ## Header Chain Program Keys
//! These constants represent the program keys of the header chain circuit for each network, such as Mainnet, Testnet4, Signet, and Regtest.

use crate::common::{
    network::{BitcoinNetwork, BITCOIN_NETWORK},
    program_key::ProgramKey,
};

// Header chain program keys are generated from the checked-in ELFs by
// scripts/build_sp1_guests.py.
include!("../generated/header_chain_program_keys.rs");

pub const HEADER_CHAIN_PROGRAM_KEY: ProgramKey = match BITCOIN_NETWORK {
    BitcoinNetwork::Regtest => REGTEST_HEADER_CHAIN_PROGRAM_KEY,
    BitcoinNetwork::Signet => SIGNET_HEADER_CHAIN_PROGRAM_KEY,
    BitcoinNetwork::Testnet4 => TESTNET4_HEADER_CHAIN_PROGRAM_KEY,
    BitcoinNetwork::Mainnet => MAINNET_HEADER_CHAIN_PROGRAM_KEY,
};

pub fn header_chain_program_key(network: bitcoin::Network) -> Option<ProgramKey> {
    match network {
        bitcoin::Network::Bitcoin => Some(MAINNET_HEADER_CHAIN_PROGRAM_KEY),
        bitcoin::Network::Testnet4 => Some(TESTNET4_HEADER_CHAIN_PROGRAM_KEY),
        bitcoin::Network::Signet => Some(SIGNET_HEADER_CHAIN_PROGRAM_KEY),
        bitcoin::Network::Regtest => Some(REGTEST_HEADER_CHAIN_PROGRAM_KEY),
        _ => None,
    }
}
