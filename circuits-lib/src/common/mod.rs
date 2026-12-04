//! # Common Module
//! This module contains common constants and utility functions used across the SP1 circuits in the Clementine protocol.
//! It includes definitions for constants related to the bridge amount, number of outputs, transaction assertions, and watchtowers.
//! It also provides hashing functions for cryptographic operations, such as double SHA256 and single SHA256 hashing,
//! as well as a utility function to hash two nodes together.
//! The `ZkvmGuest` trait defines the interface for zkVM guest interactions,
//! allowing for reading from the host, committing data, and verifying proofs.

pub mod claimed_block;
pub mod constants;
pub mod groth16;
pub mod hashes;
pub mod header_chain;
pub mod kickoff;
pub mod light_client;
pub mod merkle_tree;
pub mod network;
pub mod op_return;
pub mod operator_payout;
pub mod program_key;
pub mod receipt;
pub mod recursive_proof;
pub mod spv;
pub mod storage_proof;
pub mod taproot;
#[cfg(test)]
pub mod test_data;
pub mod transaction;
pub mod verification_mode;
pub mod zkvm;

pub const NETWORK_TYPE: &str = {
    #[cfg(test)]
    {
        "testnet4"
    }
    #[cfg(not(test))]
    {
        match option_env!("BITCOIN_NETWORK") {
            Some(network) if matches!(network.as_bytes(), b"mainnet") => "mainnet",
            Some(network) if matches!(network.as_bytes(), b"testnet4") => "testnet4",
            Some(network) if matches!(network.as_bytes(), b"signet") => "signet",
            Some(network) if matches!(network.as_bytes(), b"regtest") => "regtest",
            None => "mainnet",
            _ => panic!("Invalid network type"),
        }
    }
};

pub const fn get_network() -> &'static str {
    NETWORK_TYPE
}
