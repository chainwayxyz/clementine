//! The guest ELFs, each with its program key.

use bitcoin::Network;
use circuits_lib::{
    common::{constants::header_chain_program_key, program_key::ProgramKey},
    operator_kickoff_challenge::watchtower_kickoff_claim_program_key,
};
use eyre::{eyre, Result};

use crate::sp1::Guest;

// Generated from the checked-in ELFs by scripts/build_sp1_guests.py. Included here rather than
// in circuits-lib, which guests compile: a guest cannot embed its own program key.
include!("../../circuits-lib/src/generated/operator_kickoff_challenge_program_keys.rs");

macro_rules! elf {
    ($name:literal) => {
        include_bytes!(concat!("../../sp1-circuits/elfs/", $name, ".elf"))
    };
}

pub(crate) fn unsupported(network: Network) -> eyre::Report {
    eyre!("unsupported Bitcoin network: {network:?}")
}

pub fn header_chain(network: Network) -> Result<Guest> {
    let elf: &[u8] = match network {
        Network::Bitcoin => elf!("mainnet-header-chain"),
        Network::Testnet4 => elf!("testnet4-header-chain"),
        Network::Signet => elf!("signet-header-chain"),
        Network::Regtest => elf!("regtest-header-chain"),
        _ => return Err(unsupported(network)),
    };
    let key = header_chain_program_key(network).ok_or_else(|| unsupported(network))?;
    Ok(Guest { elf, key })
}

pub fn watchtower_kickoff_claim(network: Network) -> Result<Guest> {
    let elf: &[u8] = match network {
        Network::Bitcoin => elf!("mainnet-watchtower-kickoff-claim"),
        Network::Testnet4 => elf!("testnet4-watchtower-kickoff-claim"),
        Network::Signet => elf!("signet-watchtower-kickoff-claim"),
        Network::Regtest => elf!("regtest-watchtower-kickoff-claim"),
        _ => return Err(unsupported(network)),
    };
    let key = watchtower_kickoff_claim_program_key(network).ok_or_else(|| unsupported(network))?;
    Ok(Guest { elf, key })
}

pub fn operator_kickoff_challenge(network: Network) -> Result<Guest> {
    let (elf, key): (&[u8], _) = match network {
        Network::Bitcoin => (
            elf!("mainnet-operator-kickoff-challenge"),
            MAINNET_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
        ),
        Network::Testnet4 => (
            elf!("testnet4-operator-kickoff-challenge"),
            TESTNET4_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
        ),
        Network::Signet => (
            elf!("signet-operator-kickoff-challenge"),
            SIGNET_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
        ),
        Network::Regtest => (
            elf!("regtest-operator-kickoff-challenge"),
            REGTEST_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
        ),
        _ => return Err(unsupported(network)),
    };
    Ok(Guest { elf, key })
}
