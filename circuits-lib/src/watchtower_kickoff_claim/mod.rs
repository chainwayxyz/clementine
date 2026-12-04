//! Watchtower work-only circuit.
//!
//! This circuit verifies a header-chain proof and commits its total work plus
//! genesis state hash.

pub mod structs;

use crate::{
    common::{header_chain::verify_header_chain_output, zkvm::ZkvmGuest},
    watchtower_kickoff_claim::structs::{
        WorkOnlyCircuitInput, WorkOnlyCircuitJournal, WorkOnlyCircuitOutput,
    },
};

pub fn watchtower_kickoff_claim_circuit(guest: &impl ZkvmGuest) {
    let input: WorkOnlyCircuitInput = guest.read_from_host();

    let hcp = verify_header_chain_output(guest, &input.hcp_proof);

    let output = WorkOnlyCircuitOutput {
        total_work: hcp.chain_state.total_work[16..32]
            .try_into()
            .expect("slice length is 16 bytes"),
    };

    guest.commit(&WorkOnlyCircuitJournal {
        output,
        genesis_state_hash: hcp.genesis_state_hash,
    });
}
