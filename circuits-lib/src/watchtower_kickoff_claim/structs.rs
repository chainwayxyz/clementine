use borsh::{BorshDeserialize, BorshSerialize};

use crate::common::recursive_proof::RecursiveProof;

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WorkOnlyCircuitInput {
    /// Header chain proof whose journal provides the verified chain state.
    pub hcp_proof: RecursiveProof,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WorkOnlyCircuitOutput {
    pub total_work: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WorkOnlyCircuitJournal {
    pub output: WorkOnlyCircuitOutput,
    pub genesis_state_hash: [u8; 32],
}
