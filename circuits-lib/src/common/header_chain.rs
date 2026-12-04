use crate::{
    common::{
        constants::HEADER_CHAIN_PROGRAM_KEY,
        recursive_proof::{verify_recursive_proof, RecursiveProof},
        zkvm::ZkvmGuest,
    },
    header_chain::BlockHeaderCircuitOutput,
};

/// Returns the header chain output that `proof` vouches for.
///
/// The output is decoded from the proven journal rather than taken from a separate
/// input, so there is no second copy to bind it to.
pub fn verify_header_chain_output(
    guest: &impl ZkvmGuest,
    proof: &RecursiveProof,
) -> BlockHeaderCircuitOutput {
    let journal = verify_recursive_proof(guest, proof, HEADER_CHAIN_PROGRAM_KEY.recursion);
    let hcp: BlockHeaderCircuitOutput =
        borsh::from_slice(journal).expect("Failed to deserialize header chain journal");
    assert_eq!(
        HEADER_CHAIN_PROGRAM_KEY.recursion, hcp.method_id,
        "Invalid method ID for header chain circuit: expected {:?}, got {:?}",
        HEADER_CHAIN_PROGRAM_KEY.recursion, hcp.method_id
    );
    hcp
}
