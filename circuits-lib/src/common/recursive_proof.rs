//! The output of another circuit, which a guest verifies with SP1 recursion.
//!
//! Both the header chain proof and Citrea's light client proof reach a guest the same
//! way, so they share this type and its verifier instead of each keeping their own.

use borsh::{BorshDeserialize, BorshSerialize};

use crate::common::{verification_mode::GuestVerificationMode, zkvm::ZkvmGuest};

/// The journal of another circuit's proof. The guest names the journal it expects and the
/// host supplies the matching compressed proof.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct RecursiveProof {
    pub journal: Vec<u8>,
    pub verification_mode: GuestVerificationMode,
}

/// Returns the journal of a proof of `program`, a recursion key.
///
/// The returned journal is the one the proof vouches for, so callers can decode it
/// directly instead of reconciling it with a separately supplied copy.
pub fn verify_recursive_proof<'a>(
    guest: &impl ZkvmGuest,
    proof: &'a RecursiveProof,
    program: [u32; 8],
) -> &'a [u8] {
    if proof.verification_mode.should_verify() {
        guest.verify(program, &proof.journal);
    }
    &proof.journal
}
