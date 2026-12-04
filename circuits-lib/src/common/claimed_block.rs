use bitcoin::hashes::Hash;

use crate::{
    common::{merkle_tree::bitcoin_merkle_root_from_transactions, transaction::CircuitTransaction},
    header_chain::{mmr_guest::MMRGuest, mmr_native::MMRInclusionProof, CircuitBlockHeader},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimedBlockVerificationError {
    EmptyTransactionList,
    FirstTransactionNotCoinbase,
    MerkleRootMismatch,
    BlockHashNotInMmr,
    MmrProofHeightMismatch,
}

pub fn verify_claimed_block(
    claimed_block_txs: &[CircuitTransaction],
    claimed_block_header: &CircuitBlockHeader,
    mmr_inclusion_proof: &MMRInclusionProof,
    block_hashes_mmr: &MMRGuest,
    expected_relative_height: u32,
) -> Result<(), ClaimedBlockVerificationError> {
    let Some(merkle_root) = bitcoin_merkle_root_from_transactions(claimed_block_txs) else {
        return Err(ClaimedBlockVerificationError::EmptyTransactionList);
    };
    // A shorter list can share the root by reading two txids as one 64-byte transaction. A
    // leading coinbase fixes the tree depth, because hash bytes cannot form its null outpoint.
    if !claimed_block_txs[0].is_coinbase() {
        return Err(ClaimedBlockVerificationError::FirstTransactionNotCoinbase);
    }
    if merkle_root != claimed_block_header.merkle_root {
        return Err(ClaimedBlockVerificationError::MerkleRootMismatch);
    }

    let claimed_block_hash = claimed_block_header.compute_block_hash();
    if !block_hashes_mmr.verify_proof(claimed_block_hash, mmr_inclusion_proof) {
        return Err(ClaimedBlockVerificationError::BlockHashNotInMmr);
    }

    if block_hashes_mmr.leaf_index_from_proof_position(mmr_inclusion_proof)
        != Some(expected_relative_height)
    {
        return Err(ClaimedBlockVerificationError::MmrProofHeightMismatch);
    }

    Ok(())
}

pub fn find_block_tx_by_txid(
    block_txs: &[CircuitTransaction],
    txid: [u8; 32],
) -> Option<&CircuitTransaction> {
    block_txs
        .iter()
        .find(|tx| tx.compute_txid().to_byte_array() == txid)
}
