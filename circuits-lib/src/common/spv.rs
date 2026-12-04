//! SPV (Simplified Payment Verification)
//! This module provides the SPV structure and verification logic for the bridge circuit.
//! It includes the transaction, block inclusion proof, block header, and MMR inclusion proof.

use super::{merkle_tree::BlockInclusionProof, transaction::CircuitTransaction};
use crate::header_chain::{mmr_guest::MMRGuest, mmr_native::MMRInclusionProof, CircuitBlockHeader};
use borsh::{BorshDeserialize, BorshSerialize};

/// SPV (Simplified Payment Verification) structure that contains
/// the transaction, block inclusion proof, block header, and MMR inclusion proof.
#[derive(Eq, PartialEq, Clone, Debug, BorshDeserialize, BorshSerialize)]
pub struct SPV {
    pub transaction: CircuitTransaction,
    pub block_inclusion_proof: BlockInclusionProof,
    pub block_header: CircuitBlockHeader,
    pub mmr_inclusion_proof: MMRInclusionProof,
}

impl SPV {
    pub fn new(
        transaction: CircuitTransaction,
        block_inclusion_proof: BlockInclusionProof,
        block_header: CircuitBlockHeader,
        mmr_inclusion_proof: MMRInclusionProof,
    ) -> Self {
        SPV {
            transaction,
            block_inclusion_proof,
            block_header,
            mmr_inclusion_proof,
        }
    }

    pub fn transaction_matches_block_merkle_root(&self) -> bool {
        let mid_state_txid: [u8; 32] = self.transaction.mid_state_txid();
        self.block_inclusion_proof.get_root(mid_state_txid) == self.block_header.merkle_root
    }

    /// Verifies the SPV proof using the provided MMRGuest.
    pub fn verify(&self, mmr_guest: MMRGuest) -> bool {
        if !self.transaction_matches_block_merkle_root() {
            return false;
        }
        let block_hash = self.block_header.compute_block_hash();
        mmr_guest.verify_proof(block_hash, &self.mmr_inclusion_proof)
    }
}

#[cfg(test)]
mod tests {
    use borsh::BorshDeserialize;

    use crate::{
        common::{
            merkle_tree::BitcoinMerkleTree,
            spv::SPV,
            test_data::{MAINNET_BLOCK_HEADERS, MAINNET_BLOCK_TRANSACTIONS},
            transaction::CircuitTransaction,
        },
        header_chain::{mmr_guest::MMRGuest, mmr_native::MMRNative, CircuitBlockHeader},
    };

    #[test]
    fn verifies_mainnet_coinbase_spv_against_mmr() {
        let mut mmr_native = MMRNative::new();
        let mut mmr_guest = MMRGuest::new();
        let block_headers = MAINNET_BLOCK_HEADERS
            .iter()
            .map(|header| CircuitBlockHeader::try_from_slice(header).unwrap())
            .collect::<Vec<CircuitBlockHeader>>();
        let txs = MAINNET_BLOCK_TRANSACTIONS
            .iter()
            .map(|tx| CircuitTransaction(bitcoin::consensus::deserialize(tx).unwrap()))
            .collect::<Vec<CircuitTransaction>>();
        let merkle_proofs = txs
            .iter()
            .map(|tx| BitcoinMerkleTree::new_mid_state(std::slice::from_ref(tx)).generate_proof(0))
            .collect::<Vec<_>>();

        for (tip_height, header) in block_headers.iter().enumerate() {
            mmr_native.append(header.compute_block_hash());
            mmr_guest.append(header.compute_block_hash());

            for proof_height in 0..tip_height {
                let (mmr_leaf, mmr_proof) = mmr_native.generate_proof(proof_height as u32).unwrap();
                assert_eq!(mmr_leaf, block_headers[proof_height].compute_block_hash());

                let spv = SPV::new(
                    txs[proof_height].clone(),
                    merkle_proofs[proof_height].clone(),
                    block_headers[proof_height].clone(),
                    mmr_proof,
                );
                assert!(spv.transaction_matches_block_merkle_root());
                assert!(spv.verify(mmr_guest.clone()));
            }
        }
    }
}
