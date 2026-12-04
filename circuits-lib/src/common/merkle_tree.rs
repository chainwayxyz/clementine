//! # Bitcoin Merkle Tree Implementation
//! This module provides Bitcoin Merkle root calculation and a "mid-state" tree for generating secure SPV proofs.

use bitcoin::{hashes::Hash, merkle_tree as bitcoin_merkle_tree, TxMerkleNode};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::common::hashes::calculate_sha256;

use super::transaction::CircuitTransaction;

pub fn bitcoin_merkle_root_from_transactions(
    transactions: &[CircuitTransaction],
) -> Option<[u8; 32]> {
    bitcoin_merkle_tree::calculate_root(
        transactions
            .iter()
            .map(|tx| TxMerkleNode::from_byte_array(tx.compute_txid().to_byte_array())),
    )
    .map(|root| root.to_byte_array())
}

/// Represents a Bitcoin Merkle tree.
#[derive(Debug, Clone)]
pub struct BitcoinMerkleTree {
    nodes: Vec<Vec<[u8; 32]>>,
}

impl BitcoinMerkleTree {
    /// Constructs a "mid-state" Merkle tree, designed for generating secure SPV (Simplified Payment Verification) proofs.
    /// This structure, when used with `BlockInclusionProof::get_root`,
    /// helps mitigate vulnerabilities associated with standard Bitcoin Merkle trees in SPV contexts, such as certain forms of hash duplication or ambiguity attacks (e.g., CVE-2012-2459).
    /// Also please check:
    /// <https://bitslog.com/2018/06/09/leaf-node-weakness-in-bitcoin-merkle-tree-design/> with the suggested fix:
    /// <https://bitslog.com/2018/08/21/simple-change-to-the-bitcoin-merkleblock-command-to-protect-from-leaf-node-weakness-in-transaction-merkle-tree/>
    ///
    /// The leaves of this tree are transaction identifiers (`mid_state_txid()`), not typically standard Bitcoin txids (double-SHA256 of the transaction).
    /// The internal nodes of this "mid-state" tree are constructed differently from a standard Bitcoin Merkle tree:
    /// `N_parent = SHA256(SHA256(N_child_left) || SHA256(N_child_right))`
    /// where `N_child_left` and `N_child_right` are nodes from the level below in this mid-state tree.
    ///
    /// The root of this mid-state tree (`Root_ms`) is an intermediate hash. The actual Bitcoin block Merkle root
    /// is expected to be `SHA256(Root_ms)`, as demonstrated in the test cases.
    ///
    /// The security enhancement for SPV comes from how proofs generated from this tree are verified:
    /// specifically, sibling nodes from this tree's proof path are further hashed with `SHA256`
    /// before being combined in the standard `double_SHA256` Merkle path computation during proof verification (see `BlockInclusionProof::get_root`).
    /// This acts as a domain separation, ensuring that the internal nodes of this mid-state tree cannot be misinterpreted
    /// as leaf txids or other hash types during verification.
    pub fn new_mid_state(transactions: &[CircuitTransaction]) -> Self {
        if transactions.len() == 1 {
            // root is the coinbase mid-state txid
            return BitcoinMerkleTree {
                nodes: vec![vec![transactions[0].mid_state_txid()]],
            };
        }

        let mid_state_txids: Vec<[u8; 32]> =
            transactions.iter().map(|tx| tx.mid_state_txid()).collect();

        let mut tree = BitcoinMerkleTree {
            nodes: vec![mid_state_txids], // Level 0: Leaf nodes (mid-state txids)
        };

        // Construct the tree
        let mut curr_level_offset: usize = 1;
        let mut prev_level_size = tree.nodes[0].len();
        let mut preimage: [u8; 64] = [0; 64]; // Preimage for SHA256(SHA256(LeftChild) || SHA256(RightChild))
        while prev_level_size > 1 {
            tree.nodes.push(vec![]);
            for i in 0..(prev_level_size / 2) {
                let left_child_node = tree.nodes[curr_level_offset - 1][i * 2];
                let right_child_node = tree.nodes[curr_level_offset - 1][i * 2 + 1];

                if left_child_node == right_child_node {
                    // This check is also present in the mid-state tree construction.
                    // While the primary defense is in the proof verification, preventing duplicate
                    // inputs at this stage is good practice.
                    panic!("Duplicate hashes in the Merkle tree, indicating mutation");
                }
                // Preimage construction: SHA256(LeftChildNode) || SHA256(RightChildNode)
                preimage[..32].copy_from_slice(&calculate_sha256(&left_child_node));
                preimage[32..].copy_from_slice(&calculate_sha256(&right_child_node));
                // The new node is SHA256 of this preimage
                let combined_mid_state_hash = calculate_sha256(&preimage);
                tree.nodes[curr_level_offset].push(combined_mid_state_hash);
            }
            // Handle odd number of nodes at the previous level by duplicating the last node's hash processing
            if prev_level_size % 2 == 1 {
                let mut preimage: [u8; 64] = [0; 64];
                let last_node = tree.nodes[curr_level_offset - 1][prev_level_size - 1];
                // Preimage: SHA256(LastNode) || SHA256(LastNode)
                preimage[..32].copy_from_slice(&calculate_sha256(&last_node));
                preimage[32..].copy_from_slice(&calculate_sha256(&last_node));
                let combined_mid_state_hash = calculate_sha256(&preimage);
                tree.nodes[curr_level_offset].push(combined_mid_state_hash);
            }
            curr_level_offset += 1;
            prev_level_size = prev_level_size.div_ceil(2);
        }
        tree
    }

    /// Given an index, returns the path of sibling nodes from the "mid-state" Merkle tree.
    fn get_idx_path(&self, index: u32) -> Vec<[u8; 32]> {
        assert!(
            index < self.nodes[0].len() as u32,
            "Index out of bounds when trying to get path from mid-state Merkle tree"
        );
        let mut path = vec![];
        let mut level = 0;
        let mut i = index;

        while level < self.nodes.len() as u32 - 1 {
            if i % 2 == 1 {
                // Current node is a right child, sibling is to the left
                path.push(self.nodes[level as usize][i as usize - 1]);
            } else if (self.nodes[level as usize].len() - 1) as u32 == i {
                // Current node is a left child and the last one (odd one out)
                path.push(self.nodes[level as usize][i as usize]); // Sibling is itself (implicitly, due to duplication rule)
            } else {
                // Current node is a left child, sibling is to the right
                path.push(self.nodes[level as usize][(i + 1) as usize]);
            }
            level += 1;
            i /= 2;
        }
        path
    }

    /// Generates a Merkle proof for a given index in the "mid-state" Merkle tree.
    pub fn generate_proof(&self, idx: u32) -> BlockInclusionProof {
        let path = self.get_idx_path(idx);
        BlockInclusionProof::new(idx, path)
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug, BorshDeserialize, BorshSerialize)]
pub struct BlockInclusionProof {
    idx: u32,
    merkle_proof: Vec<[u8; 32]>, // These are sibling nodes from the "mid-state" Merkle tree
}

impl BlockInclusionProof {
    pub fn new(idx: u32, merkle_proof: Vec<[u8; 32]>) -> Self {
        BlockInclusionProof { idx, merkle_proof }
    }

    /// Calculates the Merkle root given a leaf transaction mid-state transaction ID (`mid_state_txid`)
    /// and the Merkle proof path (sibling nodes from the "mid-state" tree).
    ///
    /// The core of the SPV security enhancement is here:
    /// Each `merkle_proof` element (a sibling node from the mid-state tree) is first hashed
    /// with `calculate_sha256`. This transformed hash is then used in the standard Bitcoin
    /// Merkle combination step but with single hash (`calculate_sha256`).
    ///
    /// If `leaf` is the current hash and `P_mid_state` is a sibling from the proof path:
    /// `next_hash = SHA256(SHA256(leaf) || SHA256(P_mid_state))` (or reversed order).
    ///
    /// This ensures that elements from the mid-state tree's structure are treated distinctly
    /// from the leaf transaction IDs, preventing cross-interpretation and related attacks.
    /// The final hash should be the main Bitcoin block Merkle root.
    pub fn get_root(&self, mid_state_txid: [u8; 32]) -> [u8; 32] {
        // mid_state_txid is the leaf but the transaction is hashed with SHA256, not DSHA256.
        let mut preimage: [u8; 64] = [0; 64];
        let mut combined_hash: [u8; 32] = mid_state_txid;
        let mut index = self.idx;
        let mut level: u32 = 0;
        while level < self.merkle_proof.len() as u32 {
            // Get the sibling node from the mid-state tree proof path
            let mid_state_sibling_node = self.merkle_proof[level as usize];
            // Secure SPV step: transform the mid-state sibling node by SHA256-ing it
            // before using it in the double-SHA256 combination.
            let processed_sibling_hash = calculate_sha256(&mid_state_sibling_node);
            let processed_combined_hash = calculate_sha256(&combined_hash);

            if index.is_multiple_of(2) {
                // `combined_hash` is the left child
                preimage[..32].copy_from_slice(&processed_combined_hash);
                preimage[32..].copy_from_slice(&processed_sibling_hash); // Use the SHA256'd mid-state sibling
                combined_hash = calculate_sha256(&preimage);
            } else {
                // `combined_hash` is the right child
                if processed_sibling_hash == processed_combined_hash {
                    panic!("Merkle proof is invalid: left hash matches combined hash");
                }
                preimage[..32].copy_from_slice(&processed_sibling_hash); // Use the SHA256'd mid-state sibling
                preimage[32..].copy_from_slice(&processed_combined_hash);
                combined_hash = calculate_sha256(&preimage);
            }
            level += 1;
            index /= 2;
        }
        // If index is not zero here, the proof was invalid (didn't reach the root or indexing was off)
        // We return [0u8; 32] to indicate an invalid proof
        if index != 0 {
            return [0u8; 32];
        }
        calculate_sha256(&combined_hash) // This should be the Bitcoin block's Merkle root
    }
}
