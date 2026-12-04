#[cfg(test)]
fn block_contains_txid(
    block_txs: &[crate::common::transaction::CircuitTransaction],
    txid: [u8; 32],
) -> bool {
    crate::common::claimed_block::find_block_tx_by_txid(block_txs, txid).is_some()
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, hashes::Hash, transaction::Version, OutPoint, Transaction, TxIn, TxOut,
    };
    use borsh::BorshDeserialize;

    use super::block_contains_txid;
    use crate::{
        common::test_data::{MAINNET_BLOCK_HEADERS, MAINNET_BLOCK_TRANSACTIONS},
        common::{
            claimed_block::{verify_claimed_block, ClaimedBlockVerificationError},
            merkle_tree::bitcoin_merkle_root_from_transactions,
            transaction::CircuitTransaction,
        },
        header_chain::{mmr_native::MMRNative, CircuitBlockHeader},
    };

    fn tx() -> Transaction {
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    fn coinbase_tx() -> Transaction {
        let mut coinbase_tx = tx();
        coinbase_tx.input.push(TxIn {
            previous_output: OutPoint::null(),
            ..Default::default()
        });
        coinbase_tx
    }

    #[test]
    fn finds_kickoff_tx_by_recomputed_txid() {
        let kickoff_tx = tx();
        let kickoff_tx_id = kickoff_tx.compute_txid().to_byte_array();

        assert!(block_contains_txid(
            &[CircuitTransaction::from(kickoff_tx)],
            kickoff_tx_id,
        ));
    }

    #[test]
    fn rejects_missing_kickoff_tx() {
        assert!(!block_contains_txid(&[], [42; 32]));
    }

    #[test]
    fn validates_claimed_block_from_full_tx_list() {
        let block_txs = vec![CircuitTransaction::from(coinbase_tx())];
        let block_header = CircuitBlockHeader {
            version: 1,
            prev_block_hash: [0; 32],
            merkle_root: bitcoin_merkle_root_from_transactions(&block_txs).unwrap(),
            time: 0,
            bits: 0,
            nonce: 0,
        };
        let mut mmr_native = MMRNative::new();
        mmr_native.append(block_header.compute_block_hash());
        let (_, mmr_inclusion_proof) = mmr_native.generate_proof(0).unwrap();
        let mmr_guest = mmr_native.to_guest_mmr();

        assert!(verify_claimed_block(
            &block_txs,
            &block_header,
            &mmr_inclusion_proof,
            &mmr_guest,
            0
        )
        .is_ok());
    }

    #[test]
    fn rejects_claimed_block_without_leading_coinbase() {
        let block_txs = vec![CircuitTransaction::from(tx())];
        let block_header = CircuitBlockHeader {
            version: 1,
            prev_block_hash: [0; 32],
            merkle_root: bitcoin_merkle_root_from_transactions(&block_txs).unwrap(),
            time: 0,
            bits: 0,
            nonce: 0,
        };
        let mut mmr_native = MMRNative::new();
        mmr_native.append(block_header.compute_block_hash());
        let (_, mmr_inclusion_proof) = mmr_native.generate_proof(0).unwrap();
        let mmr_guest = mmr_native.to_guest_mmr();

        assert_eq!(
            verify_claimed_block(
                &block_txs,
                &block_header,
                &mmr_inclusion_proof,
                &mmr_guest,
                0
            ),
            Err(ClaimedBlockVerificationError::FirstTransactionNotCoinbase)
        );
    }

    #[test]
    fn validates_claimed_block_mmr_proof_at_expected_relative_height() {
        let block_txs = vec![CircuitTransaction::from(coinbase_tx())];
        let block_header = CircuitBlockHeader {
            version: 1,
            prev_block_hash: [0; 32],
            merkle_root: bitcoin_merkle_root_from_transactions(&block_txs).unwrap(),
            time: 0,
            bits: 0,
            nonce: 0,
        };
        let expected_relative_height = 2;
        let mut mmr_native = MMRNative::new();
        mmr_native.append([0; 32]);
        mmr_native.append([1; 32]);
        mmr_native.append(block_header.compute_block_hash());
        let (_, mmr_inclusion_proof) = mmr_native.generate_proof(expected_relative_height).unwrap();
        let mmr_guest = mmr_native.to_guest_mmr();

        verify_claimed_block(
            &block_txs,
            &block_header,
            &mmr_inclusion_proof,
            &mmr_guest,
            expected_relative_height,
        )
        .unwrap();
    }

    #[test]
    fn validates_mainnet_block_noninclusion_witness_from_shared_fixture() {
        let expected_relative_height = 3;
        let claimed_block_header =
            CircuitBlockHeader::try_from_slice(&MAINNET_BLOCK_HEADERS[expected_relative_height])
                .unwrap();
        let claimed_block_txs = vec![CircuitTransaction(
            bitcoin::consensus::deserialize(MAINNET_BLOCK_TRANSACTIONS[expected_relative_height])
                .unwrap(),
        )];

        let mut mmr_native = MMRNative::new();
        for header in MAINNET_BLOCK_HEADERS
            .iter()
            .take(expected_relative_height + 1)
        {
            let header = CircuitBlockHeader::try_from_slice(header).unwrap();
            mmr_native.append(header.compute_block_hash());
        }
        let (_, mmr_inclusion_proof) = mmr_native
            .generate_proof(expected_relative_height as u32)
            .unwrap();
        let mmr_guest = mmr_native.to_guest_mmr();

        verify_claimed_block(
            &claimed_block_txs,
            &claimed_block_header,
            &mmr_inclusion_proof,
            &mmr_guest,
            expected_relative_height as u32,
        )
        .unwrap();
        assert!(!block_contains_txid(&claimed_block_txs, [42; 32]));
    }
}
