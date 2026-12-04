use crate::{
    common::{
        kickoff::{verify_kickoff, KickoffVerificationError},
        light_client::LightClientCircuitOutput,
        op_return::KickoffOpReturnData,
        operator_payout::{verify_operator_payout_tx, OperatorPayoutVerificationError},
        storage_proof::{verify_storage_proofs, StorageProofVerificationError},
        transaction::CircuitTransaction,
    },
    header_chain::mmr_guest::MMRGuest,
};

use super::structs::OperatorPayoutProof;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorPayoutEvidenceVerificationError {
    Kickoff(KickoffVerificationError),
    PayoutBlockNotInHcpMmr,
    PayoutMmrHeightUnknown,
    PayoutNotBeforeKickoff,
    LcpBlockNotInHcpMmr,
    LcpMmrHeightUnknown,
    LcpNotBeforeKickoff,
    InvalidStorageProof(StorageProofVerificationError),
    MoveTxidMismatch,
    InvalidOperatorPayoutTx(OperatorPayoutVerificationError),
}

pub fn verify_operator_payout_kickoff(
    kickoff_tx: &CircuitTransaction,
    kickoff_parent_tx: &CircuitTransaction,
    operator_tweaked_xonly_pk: [u8; 32],
) -> Result<KickoffOpReturnData, OperatorPayoutEvidenceVerificationError> {
    verify_kickoff(kickoff_tx, kickoff_parent_tx, operator_tweaked_xonly_pk)
        .map_err(OperatorPayoutEvidenceVerificationError::Kickoff)
}

/// Verifies one payout and one LCP-backed Bridge snapshot for the kickoff move.
///
/// All heights are relative to the first block represented by the HCP MMR.
pub fn verify_operator_payout_evidence(
    kickoff_op_return: KickoffOpReturnData,
    payout_proof: &OperatorPayoutProof,
    lcp_output: &LightClientCircuitOutput,
    hcp_block_hashes_mmr: MMRGuest,
    kickoff_relative_height: u32,
) -> Result<(), OperatorPayoutEvidenceVerificationError> {
    if !payout_proof.payout_spv.verify(hcp_block_hashes_mmr.clone()) {
        return Err(OperatorPayoutEvidenceVerificationError::PayoutBlockNotInHcpMmr);
    }
    let payout_relative_height = hcp_block_hashes_mmr
        .leaf_index_from_proof_position(&payout_proof.payout_spv.mmr_inclusion_proof)
        .ok_or(OperatorPayoutEvidenceVerificationError::PayoutMmrHeightUnknown)?;
    let lcp_block_hash = lcp_output.latest_da_state.block_hash;
    if !hcp_block_hashes_mmr.verify_proof(lcp_block_hash, &payout_proof.lcp_mmr_proof) {
        return Err(OperatorPayoutEvidenceVerificationError::LcpBlockNotInHcpMmr);
    }
    let lcp_relative_height = hcp_block_hashes_mmr
        .leaf_index_from_proof_position(&payout_proof.lcp_mmr_proof)
        .ok_or(OperatorPayoutEvidenceVerificationError::LcpMmrHeightUnknown)?;
    let (withdrawal_outpoint_txid, withdrawal_vout, proved_move_txid) =
        verify_storage_proofs(&payout_proof.storage_proof, lcp_output.l2_state_root)
            .map_err(OperatorPayoutEvidenceVerificationError::InvalidStorageProof)?;
    if *proved_move_txid != kickoff_op_return.move_txid {
        return Err(OperatorPayoutEvidenceVerificationError::MoveTxidMismatch);
    }

    verify_payout_at_heights(
        kickoff_op_return,
        &payout_proof.payout_spv.transaction,
        payout_proof.payout_input_index,
        (*withdrawal_outpoint_txid, withdrawal_vout),
        payout_relative_height,
        lcp_relative_height,
        kickoff_relative_height,
    )
}

/// Shared payout predicate after chain inclusion and Bridge storage have been authenticated.
/// All three heights must use the same origin (absolute on the host, relative in the guest).
pub fn verify_payout_at_heights(
    kickoff: KickoffOpReturnData,
    payout: &CircuitTransaction,
    input_index: u32,
    withdrawal: ([u8; 32], u32),
    payout_height: u32,
    checkpoint_height: u32,
    kickoff_height: u32,
) -> Result<(), OperatorPayoutEvidenceVerificationError> {
    if payout_height >= kickoff_height {
        return Err(OperatorPayoutEvidenceVerificationError::PayoutNotBeforeKickoff);
    }
    if checkpoint_height >= kickoff_height {
        return Err(OperatorPayoutEvidenceVerificationError::LcpNotBeforeKickoff);
    }
    verify_operator_payout_tx(
        payout,
        input_index,
        withdrawal.0,
        withdrawal.1,
        kickoff.operator_pk,
    )
    .map_err(OperatorPayoutEvidenceVerificationError::InvalidOperatorPayoutTx)
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, script::PushBytesBuf, transaction::Version, Amount, OutPoint,
        ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };

    use super::verify_operator_payout_kickoff;
    use crate::{
        common::kickoff::KickoffVerificationError::{
            Malformed, ParentKeyMismatch, ParentTxidMismatch, ParentVoutOutOfBounds,
        },
        common::{op_return::KICKOFF_OP_RETURN_DATA_LEN, transaction::CircuitTransaction},
        operator_kickoff_challenge::payout::OperatorPayoutEvidenceVerificationError::Kickoff,
    };

    const OPERATOR_TWEAKED_PK: [u8; 32] = [
        0xf9, 0x30, 0x8a, 0x01, 0x92, 0x58, 0xc3, 0x10, 0x49, 0x34, 0x4f, 0x85, 0xf8, 0x9d, 0x52,
        0x29, 0xb5, 0x31, 0xc8, 0x45, 0x83, 0x6f, 0x99, 0xb0, 0x86, 0x01, 0xf1, 0x13, 0xbc, 0xe0,
        0x36, 0xf9,
    ];
    const OTHER_TWEAKED_PK: [u8; 32] = [0x77; 32];

    #[test]
    fn rejects_valid_payout_when_parent_vout_key_differs() {
        let parent_tx = tx(vec![], vec![operator_key_path_output(OTHER_TWEAKED_PK)]);
        let kickoff_tx = valid_kickoff_tx(&parent_tx, 0);

        let error = verify_operator_payout_kickoff(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap_err();

        assert_eq!(error, Kickoff(ParentKeyMismatch));
    }

    #[test]
    fn checks_kickoff_parent_txid_before_accepting_parent_key_mismatch() {
        let parent_tx = tx(vec![], vec![operator_key_path_output(OPERATOR_TWEAKED_PK)]);
        let wrong_parent_tx = tx(vec![], vec![operator_key_path_output(OTHER_TWEAKED_PK)]);
        let kickoff_tx = valid_kickoff_tx(&parent_tx, 0);

        let error = verify_operator_payout_kickoff(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(wrong_parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap_err();

        assert_eq!(error, Kickoff(ParentTxidMismatch));
    }

    #[test]
    fn rejects_out_of_bounds_kickoff_parent_vout() {
        let parent_tx = tx(vec![], vec![operator_key_path_output(OPERATOR_TWEAKED_PK)]);
        let kickoff_tx = valid_kickoff_tx(&parent_tx, 9);

        let error = verify_operator_payout_kickoff(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap_err();

        assert_eq!(error, Kickoff(ParentVoutOutOfBounds));
    }

    #[test]
    fn accepts_unsigned_kickoff_when_selected_parent_vout_key_matches() {
        let parent_tx = tx(
            vec![],
            vec![
                operator_key_path_output(OTHER_TWEAKED_PK),
                operator_key_path_output(OPERATOR_TWEAKED_PK),
            ],
        );
        let kickoff_tx = valid_kickoff_tx(&parent_tx, 1);

        let kickoff_op_return = verify_operator_payout_kickoff(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap();

        assert_eq!(kickoff_op_return.operator_pk, OPERATOR_TWEAKED_PK);
    }

    #[test]
    fn rejects_kickoff_without_single_input() {
        let parent_tx = tx(vec![], vec![operator_key_path_output(OPERATOR_TWEAKED_PK)]);
        let mut kickoff_tx = valid_kickoff_tx(&parent_tx, 0);
        kickoff_tx.input.clear();

        let error = verify_operator_payout_kickoff(
            &CircuitTransaction(kickoff_tx),
            &CircuitTransaction(parent_tx),
            OPERATOR_TWEAKED_PK,
        )
        .unwrap_err();

        assert_eq!(error, Kickoff(Malformed));
    }

    fn valid_kickoff_tx(parent_tx: &Transaction, vout: u32) -> Transaction {
        tx(
            vec![OutPoint {
                txid: parent_tx.compute_txid(),
                vout,
            }],
            vec![
                anyone_can_spend_output(),
                kickoff_op_return_output(),
                anyone_can_spend_output(),
            ],
        )
    }

    fn tx(input_outpoints: Vec<OutPoint>, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: input_outpoints
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs,
        }
    }

    fn operator_key_path_output(tweaked_pk: [u8; 32]) -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: p2tr_script_pubkey(tweaked_pk),
        }
    }

    fn p2tr_script_pubkey(tweaked_pk: [u8; 32]) -> ScriptBuf {
        let mut script = Vec::with_capacity(34);
        script.push(0x51);
        script.push(0x20);
        script.extend_from_slice(&tweaked_pk);
        ScriptBuf::from_bytes(script)
    }

    fn anyone_can_spend_output() -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }
    }

    fn kickoff_op_return_output() -> TxOut {
        let mut data = [0u8; KICKOFF_OP_RETURN_DATA_LEN];
        data[32..].copy_from_slice(&OPERATOR_TWEAKED_PK);

        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(
                PushBytesBuf::try_from(data.to_vec()).expect("small OP_RETURN push is valid"),
            ),
        }
    }
}

#[cfg(test)]
mod evidence_tests {
    use alloy_primitives::{Bytes, U256};
    use bitcoin::{
        absolute::LockTime, hashes::Hash, script::PushBytesBuf, transaction::Version, Amount,
        OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };
    use jmt::{mock::MockTreeStore, JellyfishMerkleTree};
    use sha2::Sha256;

    use super::{verify_operator_payout_evidence, OperatorPayoutEvidenceVerificationError};
    use crate::{
        common::{
            light_client::{LatestDaState, LightClientCircuitOutput},
            merkle_tree::BitcoinMerkleTree,
            op_return::KickoffOpReturnData,
            recursive_proof::RecursiveProof,
            spv::SPV,
            storage_proof::{
                citrea_storage_key_hash, deposit_storage_key, deposit_txid_to_index_storage_key,
                withdrawal_txid_storage_key, withdrawal_vout_storage_key, CitreaStorageProof,
                StorageProof,
            },
            transaction::CircuitTransaction,
            verification_mode::GuestVerificationMode,
        },
        header_chain::{mmr_guest::MMRGuest, mmr_native::MMRNative, CircuitBlockHeader},
        operator_kickoff_challenge::structs::OperatorPayoutProof,
    };

    const OPERATOR_PK: [u8; 32] = [0x11; 32];
    const KICKOFF_MOVE: [u8; 32] = [0xaa; 32];
    const REPLACEMENT_MOVE: [u8; 32] = [0xbb; 32];
    const WITHDRAWAL_OUTPOINT_TXID: [u8; 32] = [0xcc; 32];
    const WITHDRAWAL_VOUT: u32 = 1;
    const DEPOSIT_INDEX: u32 = 7;
    const PAYOUT_RELATIVE_HEIGHT: u32 = 2;
    const LCP_RELATIVE_HEIGHT: u32 = 3;
    const KICKOFF_RELATIVE_HEIGHT: u32 = 4;
    const MMR_LEAF_COUNT: u32 = 8;

    struct EvidenceFixture {
        payout_proof: OperatorPayoutProof,
        lcp_output: LightClientCircuitOutput,
        hcp_mmr: MMRGuest,
        kickoff_op_return: KickoffOpReturnData,
    }

    impl EvidenceFixture {
        fn verify(&self) -> Result<(), OperatorPayoutEvidenceVerificationError> {
            verify_operator_payout_evidence(
                self.kickoff_op_return,
                &self.payout_proof,
                &self.lcp_output,
                self.hcp_mmr.clone(),
                KICKOFF_RELATIVE_HEIGHT,
            )
        }
    }

    /// Builds authenticated payout evidence over synthetic Bridge storage and Bitcoin blocks.
    fn build_fixture(
        proved_move_txid: [u8; 32],
        lcp_relative_height: u32,
        payout_relative_height: u32,
    ) -> EvidenceFixture {
        let bridge_store = MockTreeStore::default();
        let bridge_tree = JellyfishMerkleTree::<_, Sha256>::new(&bridge_store);
        let (bridge_root, batch) = bridge_tree
            .put_value_set(
                vec![
                    (
                        citrea_storage_key_hash(deposit_storage_key(DEPOSIT_INDEX)),
                        Some(U256::from_be_bytes(REPLACEMENT_MOVE).as_le_bytes().to_vec()),
                    ),
                    (
                        citrea_storage_key_hash(deposit_txid_to_index_storage_key(
                            proved_move_txid,
                        )),
                        Some(U256::from(DEPOSIT_INDEX + 1).as_le_bytes().to_vec()),
                    ),
                    (
                        citrea_storage_key_hash(withdrawal_txid_storage_key(DEPOSIT_INDEX)),
                        Some(
                            U256::from_be_bytes(WITHDRAWAL_OUTPOINT_TXID)
                                .as_le_bytes()
                                .to_vec(),
                        ),
                    ),
                    (
                        citrea_storage_key_hash(withdrawal_vout_storage_key(DEPOSIT_INDEX)),
                        Some(
                            U256::from(WITHDRAWAL_VOUT.swap_bytes())
                                .as_le_bytes()
                                .to_vec(),
                        ),
                    ),
                ],
                0,
            )
            .unwrap();
        bridge_store.write_tree_update_batch(batch).unwrap();

        let payout_tx = CircuitTransaction(Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(WITHDRAWAL_OUTPOINT_TXID),
                    vout: WITHDRAWAL_VOUT,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(
                    PushBytesBuf::try_from(OPERATOR_PK.to_vec()).expect("32-byte push is valid"),
                ),
            }],
        });

        let block_inclusion_proof =
            BitcoinMerkleTree::new_mid_state(std::slice::from_ref(&payout_tx)).generate_proof(0);
        let payout_merkle_root = block_inclusion_proof.get_root(payout_tx.mid_state_txid());
        let headers = (0..MMR_LEAF_COUNT)
            .map(|relative_height| CircuitBlockHeader {
                version: 2,
                prev_block_hash: [relative_height as u8; 32],
                merkle_root: if relative_height == payout_relative_height {
                    payout_merkle_root
                } else {
                    [0x40 + relative_height as u8; 32]
                },
                time: 0,
                bits: 0,
                nonce: relative_height,
            })
            .collect::<Vec<CircuitBlockHeader>>();

        let mut mmr_native = MMRNative::new();
        let mut hcp_mmr = MMRGuest::new();
        for header in &headers {
            let block_hash = header.compute_block_hash();
            mmr_native.append(block_hash);
            hcp_mmr.append(block_hash);
        }
        let (_, payout_mmr_proof) = mmr_native.generate_proof(payout_relative_height).unwrap();
        let (_, lcp_mmr_proof) = mmr_native.generate_proof(lcp_relative_height).unwrap();

        EvidenceFixture {
            payout_proof: OperatorPayoutProof {
                // Unused: these tests call the evidence checks with an LCP output directly.
                lcp: RecursiveProof {
                    journal: Vec::new(),
                    verification_mode: GuestVerificationMode::Verify,
                },
                lcp_mmr_proof,
                payout_spv: SPV::new(
                    payout_tx,
                    block_inclusion_proof,
                    headers[payout_relative_height as usize].clone(),
                    payout_mmr_proof,
                ),
                storage_proof: StorageProof {
                    storage_proof_utxo: citrea_storage_proof(
                        &bridge_tree,
                        withdrawal_txid_storage_key(DEPOSIT_INDEX),
                        Some(U256::from_be_bytes(WITHDRAWAL_OUTPOINT_TXID)),
                    ),
                    storage_proof_vout: citrea_storage_proof(
                        &bridge_tree,
                        withdrawal_vout_storage_key(DEPOSIT_INDEX),
                        Some(U256::from(WITHDRAWAL_VOUT.swap_bytes())),
                    ),
                    storage_proof_deposit_index: citrea_storage_proof(
                        &bridge_tree,
                        deposit_txid_to_index_storage_key(proved_move_txid),
                        Some(U256::from(DEPOSIT_INDEX + 1)),
                    ),
                    move_txid: proved_move_txid,
                    index: DEPOSIT_INDEX,
                },
                payout_input_index: 0,
            },
            lcp_output: lcp_output(
                headers[lcp_relative_height as usize].compute_block_hash(),
                bridge_root.0,
            ),
            hcp_mmr,
            kickoff_op_return: KickoffOpReturnData {
                move_txid: KICKOFF_MOVE,
                operator_pk: OPERATOR_PK,
            },
        }
    }

    /// Builds a Citrea storage proof for `storage_key` against the given tree. `Some(value)`
    /// produces a present (`"y"`) proof, `None` an absent (`"n"`) proof.
    fn citrea_storage_proof(
        tree: &JellyfishMerkleTree<'_, MockTreeStore, Sha256>,
        storage_key: [u8; 32],
        value: Option<U256>,
    ) -> CitreaStorageProof {
        let (_, proof) = tree
            .get_with_proof(citrea_storage_key_hash(storage_key), 0)
            .unwrap();
        let (value, marker) = match value {
            Some(value) => (value, b"y".as_slice()),
            None => (U256::ZERO, b"n".as_slice()),
        };
        CitreaStorageProof {
            key: storage_key,
            value,
            proof: vec![
                Bytes::from(borsh::to_vec(&proof).unwrap()),
                Bytes::from(marker.to_vec()),
            ],
        }
    }

    fn lcp_output(block_hash: [u8; 32], l2_state_root: [u8; 32]) -> LightClientCircuitOutput {
        LightClientCircuitOutput {
            l2_state_root,
            lcp_state_root: [0; 32],
            light_client_proof_method_id: [0; 8],
            latest_da_state: LatestDaState {
                block_hash,
                block_height: 0,
                total_work: [0; 32],
                current_target_bits: 0,
                epoch_start_time: 0,
                prev_11_timestamps: [0; 11],
            },
            last_l2_height: 0,
            last_sequencer_commitment_index: 0,
        }
    }

    #[test]
    fn accepts_lcp_before_payout() {
        let fixture = build_fixture(
            KICKOFF_MOVE,
            PAYOUT_RELATIVE_HEIGHT - 1,
            PAYOUT_RELATIVE_HEIGHT,
        );
        assert_eq!(fixture.verify(), Ok(()));
    }

    #[test]
    fn accepts_retained_mapping_after_current_deposit_is_replaced() {
        let fixture = build_fixture(KICKOFF_MOVE, LCP_RELATIVE_HEIGHT, PAYOUT_RELATIVE_HEIGHT);
        assert_eq!(fixture.verify(), Ok(()));
    }

    #[test]
    fn accepts_lcp_at_payout_height() {
        let fixture = build_fixture(KICKOFF_MOVE, PAYOUT_RELATIVE_HEIGHT, PAYOUT_RELATIVE_HEIGHT);
        assert_eq!(fixture.verify(), Ok(()));
    }

    #[test]
    fn rejects_move_that_differs_from_kickoff() {
        let fixture = build_fixture(
            REPLACEMENT_MOVE,
            LCP_RELATIVE_HEIGHT,
            PAYOUT_RELATIVE_HEIGHT,
        );
        assert_eq!(
            fixture.verify(),
            Err(OperatorPayoutEvidenceVerificationError::MoveTxidMismatch)
        );
    }

    #[test]
    fn rejects_payout_at_kickoff_height() {
        // The payout must strictly precede the kickoff; a payout at the kickoff height is
        // rejected even when the kickoff move maps to the paid withdrawal.
        let fixture = build_fixture(KICKOFF_MOVE, LCP_RELATIVE_HEIGHT, KICKOFF_RELATIVE_HEIGHT);

        assert_eq!(
            fixture.verify(),
            Err(OperatorPayoutEvidenceVerificationError::PayoutNotBeforeKickoff)
        );
    }

    #[test]
    fn rejects_lcp_at_or_after_kickoff() {
        for (name, lcp_relative_height) in [
            ("at kickoff", KICKOFF_RELATIVE_HEIGHT),
            ("after kickoff", KICKOFF_RELATIVE_HEIGHT + 1),
        ] {
            let fixture = build_fixture(KICKOFF_MOVE, lcp_relative_height, PAYOUT_RELATIVE_HEIGHT);
            assert_eq!(
                fixture.verify(),
                Err(OperatorPayoutEvidenceVerificationError::LcpNotBeforeKickoff),
                "matrix row: {name}"
            );
        }
    }
}
