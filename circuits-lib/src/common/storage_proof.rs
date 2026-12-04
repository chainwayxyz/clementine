use std::ops::Deref;

use alloy_primitives::{Bytes, Keccak256, U256};
use borsh::{BorshDeserialize, BorshSerialize};
use jmt::KeyHash;
use sha2::{Digest, Sha256};

const ADDRESS: [u8; 20] = hex_literal::hex!("3100000000000000000000000000000000000002");

// Bridge.sol and ClementineActors.sol storage slots used in EIP-1186 storage proofs. Keep all key
// derivation here so clients, mocks, and verifiers share one layout.
pub const UTXOS_STORAGE_INDEX: [u8; 32] =
    hex_literal::hex!("0000000000000000000000000000000000000000000000000000000000000007");
pub const DEPOSIT_STORAGE_INDEX: [u8; 32] =
    hex_literal::hex!("0000000000000000000000000000000000000000000000000000000000000008");
pub const DEPOSIT_TXID_TO_INDEX_STORAGE_INDEX: [u8; 32] =
    hex_literal::hex!("000000000000000000000000000000000000000000000000000000000000000d");
pub const CLEMENTINE_ACTORS_OPERATOR_COLLATERAL_STORAGE_INDEX: [u8; 32] =
    hex_literal::hex!("000000000000000000000000000000000000000000000000000000000000000d");

/// Solidity long-bytes length encoding (`len * 2 + 1`) for a 36-byte serialized Bitcoin outpoint.
const OPERATOR_COLLATERAL_ENCODED_LEN: u64 = 36 * 2 + 1;

/// Returns the storage key for one `depositTxIds` element.
pub fn deposit_storage_key(index: u32) -> [u8; 32] {
    (dynamic_array_start(DEPOSIT_STORAGE_INDEX) + U256::from(index)).to_be_bytes()
}

/// Returns the storage key for one `withdrawalUTXOs[index].txId` field.
pub fn withdrawal_txid_storage_key(index: u32) -> [u8; 32] {
    (dynamic_array_start(UTXOS_STORAGE_INDEX) + U256::from(index) * U256::from(2)).to_be_bytes()
}

/// Returns the storage key for one `withdrawalUTXOs[index].outputId` field.
pub fn withdrawal_vout_storage_key(index: u32) -> [u8; 32] {
    (U256::from_be_bytes(withdrawal_txid_storage_key(index)) + U256::from(1)).to_be_bytes()
}

/// Returns the storage key for `depositTxIdToIndex[move_txid]`.
pub fn deposit_txid_to_index_storage_key(move_txid: [u8; 32]) -> [u8; 32] {
    mapping_storage_key(move_txid, DEPOSIT_TXID_TO_INDEX_STORAGE_INDEX)
}

/// Returns the three storage keys for `ClementineActors.operatorCollateralOutpoints[operator_key]`:
/// `[length_slot, data_slot_0, data_slot_1]`.
pub fn operator_collateral_storage_keys(operator_key: [u8; 32]) -> [[u8; 32]; 3] {
    let length_slot = mapping_storage_key(
        operator_key,
        CLEMENTINE_ACTORS_OPERATOR_COLLATERAL_STORAGE_INDEX,
    );
    let data_start = dynamic_array_start(length_slot);
    [
        length_slot,
        data_start.to_be_bytes(),
        (data_start + U256::from(1)).to_be_bytes(),
    ]
}

fn mapping_storage_key(key: [u8; 32], slot: [u8; 32]) -> [u8; 32] {
    let mut buf = [0_u8; 64];
    buf[..32].copy_from_slice(&key);
    buf[32..].copy_from_slice(&slot);
    let mut keccak = Keccak256::new();
    keccak.update(buf);
    keccak.finalize().into()
}

fn dynamic_array_start(slot: [u8; 32]) -> U256 {
    let mut keccak = Keccak256::new();
    keccak.update(slot);
    U256::from_be_bytes(keccak.finalize().into())
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Eq, BorshDeserialize, BorshSerialize)]
pub struct WithdrawalOutpointTxid(pub [u8; 32]);

impl Deref for WithdrawalOutpointTxid {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Eq, BorshDeserialize, BorshSerialize)]
pub struct MoveTxid(pub [u8; 32]);

impl Deref for MoveTxid {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// One storage slot from Citrea's `eth_getProof`: the storage key, its value and Citrea's two
/// proof items (see [`verify_storage_value`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
pub struct CitreaStorageProof {
    pub key: [u8; 32],
    pub value: U256,
    pub proof: Vec<Bytes>,
}

#[derive(Debug, Clone, Eq, PartialEq, BorshDeserialize, BorshSerialize, Default)]
pub struct StorageProof {
    pub storage_proof_utxo: CitreaStorageProof,
    pub storage_proof_vout: CitreaStorageProof,
    pub storage_proof_deposit_index: CitreaStorageProof,
    pub move_txid: [u8; 32],
    /// Zero-based `depositTxIds` position. `depositTxIdToIndex` stores this value plus one.
    pub index: u32,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StorageProofKind {
    WithdrawalUtxo,
    DepositIndex,
}

/// The proof-level state of a Citrea JMT storage key.
///
/// This deliberately does not apply EVM `SLOAD` semantics: `Present(U256::ZERO)` and
/// `Absent` both read as zero in Solidity, but they are different authenticated JMT states.
/// Callers may collapse `Absent` to zero only when the specific storage schema permits an
/// untouched key, such as an empty dynamic-array length slot.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum VerifiedStorageValue {
    /// The JMT contains the key. A zero value remains present.
    Present(U256),
    /// The JMT proof authenticates key non-membership; this is not a present zero leaf.
    Absent,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StorageProofVerificationError {
    DepositIndexMismatch,
    InvalidDepositTxidToIndexStorageKey {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    InvalidWithdrawalUtxoStorageKey {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    InvalidWithdrawalVoutStorageKey {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    InvalidStorageProofShape,
    /// The proof validly authenticates absence where the Bridge schema requires a present leaf.
    StorageDoesNotExist {
        kind: StorageProofKind,
    },
    InvalidJmtProofEncoding,
    InvalidJmtProof,
}

/// Verifies the immutable move-to-index mapping and withdrawal against one state root.
/// The mapping value must be `index + 1`; zero means the move txid is not a deposit.
/// The mapping and the withdrawal txid require authenticated JMT membership. The vout may be
/// authenticated as absent, which is output index 0.
pub fn verify_storage_proofs(
    storage_proof: &StorageProof,
    state_root: [u8; 32],
) -> Result<(WithdrawalOutpointTxid, u32, MoveTxid), StorageProofVerificationError> {
    let index_proof = &storage_proof.storage_proof_deposit_index;
    let utxo_proof = &storage_proof.storage_proof_utxo;
    let vout_proof = &storage_proof.storage_proof_vout;

    let expected = deposit_txid_to_index_storage_key(storage_proof.move_txid);
    if index_proof.key != expected {
        return Err(
            StorageProofVerificationError::InvalidDepositTxidToIndexStorageKey {
                expected,
                actual: index_proof.key,
            },
        );
    }
    let expected_index = U256::from(storage_proof.index) + U256::from(1);
    match verify_storage_value(index_proof, state_root)? {
        VerifiedStorageValue::Present(index) if index == expected_index => {}
        VerifiedStorageValue::Present(_) => {
            return Err(StorageProofVerificationError::DepositIndexMismatch)
        }
        VerifiedStorageValue::Absent => {
            return Err(StorageProofVerificationError::StorageDoesNotExist {
                kind: StorageProofKind::DepositIndex,
            })
        }
    }

    let expected = withdrawal_txid_storage_key(storage_proof.index);
    if utxo_proof.key != expected {
        return Err(
            StorageProofVerificationError::InvalidWithdrawalUtxoStorageKey {
                expected,
                actual: utxo_proof.key,
            },
        );
    }
    let expected = withdrawal_vout_storage_key(storage_proof.index);
    if vout_proof.key != expected {
        return Err(
            StorageProofVerificationError::InvalidWithdrawalVoutStorageKey {
                expected,
                actual: vout_proof.key,
            },
        );
    }
    verify_present_storage_value(StorageProofKind::WithdrawalUtxo, utxo_proof, state_root)?;
    // From Citrea's V3 fork, only storage slots that a transaction changes are committed, so a
    // withdrawal to output index 0 leaves its vout slot absent.
    verify_storage_value(vout_proof, state_root)?;
    let vout: [u8; 32] = vout_proof.value.to_be_bytes();
    Ok((
        WithdrawalOutpointTxid(utxo_proof.value.to_be_bytes()),
        u32::from_le_bytes(vout[28..].try_into().unwrap()),
        MoveTxid(storage_proof.move_txid),
    ))
}

/// Verifies both the JMT proof and the schema requirement that the key is stored.
///
/// `Present(U256::ZERO)` succeeds. Authenticated `Absent` fails because callers use this only for
/// Bridge fields that were necessarily written with a nonzero value, which Citrea stores.
fn verify_present_storage_value(
    kind: StorageProofKind,
    storage_proof: &CitreaStorageProof,
    expected_root_hash: [u8; 32],
) -> Result<(), StorageProofVerificationError> {
    match verify_storage_value(storage_proof, expected_root_hash)? {
        VerifiedStorageValue::Present(_) => Ok(()),
        VerifiedStorageValue::Absent => {
            Err(StorageProofVerificationError::StorageDoesNotExist { kind })
        }
    }
}

/// Verifies a raw Citrea JMT storage proof for the Bridge contract without applying EVM
/// default-zero semantics.
///
/// Citrea uses the EIP-1186 response shape but stores a Borsh-encoded JMT proof in `proof[0]`
/// and a membership marker in `proof[1]`: `"y"` proves the RPC `value` is a present leaf,
/// while `"n"` proves non-membership and requires the RPC `value` field to be zero. In
/// particular, `"y"` with value zero returns `Present(U256::ZERO)`, not `Absent`.
///
/// Callers must decide from the exact Solidity storage schema whether authenticated absence is
/// a valid logical zero. From Citrea's V3 fork, a transaction that writes zero to an unset slot
/// leaves it absent.
pub fn verify_storage_value(
    storage_proof: &CitreaStorageProof,
    expected_root_hash: [u8; 32],
) -> Result<VerifiedStorageValue, StorageProofVerificationError> {
    verify_storage_value_for_address(ADDRESS, storage_proof, expected_root_hash)
}

/// Verifies a raw Citrea JMT storage proof for `contract_address` without applying EVM
/// default-zero semantics. See [`verify_storage_value`].
pub fn verify_storage_value_for_address(
    contract_address: [u8; 20],
    storage_proof: &CitreaStorageProof,
    expected_root_hash: [u8; 32],
) -> Result<VerifiedStorageValue, StorageProofVerificationError> {
    let [jmt_proof, marker] = storage_proof.proof.as_slice() else {
        return Err(StorageProofVerificationError::InvalidStorageProofShape);
    };
    let (proved_value, result) = match marker.as_ref() {
        b"y" => (
            Some(storage_proof.value.as_le_bytes().to_vec()),
            VerifiedStorageValue::Present(storage_proof.value),
        ),
        b"n" if storage_proof.value == U256::ZERO => (None, VerifiedStorageValue::Absent),
        _ => return Err(StorageProofVerificationError::InvalidStorageProofShape),
    };

    let jmt_proof: jmt::proof::SparseMerkleProof<Sha256> = borsh::from_slice(jmt_proof)
        .map_err(|_| StorageProofVerificationError::InvalidJmtProofEncoding)?;
    let key_hash = citrea_storage_key_hash_inner(contract_address, storage_proof.key);
    jmt_proof
        .verify(jmt::RootHash(expected_root_hash), key_hash, proved_value)
        .map_err(|_| StorageProofVerificationError::InvalidJmtProof)?;

    Ok(result)
}

/// Verifies the three storage proofs of `ClementineActors.operatorCollateralOutpoints[operator_key]`
/// against `expected_root_hash` and returns the 36-byte serialized Bitcoin outpoint, if present.
pub fn verify_operator_collateral_storage_proof(
    actors_address: [u8; 20],
    operator_key: [u8; 32],
    proofs: &[CitreaStorageProof; 3],
    expected_root_hash: [u8; 32],
) -> Result<Option<[u8; 36]>, StorageProofVerificationError> {
    let expected_keys = operator_collateral_storage_keys(operator_key);
    if proofs
        .iter()
        .zip(expected_keys)
        .any(|(proof, expected)| proof.key != expected)
    {
        return Err(StorageProofVerificationError::InvalidStorageProofShape);
    }

    match verify_storage_value_for_address(actors_address, &proofs[0], expected_root_hash)? {
        VerifiedStorageValue::Absent => return Ok(None),
        VerifiedStorageValue::Present(v) if v == U256::ZERO => return Ok(None),
        VerifiedStorageValue::Present(v) if v == U256::from(OPERATOR_COLLATERAL_ENCODED_LEN) => {}
        VerifiedStorageValue::Present(_) => {
            return Err(StorageProofVerificationError::InvalidStorageProofShape);
        }
    }

    let VerifiedStorageValue::Present(word0) =
        verify_storage_value_for_address(actors_address, &proofs[1], expected_root_hash)?
    else {
        return Err(StorageProofVerificationError::InvalidStorageProofShape);
    };
    // A zero vout produces an all-zero second word, which Citrea V3 leaves absent in the JMT.
    let word1 =
        match verify_storage_value_for_address(actors_address, &proofs[2], expected_root_hash)? {
            VerifiedStorageValue::Present(v) => v.to_be_bytes::<32>(),
            VerifiedStorageValue::Absent => [0_u8; 32],
        };
    if word1[4..].iter().any(|&b| b != 0) {
        return Err(StorageProofVerificationError::InvalidStorageProofShape);
    }

    let mut outpoint_bytes = [0_u8; 36];
    outpoint_bytes[..32].copy_from_slice(&word0.to_be_bytes::<32>());
    outpoint_bytes[32..].copy_from_slice(&word1[..4]);
    Ok(Some(outpoint_bytes))
}

fn citrea_storage_key_hash_inner(contract_address: [u8; 20], storage_key: [u8; 32]) -> KeyHash {
    let kaddr = {
        let mut hasher: Sha256 = sha2::Digest::new_with_prefix(contract_address.as_slice());
        hasher.update(U256::from_be_bytes(storage_key).as_le_slice());
        let arr = hasher.finalize();
        U256::from_le_slice(&arr)
    };
    let storage_key = [b"E/s/".as_slice(), kaddr.as_le_slice()].concat();
    KeyHash::with::<Sha256>(storage_key)
}

/// Derives Citrea's JMT key hash for test proof generation.
#[cfg(any(test, feature = "test-utils"))]
pub fn citrea_storage_key_hash(storage_key: [u8; 32]) -> KeyHash {
    citrea_storage_key_hash_inner(ADDRESS, storage_key)
}

/// Derives Citrea's JMT key hash for an arbitrary contract for test proof generation.
#[cfg(any(test, feature = "test-utils"))]
pub fn citrea_storage_key_hash_for_address(
    contract_address: [u8; 20],
    storage_key: [u8; 32],
) -> KeyHash {
    citrea_storage_key_hash_inner(contract_address, storage_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jmt::{mock::MockTreeStore, JellyfishMerkleTree};

    /// Builds a synthetic Bridge JMT and its proofs. The production Bridge does not have
    /// `depositTxIdToIndex` yet, so no proof captured from a real Citrea node exists for it.
    /// Replace this with a captured fixture once that mapping is deployed.
    /// `mapping_value` is the stored `depositTxIdToIndex` value; `None` leaves it absent.
    fn fixture(index: u32, mapping_value: Option<u32>) -> (StorageProof, [u8; 32]) {
        fixture_with_values(
            index,
            [
                mapping_value.map(U256::from),
                Some(U256::from_be_bytes([4; 32])),
                Some(U256::ZERO),
            ],
        )
    }

    fn build_jmt_proofs<const N: usize>(
        contract_address: [u8; 20],
        keys: [[u8; 32]; N],
        values: [Option<U256>; N],
    ) -> ([CitreaStorageProof; N], [u8; 32]) {
        let store = MockTreeStore::default();
        let tree = JellyfishMerkleTree::<_, Sha256>::new(&store);
        let (root, batch) = tree
            .put_value_set(
                keys.iter().zip(values).filter_map(|(k, v)| {
                    v.map(|v| {
                        (
                            citrea_storage_key_hash_for_address(contract_address, *k),
                            Some(v.as_le_bytes().to_vec()),
                        )
                    })
                }),
                0,
            )
            .unwrap();
        store.write_tree_update_batch(batch).unwrap();
        let proofs: Vec<CitreaStorageProof> = keys
            .iter()
            .zip(values)
            .map(|(key, value)| {
                let (_, proof) = tree
                    .get_with_proof(
                        citrea_storage_key_hash_for_address(contract_address, *key),
                        0,
                    )
                    .unwrap();
                let marker = if value.is_some() { b"y" } else { b"n" };
                CitreaStorageProof {
                    key: *key,
                    value: value.unwrap_or_default(),
                    proof: vec![
                        borsh::to_vec(&proof).unwrap().into(),
                        marker.to_vec().into(),
                    ],
                }
            })
            .collect();
        (proofs.try_into().unwrap(), root.0)
    }

    /// The mapping, withdrawal txid and vout values; `None` leaves a slot absent.
    fn fixture_with_values(index: u32, values: [Option<U256>; 3]) -> (StorageProof, [u8; 32]) {
        let move_txid = [3; 32];
        let keys = [
            deposit_txid_to_index_storage_key(move_txid),
            withdrawal_txid_storage_key(index),
            withdrawal_vout_storage_key(index),
        ];
        let ([mapping, utxo, vout], root) = build_jmt_proofs(ADDRESS, keys, values);
        (
            StorageProof {
                storage_proof_utxo: utxo,
                storage_proof_vout: vout,
                storage_proof_deposit_index: mapping,
                move_txid,
                index,
            },
            root,
        )
    }

    #[test]
    fn first_deposit_is_stored_one_indexed_and_zero_vout_is_a_member() {
        let (proof, root) = fixture(0, Some(1));
        assert_eq!(
            verify_storage_proofs(&proof, root).unwrap(),
            (WithdrawalOutpointTxid([4; 32]), 0, MoveTxid([3; 32]))
        );
        let (proof, root) = fixture(0, None);
        assert_eq!(
            verify_storage_proofs(&proof, root),
            Err(StorageProofVerificationError::StorageDoesNotExist {
                kind: StorageProofKind::DepositIndex
            })
        );
        let (proof, root) = fixture(0, Some(0));
        assert_eq!(
            verify_storage_proofs(&proof, root),
            Err(StorageProofVerificationError::DepositIndexMismatch)
        );
    }

    #[test]
    fn zero_vout_may_be_absent_but_the_withdrawal_txid_may_not() {
        let txid = Some(U256::from_be_bytes([4; 32]));
        let (proof, root) = fixture_with_values(0, [Some(U256::from(1)), txid, None]);
        assert_eq!(
            verify_storage_proofs(&proof, root).unwrap(),
            (WithdrawalOutpointTxid([4; 32]), 0, MoveTxid([3; 32]))
        );
        let mut nonzero = proof;
        nonzero.storage_proof_vout.value = U256::from(1);
        assert_eq!(
            verify_storage_proofs(&nonzero, root),
            Err(StorageProofVerificationError::InvalidStorageProofShape)
        );

        let (proof, root) = fixture_with_values(0, [Some(U256::from(1)), None, None]);
        assert_eq!(
            verify_storage_proofs(&proof, root),
            Err(StorageProofVerificationError::StorageDoesNotExist {
                kind: StorageProofKind::WithdrawalUtxo
            })
        );
    }

    #[test]
    fn rejects_wrong_move_index_root_and_malformed_witness() {
        let (proof, root) = fixture(7, Some(8));
        assert!(verify_storage_proofs(&proof, root).is_ok());
        let mut wrong = proof.clone();
        wrong.index = 8;
        assert_eq!(
            verify_storage_proofs(&wrong, root),
            Err(StorageProofVerificationError::DepositIndexMismatch)
        );
        let mut wrong = proof.clone();
        wrong.move_txid = [9; 32];
        assert!(verify_storage_proofs(&wrong, root).is_err());
        assert!(verify_storage_proofs(&proof, [0; 32]).is_err());
        let mut wrong = proof;
        wrong.storage_proof_utxo.proof.pop();
        assert_eq!(
            verify_storage_proofs(&wrong, root),
            Err(StorageProofVerificationError::InvalidStorageProofShape)
        );
    }

    fn collateral_fixture(
        actors_address: [u8; 20],
        operator_key: [u8; 32],
        values: [Option<U256>; 3],
    ) -> ([CitreaStorageProof; 3], [u8; 32]) {
        build_jmt_proofs(
            actors_address,
            operator_collateral_storage_keys(operator_key),
            values,
        )
    }

    #[test]
    fn verifies_operator_collateral_storage_proof() {
        let actors = [0x22; 20];
        let operator = [0x11; 32];
        let txid = [0xAB; 32];
        let vout = 5u32.to_le_bytes();
        let mut word1 = [0u8; 32];
        word1[..4].copy_from_slice(&vout);

        let (proofs, root) = collateral_fixture(
            actors,
            operator,
            [
                Some(U256::from(OPERATOR_COLLATERAL_ENCODED_LEN)),
                Some(U256::from_be_bytes(txid)),
                Some(U256::from_be_bytes(word1)),
            ],
        );
        let mut expected = [0u8; 36];
        expected[..32].copy_from_slice(&txid);
        expected[32..].copy_from_slice(&vout);
        assert_eq!(
            verify_operator_collateral_storage_proof(actors, operator, &proofs, root).unwrap(),
            Some(expected)
        );
        assert!(
            verify_operator_collateral_storage_proof(actors, operator, &proofs, [0; 32]).is_err()
        );

        // Zero vout may leave the second data slot absent in Citrea V3 JMT.
        let (proofs, root) = collateral_fixture(
            actors,
            operator,
            [
                Some(U256::from(OPERATOR_COLLATERAL_ENCODED_LEN)),
                Some(U256::from_be_bytes(txid)),
                None,
            ],
        );
        let mut expected_zero = [0u8; 36];
        expected_zero[..32].copy_from_slice(&txid);
        assert_eq!(
            verify_operator_collateral_storage_proof(actors, operator, &proofs, root).unwrap(),
            Some(expected_zero)
        );

        // Absent collateral verifies as None.
        let (proofs, root) = collateral_fixture(actors, operator, [None, None, None]);
        assert_eq!(
            verify_operator_collateral_storage_proof(actors, operator, &proofs, root).unwrap(),
            None
        );

        // Non-zero trailing bytes in word1 are rejected.
        let mut dirty_word1 = [0u8; 32];
        dirty_word1[31] = 1;
        let (proofs, root) = collateral_fixture(
            actors,
            operator,
            [
                Some(U256::from(OPERATOR_COLLATERAL_ENCODED_LEN)),
                Some(U256::from_be_bytes(txid)),
                Some(U256::from_be_bytes(dirty_word1)),
            ],
        );
        assert_eq!(
            verify_operator_collateral_storage_proof(actors, operator, &proofs, root),
            Err(StorageProofVerificationError::InvalidStorageProofShape)
        );
    }
}
