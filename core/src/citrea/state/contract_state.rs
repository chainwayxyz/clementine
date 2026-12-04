//! Proof-backed access to Bridge and ClementineActors contract storage.

use alloy::primitives::{Address as EvmAddress, U256};
use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use circuits_lib::common::receipt::Receipt;
use circuits_lib::common::storage_proof::{
    deposit_storage_key, deposit_txid_to_index_storage_key, operator_collateral_storage_keys,
    verify_operator_collateral_storage_proof, verify_storage_proofs, verify_storage_value,
    withdrawal_txid_storage_key, withdrawal_vout_storage_key, CitreaStorageProof, StorageProof,
    StorageProofVerificationError, VerifiedStorageValue,
};
use clementine_errors::BridgeError;
use eyre::Context;

use crate::citrea::{
    operator_collateral_outpoint_from_bytes, CitreaClientT, BRIDGE_CONTRACT_ADDRESS,
};

use super::checkpoint::VerifiedL2Checkpoint;

/// Bridge state proven against one L2 checkpoint.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedBridgeState {
    pub(crate) lcp_receipt: Receipt,
    /// L1 height of the checkpoint.
    pub(crate) l1_height: u32,
    pub(crate) move_txid: Txid,
    pub(crate) withdrawal_outpoint: OutPoint,
    pub(crate) storage_proof: StorageProof,
}

/// Resolves the withdrawal at `index` through the move txid currently stored there.
pub(super) async fn state_at_index<C: CitreaClientT>(
    client: &C,
    checkpoint: &VerifiedL2Checkpoint,
    index: u32,
) -> Result<Option<VerifiedBridgeState>, BridgeError> {
    let key = deposit_storage_key(index);
    let [proof] = fetch_bridge_proofs(client, checkpoint, [key]).await?;
    if proof.key != key {
        return Err(eyre::eyre!("Citrea returned a proof for the wrong deposit key").into());
    }
    match verify_storage_value(&proof, checkpoint.l2_state_root)
        .map_err(|error| eyre::eyre!("invalid deposit proof: {error:?}"))?
    {
        VerifiedStorageValue::Absent => Ok(None),
        VerifiedStorageValue::Present(value) => {
            let move_txid = Txid::from_byte_array(value.to_be_bytes());
            state_for_move(client, checkpoint, move_txid).await
        }
    }
}

/// Resolves the withdrawal of `move_txid` through the retained Bridge reverse mapping. The index
/// is read from the unverified mapping proof; `verify_storage_proofs` authenticates it.
pub(super) async fn state_for_move<C: CitreaClientT>(
    client: &C,
    checkpoint: &VerifiedL2Checkpoint,
    move_txid: Txid,
) -> Result<Option<VerifiedBridgeState>, BridgeError> {
    let move_txid_bytes = move_txid.to_byte_array();
    let [mapping] = fetch_bridge_proofs(
        client,
        checkpoint,
        [deposit_txid_to_index_storage_key(move_txid_bytes)],
    )
    .await?;
    // The Bridge stores index + 1. Zero (not a deposit) is authenticated as absent below.
    let index = u32::try_from(mapping.value.saturating_sub(U256::from(1)))
        .wrap_err("Citrea deposit index does not fit u32")?;

    let [utxo, vout] = fetch_bridge_proofs(
        client,
        checkpoint,
        [
            withdrawal_txid_storage_key(index),
            withdrawal_vout_storage_key(index),
        ],
    )
    .await?;
    let storage_proof = StorageProof {
        storage_proof_utxo: utxo,
        storage_proof_vout: vout,
        storage_proof_deposit_index: mapping,
        move_txid: move_txid_bytes,
        index,
    };
    let (withdrawal_txid, withdrawal_vout, _) =
        match verify_storage_proofs(&storage_proof, checkpoint.l2_state_root) {
            Ok(state) => state,
            Err(StorageProofVerificationError::StorageDoesNotExist { .. }) => return Ok(None),
            Err(error) => {
                return Err(eyre::eyre!(
                "Citrea bridge storage proof failed for index {index} at L2 height {}: {error:?}",
                checkpoint.l2_height
            )
                .into());
            }
        };

    Ok(Some(VerifiedBridgeState {
        lcp_receipt: checkpoint.lcp_receipt.clone(),
        l1_height: checkpoint.l1_height,
        move_txid,
        withdrawal_outpoint: OutPoint {
            txid: Txid::from_byte_array(*withdrawal_txid),
            vout: withdrawal_vout,
        },
        storage_proof,
    }))
}

/// Resolves `ClementineActors.operatorCollateralOutpoints[operator_key]` via storage proof.
pub(super) async fn operator_collateral<C: CitreaClientT>(
    client: &C,
    checkpoint: &VerifiedL2Checkpoint,
    operator_key: XOnlyPublicKey,
) -> Result<Option<OutPoint>, BridgeError> {
    let actors_address = client.actors_contract_address();
    let operator_key_bytes = operator_key.serialize();
    let keys = operator_collateral_storage_keys(operator_key_bytes);
    let proofs = fetch_proofs(client, actors_address, checkpoint, keys).await?;
    let Some(encoded) = verify_operator_collateral_storage_proof(
        actors_address.into_array(),
        operator_key_bytes,
        &proofs,
        checkpoint.l2_state_root,
    )
    .map_err(|error| {
        eyre::eyre!(
            "invalid ClementineActors collateral proof for operator {operator_key} at L2 height {}: {error:?}",
            checkpoint.l2_height
        )
    })?
    else {
        return Ok(None);
    };
    operator_collateral_outpoint_from_bytes(&encoded).map(Some)
}

async fn fetch_bridge_proofs<C: CitreaClientT, const N: usize>(
    client: &C,
    checkpoint: &VerifiedL2Checkpoint,
    keys: [[u8; 32]; N],
) -> Result<[CitreaStorageProof; N], BridgeError> {
    let bridge_address: EvmAddress = BRIDGE_CONTRACT_ADDRESS
        .parse()
        .expect("hardcoded Bridge contract address must be valid");
    fetch_proofs(client, bridge_address, checkpoint, keys).await
}

async fn fetch_proofs<C: CitreaClientT, const N: usize>(
    client: &C,
    contract_address: EvmAddress,
    checkpoint: &VerifiedL2Checkpoint,
    keys: [[u8; 32]; N],
) -> Result<[CitreaStorageProof; N], BridgeError> {
    let proofs = client
        .get_raw_storage_proofs(contract_address, checkpoint.l2_height, keys.to_vec())
        .await?;
    proofs.try_into().map_err(|proofs: Vec<_>| {
        eyre::eyre!(
            "Citrea RPC returned {} storage proofs, expected {N}",
            proofs.len()
        )
        .into()
    })
}
