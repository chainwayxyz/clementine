//! Challenge source UTXO discovery, validation, and agreement for garbled setup.
//!
//! The aggregator funds a deterministic source script, but the resulting outpoint
//! is wallet-selected. Peers validate a concrete source outpoint before signing
//! or accepting setup state for it.

use bitcoin::{
    consensus::encode,
    secp256k1::{Keypair, Message, XOnlyPublicKey},
    OutPoint, TxOut, Txid,
};
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use eyre::Context as _;
use sha2::{Digest as ShaDigest, Sha256};
use tonic::Status;

use super::messages::{
    OperatorSourceProof, SetupStatus, SetupStatusSignedPayload, SignedSetupStatusResponse,
    WatchtowerSourceAck,
};
use super::transport::SetupRpcError;
use crate::config::protocol::ProtocolParamset;
use crate::database::Database;
use crate::garbled_setup::protocol::{
    GarbledSetupIdentity, GarbledSetupParticipantRole, SourceBoundGarbledSetup,
};
use crate::garbled_setup::state::PersistedSetupEntropy;
use clementine_config::FinalityDepth;
use clementine_extended_rpc::ExtendedBitcoinRpc;

const OPERATOR_SOURCE_PROOF_DOMAIN: &[u8] = b"garbled-setup/source-operator/v1";
const WATCHTOWER_SOURCE_ACK_DOMAIN: &[u8] = b"garbled-setup/source-watchtower/v1";
const SETUP_STATUS_DOMAIN: &[u8] = b"garbled-setup/status/v1";

fn setup_status_message(
    identity: &GarbledSetupIdentity,
    status: &SetupStatus,
) -> Result<Message, BridgeError> {
    let mut hasher = Sha256::new();
    hasher.update(SETUP_STATUS_DOMAIN);
    hasher.update(
        borsh::to_vec(&SetupStatusSignedPayload { identity, status })
            .wrap_err(BridgeError::BorshError)?,
    );
    Ok(Message::from_digest(hasher.finalize().into()))
}

pub(crate) fn sign_setup_status_response(
    identity: &GarbledSetupIdentity,
    status: SetupStatus,
    signer: &Keypair,
) -> Result<SignedSetupStatusResponse, BridgeError> {
    let message = setup_status_message(identity, &status)?;
    Ok(SignedSetupStatusResponse {
        status,
        signature: SECP.sign_schnorr_no_aux_rand(&message, signer),
    })
}

pub(crate) fn verify_setup_status_response(
    identity: &GarbledSetupIdentity,
    response: &SignedSetupStatusResponse,
    expected_signer: XOnlyPublicKey,
) -> Result<(), BridgeError> {
    let message = setup_status_message(identity, &response.status)?;
    SECP.verify_schnorr(&response.signature, &message, &expected_signer)
        .map_err(|err| BridgeError::from(eyre::eyre!("invalid setup status signature: {err}")))
}

fn operator_source_message(source_outpoint: OutPoint) -> Message {
    let mut hasher = Sha256::new();
    hasher.update(OPERATOR_SOURCE_PROOF_DOMAIN);
    hasher.update(encode::serialize(&source_outpoint));
    Message::from_digest(hasher.finalize().into())
}

fn watchtower_source_message(
    source_outpoint: OutPoint,
    operator_signature: &bitcoin::secp256k1::schnorr::Signature,
) -> Message {
    let mut hasher = Sha256::new();
    hasher.update(WATCHTOWER_SOURCE_ACK_DOMAIN);
    hasher.update(encode::serialize(&source_outpoint));
    hasher.update(operator_signature.serialize());
    Message::from_digest(hasher.finalize().into())
}

/// Builds the operator proof for a source outpoint that has already been
/// validated and persisted locally.
pub(crate) fn sign_operator_source_proof(
    source_outpoint: OutPoint,
    signer: &Keypair,
) -> OperatorSourceProof {
    let message = operator_source_message(source_outpoint);
    OperatorSourceProof {
        source_outpoint,
        operator_signature: SECP.sign_schnorr_no_aux_rand(&message, signer),
    }
}

/// Verifies the operator's persisted-source proof.
pub(crate) fn verify_operator_source_proof(
    proof: &OperatorSourceProof,
    operator_xonly: XOnlyPublicKey,
) -> Result<(), BridgeError> {
    let message = operator_source_message(proof.source_outpoint);
    SECP.verify_schnorr(&proof.operator_signature, &message, &operator_xonly)
        .map_err(|err| BridgeError::from(eyre::eyre!("invalid operator source proof: {err}")))
}

/// Builds the watchtower acknowledgement for a verified operator source proof.
pub(crate) fn sign_watchtower_source_ack(
    proof: &OperatorSourceProof,
    signer: &Keypair,
) -> WatchtowerSourceAck {
    let message = watchtower_source_message(proof.source_outpoint, &proof.operator_signature);
    WatchtowerSourceAck {
        watchtower_signature: SECP.sign_schnorr_no_aux_rand(&message, signer),
    }
}

/// Verifies that the watchtower acknowledged exactly the operator source proof.
pub(crate) fn verify_watchtower_source_ack(
    ack: &WatchtowerSourceAck,
    proof: &OperatorSourceProof,
    watchtower_xonly: XOnlyPublicKey,
) -> Result<(), BridgeError> {
    let message = watchtower_source_message(proof.source_outpoint, &proof.operator_signature);
    SECP.verify_schnorr(&ack.watchtower_signature, &message, &watchtower_xonly)
        .map_err(|err| BridgeError::from(eyre::eyre!("invalid watchtower source ack: {err}")))
}

/// Validates a concrete source outpoint against the locally expected setup
/// source txout, source-finality requirement, and protocol genesis height.
pub(crate) async fn validate_source_outpoint_ready_for_setup(
    rpc: &ExtendedBitcoinRpc,
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
    source_outpoint: OutPoint,
) -> Result<SourceBoundGarbledSetup, BridgeError> {
    let context = identity.with_source(source_outpoint);
    validate_source_utxo_ready_for_setup(rpc, &context, paramset, finality_depth).await?;
    Ok(context)
}

/// Verifies a resolved source before this node signs any source-spending tx.
async fn validate_source_utxo_ready_for_setup(
    rpc: &ExtendedBitcoinRpc,
    context: &SourceBoundGarbledSetup,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<(), BridgeError> {
    if !source_utxo_is_unspent_and_matches_start(rpc, context, paramset).await? {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO is not currently unspent: {}",
            context.source_outpoint
        )));
    }
    ensure_source_creation_tx_finalized(
        rpc,
        paramset,
        finality_depth,
        context.source_outpoint.txid,
    )
    .await?;

    Ok(())
}

/// Validates that a completed setup's source outpoint comes from a finalized non-coinbase
/// funding tx at or above genesis and created the expected setup source txout, whether spent or
/// unspent.
pub(crate) async fn validate_completed_source_outpoint(
    rpc: &ExtendedBitcoinRpc,
    context: &SourceBoundGarbledSetup,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<(), BridgeError> {
    let source_tx = ensure_finalized_source_creation_tx(
        rpc,
        paramset,
        finality_depth,
        context.source_outpoint.txid,
    )
    .await?;
    let expected_txout = context
        .identity
        .source_script_txout(paramset.challenge_source_utxo_value);
    let actual_txout = source_tx
        .output
        .get(context.source_outpoint.vout as usize)
        .ok_or_else(|| {
            BridgeError::from(eyre::eyre!(
                "setup source UTXO output index {} out of bounds for tx {}",
                context.source_outpoint.vout,
                context.source_outpoint.txid
            ))
        })?;
    if *actual_txout != expected_txout {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO {} txout does not match setup identity",
            context.source_outpoint
        )));
    }
    Ok(())
}

/// Fails unless the source funding tx is a finalized non-coinbase tx at or above the protocol
/// genesis height.
pub(crate) async fn ensure_source_creation_tx_finalized(
    rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
    txid: Txid,
) -> Result<(), BridgeError> {
    ensure_finalized_source_creation_tx(rpc, paramset, finality_depth, txid).await?;
    Ok(())
}

/// Fetches the source funding transaction once finalized at or above the protocol genesis height.
/// Fails if it is a coinbase.
async fn ensure_finalized_source_creation_tx(
    rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
    txid: Txid,
) -> Result<bitcoin::Transaction, BridgeError> {
    let Some((height, tx)) = finalized_source_creation_tx(rpc, finality_depth, txid).await? else {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO creation tx {txid} is not finalized; retry setup after finality depth {finality_depth}"
        )));
    };
    if height < paramset.genesis_height {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO creation tx {txid} is at height {height}, which is below genesis height {}",
            paramset.genesis_height
        )));
    }
    // A coinbase output can be spent only after 100 blocks, which would delay
    // `CircuitGenerated` past its deadline.
    if tx.is_coinbase() {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO creation tx {txid} is a coinbase"
        )));
    }
    Ok(tx)
}

/// Returns the source funding transaction and its block height once finalized.
async fn finalized_source_creation_tx(
    rpc: &ExtendedBitcoinRpc,
    finality_depth: FinalityDepth,
    txid: Txid,
) -> Result<Option<(u32, bitcoin::Transaction)>, BridgeError> {
    let tx_info = rpc
        .get_raw_transaction_info(&txid, None)
        .await
        .wrap_err_with(|| format!("failed to fetch setup source UTXO creation tx {txid}"))?;
    let Some(blockhash) = tx_info.blockhash else {
        return Ok(None);
    };
    let block_info = rpc
        .get_block_info(&blockhash)
        .await
        .wrap_err_with(|| format!("failed to fetch setup source UTXO block {blockhash}"))?;
    // `getrawtransaction` can return a tx from a stale block, and that block's height
    // would later pass the finality check although the tx is not on the active chain.
    if block_info.confirmations <= 0 {
        return Ok(None);
    }
    let block_height =
        u32::try_from(block_info.height).wrap_err("setup source UTXO block height exceeds u32")?;
    let tip_height = rpc
        .get_block_count()
        .await
        .wrap_err("failed to fetch current Bitcoin chain height")?;
    let tip_height = u32::try_from(tip_height).wrap_err("Bitcoin chain height exceeds u32")?;
    if !finality_depth.is_block_finalized(block_height, tip_height) {
        return Ok(None);
    }
    let tx = tx_info
        .transaction()
        .wrap_err_with(|| format!("failed to decode setup source UTXO creation tx {txid}"))?;

    Ok(Some((block_height, tx)))
}

pub(crate) async fn load_persisted_source_bound_setup(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<Option<SourceBoundGarbledSetup>, SetupRpcError> {
    let Some((stored_identity, source_utxo)) = db
        .get_garbled_setup_source_binding_for_identity(None, identity)
        .await
        .map_err(|err| Status::failed_precondition(format!("{err}")))?
    else {
        return Ok(None);
    };
    if stored_identity != *identity {
        return Err(Status::failed_precondition(
            "persisted garbled setup source binding does not match Start intro",
        )
        .into());
    }
    if source_utxo.txout != identity.source_script_txout(paramset.challenge_source_utxo_value) {
        return Err(Status::failed_precondition(
            "persisted garbled setup source txout does not match Start intro",
        )
        .into());
    }

    let context = identity.with_source(source_utxo.outpoint);
    validate_source_utxo_ready_for_setup(rpc, &context, paramset, finality_depth)
        .await
        .map_err(|err| {
            Status::failed_precondition(format!("invalid persisted setup source UTXO: {err}"))
        })?;
    tracing::info!(
        source_outpoint = %context.source_outpoint,
        "using persisted garbled setup source binding"
    );
    Ok(Some(context))
}

async fn source_utxo_is_unspent_and_matches_start(
    rpc: &ExtendedBitcoinRpc,
    context: &SourceBoundGarbledSetup,
    paramset: &'static ProtocolParamset,
) -> Result<bool, BridgeError> {
    let expected_txout = context
        .identity
        .source_script_txout(paramset.challenge_source_utxo_value);
    outpoint_is_unspent_with_txout(rpc, context.source_outpoint, &expected_txout).await
}

async fn outpoint_is_unspent_with_txout(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
    expected_txout: &TxOut,
) -> Result<bool, BridgeError> {
    let Some(txout) = rpc
        .get_tx_out(&outpoint.txid, outpoint.vout, Some(true))
        .await
        .wrap_err("failed to query setup source UTXO")?
    else {
        return Ok(false);
    };

    if txout.value != expected_txout.value {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO value mismatch: expected {}, got {}",
            expected_txout.value,
            txout.value
        )));
    }
    let script_pubkey = txout
        .script_pub_key
        .script()
        .wrap_err("failed to decode setup source UTXO script_pubkey")?;
    if script_pubkey != expected_txout.script_pubkey {
        return Err(BridgeError::from(eyre::eyre!(
            "setup source UTXO script_pubkey mismatch"
        )));
    }

    Ok(true)
}

/// Persists the source binding and initial setup entropy atomically, returning the entropy
/// persisted for this source (reusing any already stored entropy on retry).
pub(crate) async fn persist_source_intro(
    db: &Database,
    context: &SourceBoundGarbledSetup,
    paramset: &'static ProtocolParamset,
    role: GarbledSetupParticipantRole,
) -> Result<PersistedSetupEntropy, SetupRpcError> {
    let entropy = PersistedSetupEntropy::generate()
        .map_err(|err| Status::internal(format!("failed to generate setup entropy: {err}")))?;
    let mut dbtx = db.begin_transaction().await?;
    let persisted = db
        .upsert_garbled_setup_state_intro(
            Some(&mut dbtx),
            &context.identity,
            &context.source_utxo(paramset),
            role.as_str(),
            &entropy,
        )
        .await
        .map_err(|err| Status::internal(format!("failed to persist setup source: {err}")))?;
    dbtx.commit().await.map_err(BridgeError::from)?;
    Ok(persisted)
}
