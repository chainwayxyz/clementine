use bitcoin::{Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use eyre::eyre;
use rand::seq::SliceRandom;
use std::fmt;

use crate::config::{BridgeConfig, EntityEndpoint};
use crate::database::{Database, DatabaseTransaction};
use crate::proto::{
    OrderedSignatures, SendDepositSignaturesRequest, SendDepositSignaturesResponse,
};
use crate::protocol::deposit::DepositData;
use crate::protocol::OperatorBuildData;
use crate::rpc::{aggregator_client, get_client, signer_client, TrustedServer};
use crate::tx_signing::verify_deposit_signature_bundle;

#[derive(Debug)]
enum DepositSignatureConclusion {
    Signatures(ValidatedDepositSignatures),
    OperatorNotSigned(DepositData),
}

#[derive(Debug)]
struct ValidatedDepositSignatures {
    deposit_data: DepositData,
    signatures: OrderedSignatures,
}

fn bridge_err(msg: impl Into<String>) -> BridgeError {
    eyre!(msg.into()).into()
}

/// Applies local checks to peer deposit data before any DB write.
fn validate_peer_deposit_data(
    config: &BridgeConfig,
    deposit_data: DepositData,
    move_txid: Txid,
) -> Result<DepositData, BridgeError> {
    if deposit_data.calc_move_txid(config.protocol_paramset())? != move_txid {
        return Err(bridge_err(
            "peer deposit data does not rebuild requested move txid",
        ));
    }
    Ok(deposit_data)
}

/// Validates a peer response and returns the locally writable conclusion.
async fn validate_send_deposit_signatures_response(
    config: &BridgeConfig,
    move_txid: Txid,
    operator: &OperatorBuildData,
    response: SendDepositSignaturesResponse,
) -> Result<DepositSignatureConclusion, BridgeError> {
    let deposit_params = response
        .deposit_params
        .ok_or_else(|| bridge_err("peer response missing deposit params"))?;
    let peer_deposit_data: DepositData = deposit_params
        .try_into()
        .map_err(|status| bridge_err(format!("invalid peer deposit params: {status}")))?;
    let peer_deposit_data = validate_peer_deposit_data(config, peer_deposit_data, move_txid)?;

    let Some(signatures) = response.signatures else {
        return Ok(DepositSignatureConclusion::OperatorNotSigned(
            peer_deposit_data,
        ));
    };
    verify_deposit_signature_bundle(
        config,
        peer_deposit_data.clone(),
        operator.clone(),
        &signatures,
    )?;
    Ok(DepositSignatureConclusion::Signatures(
        ValidatedDepositSignatures {
            deposit_data: peer_deposit_data,
            signatures,
        },
    ))
}

/// Saves a validated peer signature bundle into the operator DB.
async fn save_operator_deposit_signatures(
    db: &Database,
    dbtx: DatabaseTransaction<'_>,
    config: &BridgeConfig,
    move_to_vault_txid: Txid,
    operator_xonly_pk: XOnlyPublicKey,
    validated: ValidatedDepositSignatures,
) -> Result<DepositData, BridgeError> {
    let ValidatedDepositSignatures {
        deposit_data,
        signatures,
    } = validated;
    db.insert_deposit_data_if_not_exists(
        Some(&mut *dbtx),
        &deposit_data,
        config.protocol_paramset(),
    )
    .await?;
    db.insert_deposit_signature_bundle_if_not_exists(
        Some(&mut *dbtx),
        move_to_vault_txid,
        operator_xonly_pk,
        signatures,
    )
    .await?;
    Ok(deposit_data)
}

fn signature_request(
    move_txid: Txid,
    operator_xonly_pk: XOnlyPublicKey,
) -> SendDepositSignaturesRequest {
    SendDepositSignaturesRequest {
        move_txid: Some(move_txid.into()),
        operator_xonly_pk: Some(operator_xonly_pk.into()),
    }
}

fn merge_operator_not_signed(
    current: &mut Option<DepositData>,
    candidate: DepositData,
) -> Result<(), BridgeError> {
    match current {
        Some(existing) if existing != &candidate => Err(bridge_err(
            "conflicting operator_not_signed peer deposit data",
        )),
        Some(_) => Ok(()),
        None => {
            *current = Some(candidate);
            Ok(())
        }
    }
}

/// Converts untrusted peer validation failures into fallback-friendly peer errors.
fn handle_peer_conclusion(
    peer_label: &str,
    conclusion: Result<DepositSignatureConclusion, BridgeError>,
    operator_not_signed: &mut Option<DepositData>,
    peer_errors: &mut Vec<String>,
) -> Option<DepositSignatureConclusion> {
    match conclusion {
        Ok(conclusion @ DepositSignatureConclusion::Signatures(_)) => Some(conclusion),
        Ok(DepositSignatureConclusion::OperatorNotSigned(data)) => {
            if let Err(err) = merge_operator_not_signed(operator_not_signed, data) {
                peer_errors.push(format!("{peer_label}: {err}"));
            }
            None
        }
        Err(err) => {
            peer_errors.push(format!("{peer_label}: {err}"));
            None
        }
    }
}

/// A peer that serves deposit signatures, at its endpoint.
enum SignaturePeer {
    Aggregator(String),
    Signer(EntityEndpoint),
}

impl fmt::Display for SignaturePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignaturePeer::Aggregator(endpoint) => write!(f, "aggregator {endpoint}"),
            SignaturePeer::Signer(endpoint) => write!(f, "signer {}", endpoint.url),
        }
    }
}

impl SignaturePeer {
    /// Sends `request` to the peer, which must prove the configured aggregator key or the
    /// signer's pinned key. The error says why the peer did not answer.
    async fn send_deposit_signatures(
        &self,
        config: &BridgeConfig,
        request: SendDepositSignaturesRequest,
    ) -> Result<SendDepositSignaturesResponse, String> {
        let response = match self {
            SignaturePeer::Aggregator(endpoint) => {
                get_client(
                    endpoint,
                    aggregator_client,
                    &config.secret_key,
                    &config.grpc,
                    TrustedServer::Key(config.aggregator_xonly_pk),
                )
                .map_err(|err| err.to_string())?
                .send_deposit_signatures(request)
                .await
            }
            SignaturePeer::Signer(endpoint) => {
                get_client(
                    &endpoint.url,
                    signer_client,
                    &config.secret_key,
                    &config.grpc,
                    TrustedServer::Key(endpoint.xonly_pk),
                )
                .map_err(|err| err.to_string())?
                .send_deposit_signatures(request)
                .await
            }
        };
        response
            .map(tonic::Response::into_inner)
            .map_err(|status| status.to_string())
    }
}

/// Fetches and validates deposit signatures from configured aggregator/signer peers.
async fn fetch_operator_deposit_signatures(
    config: &BridgeConfig,
    move_txid: Txid,
    operator: &OperatorBuildData,
) -> Result<DepositSignatureConclusion, BridgeError> {
    let operator_config = config.operator_config()?;
    let mut operator_not_signed = None;
    let mut peer_errors = Vec::new();
    let mut signer_endpoints = operator_config.signer_endpoints.clone();
    let aggregator_endpoint = operator_config.aggregator_endpoint.clone();

    if aggregator_endpoint.is_none() && signer_endpoints.is_empty() {
        peer_errors.push("no aggregator_endpoint or signer_endpoints configured".to_string());
    }

    signer_endpoints.shuffle(&mut rand::thread_rng());
    let peers = aggregator_endpoint
        .map(SignaturePeer::Aggregator)
        .into_iter()
        .chain(signer_endpoints.into_iter().map(SignaturePeer::Signer));
    for peer in peers {
        let request = signature_request(move_txid, operator.xonly_pk());
        let conclusion = match peer.send_deposit_signatures(config, request).await {
            Ok(response) => {
                validate_send_deposit_signatures_response(config, move_txid, operator, response)
                    .await
            }
            Err(err) => {
                peer_errors.push(format!("{peer}: {err}"));
                continue;
            }
        };
        if let Some(conclusion) = handle_peer_conclusion(
            &peer.to_string(),
            conclusion,
            &mut operator_not_signed,
            &mut peer_errors,
        ) {
            return Ok(conclusion);
        }
    }

    if let Some(data) = operator_not_signed {
        if !peer_errors.is_empty() {
            tracing::debug!(
                %move_txid,
                errors = %peer_errors.join("; "),
                "Using validated operator_not_signed response despite peer failures"
            );
        }
        return Ok(DepositSignatureConclusion::OperatorNotSigned(data));
    }

    Err(bridge_err(format!(
        "no valid deposit signature peer response for move tx {move_txid}: {}",
        peer_errors.join("; ")
    )))
}

/// Ensures one proved Citrea move has a complete local signature bundle and returns its deposit data.
pub async fn ensure_operator_deposit_signatures(
    db: &Database,
    config: &BridgeConfig,
    move_to_vault_txid: Txid,
    operator: &OperatorBuildData,
) -> Result<DepositData, BridgeError> {
    let operator_xonly_pk = operator.xonly_pk();
    if let Some(deposit_data) = db
        .get_deposit_data_with_move_tx(None, move_to_vault_txid)
        .await?
    {
        let expected = config.get_num_required_total_signer_sigs_for_operator(&deposit_data);
        if db
            .has_complete_deposit_signature_bundle(
                None,
                move_to_vault_txid,
                operator_xonly_pk,
                expected,
            )
            .await?
        {
            return Ok(deposit_data);
        }
    }

    let conclusion =
        fetch_operator_deposit_signatures(config, move_to_vault_txid, operator).await?;
    let DepositSignatureConclusion::Signatures(validated) = conclusion else {
        return Err(eyre!(
            "operator {operator_xonly_pk} was not signed for move tx {move_to_vault_txid}"
        )
        .into());
    };
    let mut dbtx = db.begin_transaction().await?;
    let deposit_data = save_operator_deposit_signatures(
        db,
        &mut dbtx,
        config,
        move_to_vault_txid,
        operator_xonly_pk,
        validated,
    )
    .await?;
    dbtx.commit().await?;

    let expected = config.get_num_required_total_signer_sigs_for_operator(&deposit_data);
    if db
        .has_complete_deposit_signature_bundle(
            None,
            move_to_vault_txid,
            operator_xonly_pk,
            expected,
        )
        .await?
    {
        return Ok(deposit_data);
    }

    Err(eyre!(
        "operator deposit signatures are incomplete for move tx {move_to_vault_txid}: expected {expected} signatures from operator {operator_xonly_pk}"
    )
    .into())
}
