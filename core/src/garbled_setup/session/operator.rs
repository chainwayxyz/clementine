//! Operator-side (garbler) lifecycle for one garbled setup session.

use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use tonic::Status;

use super::messages::{SetupMessage, SetupMessageKind};
use super::participant::{ActiveSetup, CompletedSetup, SetupParticipant};
use super::source_utxo::{
    load_persisted_source_bound_setup, persist_source_intro, sign_operator_source_proof,
    validate_source_outpoint_ready_for_setup, verify_watchtower_source_ack,
};
use super::transport::{SetupRpcError, SetupTransport};
use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use crate::database::Database;
use crate::garbled_setup::assert_signatures::verify_assert_presignatures;
use crate::garbled_setup::circuit_generated::{
    complete_circuit_generated, persist_local_setup_success,
    validate_completed_circuit_generated_tx, CompletedCircuitGenerated,
};
use crate::garbled_setup::protocol::{
    Digest, GarbledSetupCryptoSession, GarbledSetupGarbler, GarbledSetupIdentity,
    GarbledSetupParticipantRole, GarbledSetupScriptData, SourceBoundGarbledSetup,
};
use crate::garbled_setup::state::messages::{SetupPayload, WatchtowerSetupKeys};
use crate::garbled_setup::state::{GarbledState, GARBLER_SECRETS_PURPOSE};
use crate::protocol::ChallengePathBuildData;

const ROLE: GarbledSetupParticipantRole = GarbledSetupParticipantRole::Operator;

/// Runs the operator's full garbled setup session, Steps 1-9.
pub(crate) async fn run_operator_setup<C: CitreaClientT>(
    participant: &SetupParticipant<C>,
    transport: &mut SetupTransport<'_>,
) -> Result<(), SetupRpcError> {
    // Step 1: Receive Start and validate identity + locally pinned collateral.
    let identity = participant.recv_and_validate_start(transport, ROLE).await?;
    validate_pinned_collateral(&participant.db, &identity).await?;

    // Step 2: Report local status; stop early if already completed.
    if let Some(completed) = participant
        .exchange_local_status(transport, &identity, ROLE)
        .await?
    {
        participant.prove_completed_setup(ROLE, &completed).await;
        return Ok(());
    }

    // Step 3: Agree on the source UTXO (or recover from replayed Success / on-chain tx).
    let setup = match agree_operator_source(participant, transport, &identity).await? {
        OperatorSourceAgreement::Ready(setup) => setup,
        OperatorSourceAgreement::AlreadyCompleted(completed) => {
            participant.prove_completed_setup(ROLE, &completed).await;
            return Ok(());
        }
    };

    // Step 4: Receive the watchtower's Winternitz and Assert adaptor keys.
    let (watchtower_keys, session) = recv_watchtower_setup_keys(&setup, transport).await?;

    // Step 5: Garble Argo instances from the setup root and send the commitment.
    let (garbler, burn_seed) = send_operator_commitment(&setup, transport, session).await?;

    // Step 6: Receive the watchtower's challenge and send the opening response.
    let script_data = answer_watchtower_challenge(&setup, transport, garbler).await?;

    // The challenge path is now fully determined by Steps 3-6.
    let challenge_path =
        setup.challenge_path(&watchtower_keys, burn_seed, &script_data.disprove_hashes);

    // Step 7: Receive and verify the watchtower's Assert adaptor pre-signatures.
    recv_assert_presignatures(
        &setup,
        transport,
        &challenge_path,
        &watchtower_keys,
        script_data,
    )
    .await?;

    // Step 8: Exchange ordinary challenge-path setup signatures.
    setup
        .exchange_setup_signatures(transport, &challenge_path)
        .await?;

    // Step 9: Activate, exchange source signatures, persist CircuitGenerated, send Success, prove.
    finalize_operator(&setup, transport, &watchtower_keys.winternitz_public_key).await
}

#[allow(clippy::large_enum_variant)]
enum OperatorSourceAgreement<'a, C: CitreaClientT> {
    Ready(ActiveSetup<'a, C>),
    AlreadyCompleted(CompletedSetup),
}

/// Step 1 (operator): rejects a setup whose registered collateral is not the collateral this
/// operator is pinned to.
async fn validate_pinned_collateral(
    db: &Database,
    identity: &GarbledSetupIdentity,
) -> Result<(), SetupRpcError> {
    let pinned = db
        .get_pinned_operator_collateral(None, identity.operator_xonly_pk)
        .await
        .map_err(|err| {
            Status::internal(format!("failed to read pinned operator collateral: {err}"))
        })?
        .ok_or_else(|| Status::failed_precondition("operator collateral is not pinned"))?;
    let registered = identity.operator_collateral_outpoint;
    if pinned != registered {
        return Err(Status::failed_precondition(format!(
            "This operator runs on collateral {pinned}, but ClementineActors registered {registered}. Reset the operator database and start on the registered collateral, after verifying onchain collateral data on ClementineActors."
        ))
        .into());
    }
    Ok(())
}

/// Step 3 (operator): accepts a source candidate (or a replayed `Success` / on-chain completion),
/// persists its source binding and entropy, sends `OperatorSourceProof`, and verifies
/// `WatchtowerSourceAck`.
async fn agree_operator_source<'a, C: CitreaClientT>(
    participant: &'a SetupParticipant<C>,
    transport: &mut SetupTransport<'_>,
    identity: &GarbledSetupIdentity,
) -> Result<OperatorSourceAgreement<'a, C>, SetupRpcError> {
    let paramset = participant.paramset();
    let candidate = match transport.recv().await? {
        SetupMessage::SourceCandidate(candidate) => candidate,
        SetupMessage::Success(completed) => {
            let completed = accept_completed_setup_from_success(
                &participant.db,
                identity,
                paramset,
                &completed,
            )
            .await?;
            return Ok(OperatorSourceAgreement::AlreadyCompleted(completed));
        }
        other => {
            return Err(SetupRpcError::unexpected(
                SetupMessageKind::SourceCandidate,
                &other,
            ))
        }
    };

    if let Some(completed) = complete_from_onchain_circuit_generated_if_present(
        &participant.db,
        &participant.rpc,
        identity,
        paramset,
        candidate.source_outpoint,
    )
    .await?
    {
        return Ok(OperatorSourceAgreement::AlreadyCompleted(completed));
    }

    let context = match load_persisted_source_bound_setup(
        &participant.db,
        &participant.rpc,
        identity,
        paramset,
        participant.config.finality_depth,
    )
    .await?
    {
        Some(context) if context.source_outpoint == candidate.source_outpoint => context,
        Some(context) => {
            tracing::warn!(
                persisted_source_outpoint = %context.source_outpoint,
                candidate_source_outpoint = %candidate.source_outpoint,
                "operator ignoring aggregator source candidate because a source is already persisted"
            );
            context
        }
        None => validate_source_outpoint_ready_for_setup(
            &participant.rpc,
            identity,
            paramset,
            participant.config.finality_depth,
            candidate.source_outpoint,
        )
        .await
        .map_err(|err| {
            Status::failed_precondition(format!(
                "invalid source outpoint {}: {err}",
                candidate.source_outpoint
            ))
        })?,
    };
    let setup_entropy = persist_source_intro(&participant.db, &context, paramset, ROLE).await?;

    let proof = sign_operator_source_proof(context.source_outpoint, &participant.signer.keypair);
    transport
        .send(SetupMessage::OperatorSourceProof(proof.clone()))
        .await?;

    let ack = match transport.recv().await? {
        SetupMessage::WatchtowerSourceAck(ack) => ack,
        other => {
            return Err(SetupRpcError::unexpected(
                SetupMessageKind::WatchtowerSourceAck,
                &other,
            ))
        }
    };
    verify_watchtower_source_ack(&ack, &proof, identity.watchtower_xonly_pk)
        .map_err(|err| Status::invalid_argument(format!("{err}")))?;

    Ok(OperatorSourceAgreement::Ready(ActiveSetup::start(
        participant,
        ROLE,
        context,
        setup_entropy,
    )?))
}

/// Step 4 (operator): accepts the watchtower's setup keys if they give a valid setup session.
async fn recv_watchtower_setup_keys<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
) -> Result<(WatchtowerSetupKeys, GarbledSetupCryptoSession), SetupRpcError> {
    let payload = setup.recv_peer_payload(transport).await?;
    let (metadata, keys) = payload.into_watchtower_setup_keys()?;
    let session = match setup.setup_session_for_watchtower_key(&keys.winternitz_public_key) {
        Ok(session) => session,
        Err(err) => {
            return setup
                .reject_validation(&metadata, format!("invalid Winternitz public key: {err}"))
                .await;
        }
    };

    let mut dbtx = setup.db().begin_transaction().await?;
    setup
        .db()
        .upsert_garbled_setup_state_payload_metadata(Some(&mut dbtx), &metadata)
        .await?;
    setup
        .db()
        .update_garbled_setup_state_setup_keys(
            Some(&mut dbtx),
            setup.source_outpoint(),
            &keys.winternitz_public_key,
            &keys.assert_adaptor_key,
        )
        .await?;
    dbtx.commit().await.map_err(BridgeError::from)?;
    Ok((keys, session))
}

/// Step 5 (operator): garbles from its secret root, persists the burn seed, and sends the
/// commitment.
async fn send_operator_commitment<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    session: GarbledSetupCryptoSession,
) -> Result<(GarbledSetupGarbler, Digest), SetupRpcError> {
    let mut garbler_stream = setup
        .secret_root
        .derive_stream(GARBLER_SECRETS_PURPOSE)
        .map_err(|err| Status::internal(format!("failed to derive setup garbler stream: {err}")))?;
    let garbler = setup
        .run_blocking(move || GarbledSetupGarbler::setup(session, &mut garbler_stream))
        .await?;
    let burn_seed = garbler
        .commit_msg()
        .burn_seed()
        .map_err(|err| Status::internal(format!("failed to derive burn seed: {err}")))?;
    setup
        .db()
        .update_garbled_setup_state_burn_seed(None, setup.source_outpoint(), burn_seed)
        .await?;
    setup
        .send_payload(
            transport,
            SetupPayload::OperatorGarbledCommitment(garbler.commit_msg().clone()),
        )
        .await?;
    Ok((garbler, burn_seed))
}

/// Step 6 (operator): opens the non-hidden instances, persists challenge metadata + disprove
/// hashes atomically, and sends the response.
async fn answer_watchtower_challenge<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    garbler: GarbledSetupGarbler,
) -> Result<GarbledSetupScriptData, SetupRpcError> {
    let payload = setup.recv_peer_payload(transport).await?;
    let (metadata, challenge) = payload.into_watchtower_challenge()?;
    let (response, script_data) = match setup
        .run_blocking(move || garbler.open_challenge(&challenge))
        .await?
    {
        Ok(opened) => opened,
        Err(err) => {
            return setup
                .reject_validation(&metadata, format!("failed to open setup challenge: {err}"))
                .await;
        }
    };

    let mut dbtx = setup.db().begin_transaction().await?;
    setup
        .db()
        .upsert_garbled_setup_state_payload_metadata(Some(&mut dbtx), &metadata)
        .await?;
    setup
        .db()
        .update_garbled_setup_state_disprove_hashes(
            Some(&mut dbtx),
            setup.source_outpoint(),
            &script_data.disprove_hashes,
        )
        .await?;
    dbtx.commit().await.map_err(BridgeError::from)?;

    setup
        .send_payload(transport, SetupPayload::OperatorGarbledResponse(response))
        .await?;
    Ok(script_data)
}

/// Step 7 (operator): checks every Assert pre-signature against its own adaptor points before
/// signing anything else of the challenge path.
async fn recv_assert_presignatures<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    challenge_path: &ChallengePathBuildData,
    watchtower_keys: &WatchtowerSetupKeys,
    script_data: GarbledSetupScriptData,
) -> Result<(), SetupRpcError> {
    let payload = setup.recv_peer_payload(transport).await?;
    let (metadata, presignatures) = payload.into_watchtower_assert_presignatures()?;
    let assert_tx = setup.build_assert_tx(challenge_path)?;
    let adaptor_key = watchtower_keys.assert_adaptor_key;
    let (presignatures, verified) = setup
        .run_blocking(move || {
            let verified =
                verify_assert_presignatures(&assert_tx, &adaptor_key, &script_data, &presignatures);
            (presignatures, verified)
        })
        .await?;
    if let Err(err) = verified {
        return setup
            .reject_validation(&metadata, format!("invalid Assert pre-signatures: {err}"))
            .await;
    }

    let mut dbtx = setup.db().begin_transaction().await?;
    setup
        .db()
        .upsert_garbled_setup_state_payload_metadata(Some(&mut dbtx), &metadata)
        .await?;
    setup
        .db()
        .insert_garbled_setup_assert_presignatures(
            Some(&mut dbtx),
            setup.source_outpoint(),
            &presignatures,
        )
        .await?;
    dbtx.commit().await.map_err(BridgeError::from)?;
    Ok(())
}

/// Step 9 (operator): activates the setup, starts watching the challenge path, releases its
/// `CircuitGenerated` source signature, completes the tx with the watchtower's, stores it,
/// sends `Success` to the aggregator, and proves the completed setup on Citrea.
async fn finalize_operator<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    watchtower_winternitz_pk: &winternitz::PublicKey,
) -> Result<(), SetupRpcError> {
    let signature = setup.sign_circuit_generated_source(watchtower_winternitz_pk)?;
    let mut dbtx = setup.db().begin_transaction().await?;
    setup
        .db()
        .mark_garbled_setup_state_active(Some(&mut dbtx), setup.source_outpoint())
        .await?;
    setup.dispatch_challenge_ready(&mut dbtx).await?;
    dbtx.commit().await.map_err(BridgeError::from)?;

    transport
        .send(SetupMessage::SourceSignature { signature })
        .await?;
    let watchtower_signature = match transport.recv().await? {
        SetupMessage::SourceSignature { signature } => signature,
        other => {
            return Err(SetupRpcError::unexpected(
                SetupMessageKind::SourceSignature,
                &other,
            ))
        }
    };

    let completed_tx = complete_circuit_generated(
        setup.paramset(),
        &setup.source_bound_setup,
        watchtower_winternitz_pk,
        signature,
        watchtower_signature,
    )
    .map_err(|err| {
        Status::invalid_argument(format!("invalid watchtower source signature: {err}"))
    })?;
    persist_local_setup_success(setup.db(), &setup.source_bound_setup, &completed_tx)
        .await
        .map_err(|err| Status::internal(format!("failed to persist local setup success: {err}")))?;
    tracing::info!(
        source_outpoint = %setup.source_outpoint(),
        txid = %completed_tx.compute_txid(),
        "garbled setup completed"
    );

    let send_result = transport
        .send_success(CompletedCircuitGenerated {
            source_outpoint: setup.source_outpoint(),
            watchtower_winternitz_pk: watchtower_winternitz_pk.clone(),
            operator_signature: signature,
            watchtower_signature,
        })
        .await;
    setup
        .participant
        .prove_completed_setup(
            ROLE,
            &CompletedSetup {
                context: setup.source_bound_setup.clone(),
                completed_tx,
            },
        )
        .await;
    send_result
}

/// Operator: accepts a completed setup only when it still has local setup data.
///
/// Replaying a finished setup after local DB loss is unsafe: without the local
/// transcript, a malicious peer can drive a different replay and cause leaking secret-key
/// material. The recovery path for DB loss is to stop the affected operator and
/// start a new one with a new secret key.
async fn accept_completed_setup_from_success(
    db: &Database,
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    completed: &CompletedCircuitGenerated,
) -> Result<CompletedSetup, SetupRpcError> {
    let context = identity.with_source(completed.source_outpoint);
    let state = require_local_operator_setup_state(db, &context).await?;
    if completed.watchtower_winternitz_pk != *state.watchtower_challenge_winternitz_public_key() {
        return Err(Status::invalid_argument(
            "replayed setup Success watchtower Winternitz key does not match local setup state",
        )
        .into());
    }
    let completed_tx = completed
        .reconstruct_for_source(&context, paramset)
        .map_err(|err| Status::invalid_argument(format!("invalid setup success tx: {err}")))?;
    persist_local_setup_success(db, &context, &completed_tx)
        .await
        .map_err(|err| Status::internal(format!("failed to persist local setup success: {err}")))?;
    tracing::info!(
        source_outpoint = %context.source_outpoint,
        txid = %completed_tx.compute_txid(),
        "garbled setup completed from replayed Success"
    );
    Ok(CompletedSetup {
        context,
        completed_tx,
    })
}

/// Operator: stops setup when the derived `CircuitGenerated` tx is already on chain.
async fn complete_from_onchain_circuit_generated_if_present(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    source_outpoint: bitcoin::OutPoint,
) -> Result<Option<CompletedSetup>, SetupRpcError> {
    let context = identity.with_source(source_outpoint);
    // The txid commits to the watchtower's Winternitz key, so only a setup that got that far
    // locally can have its CircuitGenerated on chain.
    let Some(state) = db
        .get_garbled_setup_state(None, source_outpoint)
        .await
        .map_err(|err| Status::internal(format!("failed to load local setup state: {err}")))?
    else {
        return Ok(None);
    };
    if state.identity() != &context.identity {
        return Ok(None);
    }
    let txid = state.circuit_generated_txid(paramset).map_err(|err| {
        Status::internal(format!("failed to derive CircuitGenerated txid: {err}"))
    })?;
    if !rpc
        .is_tx_on_chain(&txid)
        .await
        .map_err(|err| Status::internal(format!("failed to check CircuitGenerated tx: {err}")))?
    {
        return Ok(None);
    }
    if state.local_role() != ROLE {
        return Err(Status::failed_precondition(format!(
            "cannot accept a completed setup for {} with local role {}, expected operator",
            context.source_outpoint,
            state.local_role().as_str(),
        ))
        .into());
    }

    let completed_tx = rpc
        .get_tx_of_txid(&txid)
        .await
        .map_err(|err| Status::internal(format!("failed to fetch CircuitGenerated tx: {err}")))?;
    validate_completed_circuit_generated_tx(&context, paramset, &completed_tx)
        .map_err(|err| Status::failed_precondition(format!("invalid on-chain setup tx: {err}")))?;
    persist_local_setup_success(db, &context, &completed_tx)
        .await
        .map_err(|err| Status::internal(format!("failed to persist local setup success: {err}")))?;
    tracing::info!(
        source_outpoint = %context.source_outpoint,
        %txid,
        "garbled setup already completed on chain"
    );
    Ok(Some(CompletedSetup {
        context,
        completed_tx,
    }))
}

/// Requires loadable local operator setup state before accepting an already completed tx.
async fn require_local_operator_setup_state(
    db: &Database,
    context: &SourceBoundGarbledSetup,
) -> Result<GarbledState, SetupRpcError> {
    let Some(state) = db
        .get_garbled_setup_state(None, context.source_outpoint)
        .await
        .map_err(|err| {
            Status::internal(format!("failed to load local setup replay state: {err}"))
        })?
    else {
        return Err(Status::failed_precondition(format!(
            "CircuitGenerated is already completed for {} but local setup state is missing",
            context.source_outpoint
        ))
        .into());
    };

    if state.local_role() != ROLE {
        return Err(Status::failed_precondition(format!(
            "cannot accept a completed setup for {} with local role {}, expected operator",
            context.source_outpoint,
            state.local_role().as_str(),
        ))
        .into());
    }
    if state.identity() != &context.identity {
        return Err(Status::invalid_argument(format!(
            "local setup state for {} does not match setup identity",
            context.source_outpoint,
        ))
        .into());
    }
    Ok(state)
}
