//! Watchtower-side (evaluator) lifecycle for one garbled setup session.

use clementine_errors::BridgeError;
use tonic::Status;
use tx_sender_types::{FeePayingType, TxMetadata};

use super::messages::{SetupMessage, SetupMessageKind};
use super::participant::{ActiveSetup, CompletedSetup, SetupParticipant};
use super::source_utxo::{
    load_persisted_source_bound_setup, persist_source_intro, sign_watchtower_source_ack,
    validate_source_outpoint_ready_for_setup, verify_operator_source_proof,
};
use super::transport::{SetupRpcError, SetupTransport};
use crate::actor::WinternitzDerivationPath;
use crate::chain::operator_history::{check_operator_history, OperatorHistory};
use crate::citrea::CitreaClientT;
use crate::garbled_setup::assert_signatures::presign_assert;
use crate::garbled_setup::circuit_generated::complete_circuit_generated;
use crate::garbled_setup::protocol::{
    Digest, GarbledSetupChallenge, GarbledSetupCryptoSession, GarbledSetupEvaluator,
    GarbledSetupIdentity, GarbledSetupParticipantRole, GarbledSetupScriptData,
};
use crate::garbled_setup::state::messages::{SetupPayload, WatchtowerSetupKeys};
use crate::garbled_setup::state::CHALLENGE_PURPOSE;
use crate::protocol::deposit::OperatorData;
use crate::protocol::ids::TransactionType;
use crate::protocol::{ChallengePathBuildData, OperatorBuildData};

const ROLE: GarbledSetupParticipantRole = GarbledSetupParticipantRole::Watchtower;

/// Runs the watchtower's full garbled setup session, Steps 1-9.
pub(crate) async fn run_watchtower_setup<C: CitreaClientT>(
    participant: &SetupParticipant<C>,
    transport: &mut SetupTransport<'_>,
) -> Result<(), SetupRpcError> {
    // Step 1: Receive Start and validate identity + operator history.
    let identity = participant.recv_and_validate_start(transport, ROLE).await?;
    require_clean_operator_history(participant, &identity).await?;

    // Step 2: Report local status; stop early if already completed.
    if let Some(completed) = participant
        .exchange_local_status(transport, &identity, ROLE)
        .await?
    {
        participant.prove_completed_setup(ROLE, &completed).await;
        return Ok(());
    }

    // Step 3: Verify OperatorSourceProof, persist source, and send WatchtowerSourceAck.
    let setup = agree_watchtower_source(participant, transport, &identity).await?;

    // Step 4: Derive, persist, and send Winternitz and Assert adaptor keys.
    let (watchtower_keys, session) = send_watchtower_setup_keys(&setup, transport).await?;

    // Step 5: Receive and check the operator's garbling commitment.
    let (evaluator, burn_seed) = recv_operator_commitment(&setup, transport, session).await?;

    // Step 6: Send the cut-and-choose challenge and verify the operator's opening response.
    let challenge = send_watchtower_challenge(&setup, transport, &evaluator).await?;
    let script_data = recv_operator_response(&setup, transport, evaluator, challenge).await?;

    // The challenge path is now fully determined by Steps 3-6.
    let challenge_path =
        setup.challenge_path(&watchtower_keys, burn_seed, &script_data.disprove_hashes);

    // Step 7: Pre-sign every Assert row value, persist, and send the pre-signatures.
    send_assert_presignatures(&setup, transport, &challenge_path, script_data).await?;

    // Step 8: Exchange ordinary challenge-path setup signatures.
    setup
        .exchange_setup_signatures(transport, &challenge_path)
        .await?;

    // Step 9: Complete and queue CircuitGenerated, send source signature, and prove on Citrea.
    finalize_watchtower(&setup, transport, &watchtower_keys.winternitz_public_key).await
}

/// Step 1 & Step 9 (watchtower): rejects a setup with an operator whose round chain has a
/// finalized kickoff that is not valid or a round it moved past that is not settled, see
/// [`check_operator_history`].
async fn require_clean_operator_history<C: CitreaClientT>(
    participant: &SetupParticipant<C>,
    identity: &GarbledSetupIdentity,
) -> Result<(), SetupRpcError> {
    let operator = OperatorBuildData::presigning(
        identity.operator_xonly_pk,
        identity.operator_collateral_outpoint,
    );
    match check_operator_history(
        &participant.rpc,
        &participant.citrea_client,
        &participant.config,
        &operator,
        &participant.valid_kickoffs,
    )
    .await
    .map_err(|err| Status::unavailable(format!("operator history cannot be checked yet: {err}")))?
    {
        OperatorHistory::Clean => Ok(()),
        OperatorHistory::Rejected(reason) => Err(Status::failed_precondition(format!(
            "refusing a setup with this operator: {reason}"
        ))
        .into()),
        OperatorHistory::Undecided(reason) => Err(Status::unavailable(format!(
            "operator history cannot be checked yet: {reason}"
        ))
        .into()),
    }
}

/// Step 3 (watchtower): receives and verifies `OperatorSourceProof`, reconciles the source
/// outpoint with local state, persists intro + entropy, and sends `WatchtowerSourceAck`.
async fn agree_watchtower_source<'a, C: CitreaClientT>(
    participant: &'a SetupParticipant<C>,
    transport: &mut SetupTransport<'_>,
    identity: &GarbledSetupIdentity,
) -> Result<ActiveSetup<'a, C>, SetupRpcError> {
    let paramset = participant.paramset();
    let proof = match transport.recv().await? {
        SetupMessage::OperatorSourceProof(proof) => proof,
        other => {
            return Err(SetupRpcError::unexpected(
                SetupMessageKind::OperatorSourceProof,
                &other,
            ))
        }
    };
    verify_operator_source_proof(&proof, identity.operator_xonly_pk)
        .map_err(|err| Status::invalid_argument(format!("{err}")))?;

    let context = match load_persisted_source_bound_setup(
        &participant.db,
        &participant.rpc,
        identity,
        paramset,
        participant.config.finality_depth,
    )
    .await?
    {
        Some(context) if context.source_outpoint == proof.source_outpoint => context,
        Some(context) => {
            return Err(Status::failed_precondition(format!(
                "watchtower persisted source {} does not match operator proof source {}",
                context.source_outpoint, proof.source_outpoint
            ))
            .into());
        }
        None => validate_source_outpoint_ready_for_setup(
            &participant.rpc,
            identity,
            paramset,
            participant.config.finality_depth,
            proof.source_outpoint,
        )
        .await
        .map_err(|err| {
            Status::failed_precondition(format!(
                "invalid source outpoint {}: {err}",
                proof.source_outpoint
            ))
        })?,
    };
    let setup_entropy = persist_source_intro(&participant.db, &context, paramset, ROLE).await?;

    let ack = sign_watchtower_source_ack(&proof, &participant.signer.keypair);
    transport
        .send(SetupMessage::WatchtowerSourceAck(ack))
        .await?;

    ActiveSetup::start(participant, ROLE, context, setup_entropy)
}

/// Step 4 (watchtower): derives, persists, and sends its Winternitz key and Assert adaptor key.
async fn send_watchtower_setup_keys<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
) -> Result<(WatchtowerSetupKeys, GarbledSetupCryptoSession), SetupRpcError> {
    let path = WinternitzDerivationPath::for_challenge_path_source(setup.source_outpoint());
    let winternitz_public_key = setup
        .signer()
        .derive_winternitz_pk(path, setup.paramset())
        .map_err(|err| {
            Status::internal(format!("failed to derive Winternitz public key: {err}"))
        })?;
    let assert_adaptor_key = setup
        .secret_root
        .assert_adaptor_keypair()
        .map_err(|err| Status::internal(format!("failed to derive Assert adaptor key: {err}")))?
        .x_only_public_key()
        .0;
    let session = setup
        .setup_session_for_watchtower_key(&winternitz_public_key)
        .map_err(|err| {
            Status::internal(format!("failed to derive garbled setup session: {err}"))
        })?;
    let keys = WatchtowerSetupKeys {
        winternitz_public_key,
        assert_adaptor_key,
    };
    setup
        .db()
        .update_garbled_setup_state_setup_keys(
            None,
            setup.source_outpoint(),
            &keys.winternitz_public_key,
            &keys.assert_adaptor_key,
        )
        .await?;
    setup
        .send_payload(transport, SetupPayload::WatchtowerSetupKeys(keys.clone()))
        .await?;
    Ok((keys, session))
}

/// Step 5 (watchtower): accepts the operator's commitment if it is for this session and persists
/// its metadata and burn seed atomically.
async fn recv_operator_commitment<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    session: GarbledSetupCryptoSession,
) -> Result<(GarbledSetupEvaluator, Digest), SetupRpcError> {
    let payload = setup.recv_peer_payload(transport).await?;
    let (metadata, commitment) = payload.into_operator_garbled_commitment()?;
    let burn_seed = commitment
        .burn_seed()
        .map_err(|err| Status::internal(format!("failed to derive burn seed: {err}")))?;
    let evaluator = match setup
        .run_blocking(move || GarbledSetupEvaluator::new(session, commitment))
        .await?
    {
        Ok(evaluator) => evaluator,
        Err(err) => {
            return setup
                .reject_validation(
                    &metadata,
                    format!("invalid garbled setup commitment: {err}"),
                )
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
        .update_garbled_setup_state_burn_seed(Some(&mut dbtx), setup.source_outpoint(), burn_seed)
        .await?;
    dbtx.commit().await.map_err(BridgeError::from)?;
    Ok((evaluator, burn_seed))
}

/// Step 6a (watchtower): picks the hidden instances from its secret root and sends the challenge.
async fn send_watchtower_challenge<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    evaluator: &GarbledSetupEvaluator,
) -> Result<GarbledSetupChallenge, SetupRpcError> {
    let mut challenge_stream =
        setup
            .secret_root
            .derive_stream(CHALLENGE_PURPOSE)
            .map_err(|err| {
                Status::internal(format!("failed to derive setup challenge stream: {err}"))
            })?;
    let challenge = evaluator
        .random_challenge(&mut challenge_stream)
        .map_err(|err| Status::internal(format!("failed to create setup challenge: {err}")))?;
    setup
        .send_payload(
            transport,
            SetupPayload::WatchtowerChallenge(challenge.clone()),
        )
        .await?;
    Ok(challenge)
}

/// Step 6b (watchtower): verifies the operator's garbling completely and persists evaluator data
/// and disprove hashes atomically with the payload metadata.
async fn recv_operator_response<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    evaluator: GarbledSetupEvaluator,
    challenge: GarbledSetupChallenge,
) -> Result<GarbledSetupScriptData, SetupRpcError> {
    let payload = setup.recv_peer_payload(transport).await?;
    let (metadata, response) = payload.into_operator_garbled_response()?;
    let (evaluator_data, script_data) = match setup
        .run_blocking(move || evaluator.verify_response(&challenge, response))
        .await?
    {
        Ok(verified) => verified,
        Err(err) => {
            return setup
                .reject_validation(&metadata, format!("failed to verify setup response: {err}"))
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
        .update_garbled_setup_state_evaluator_data(
            Some(&mut dbtx),
            setup.source_outpoint(),
            &evaluator_data,
        )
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
    Ok(script_data)
}

/// Step 7 (watchtower): pre-signs every Assert row value, persists, and sends the pre-signatures.
async fn send_assert_presignatures<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    challenge_path: &ChallengePathBuildData,
    script_data: GarbledSetupScriptData,
) -> Result<(), SetupRpcError> {
    let assert_tx = setup.build_assert_tx(challenge_path)?;
    let secret_root = setup.secret_root.clone();
    let presignatures = setup
        .run_blocking(move || presign_assert(&assert_tx, &script_data, &secret_root))
        .await?
        .map_err(|err| Status::internal(format!("failed to pre-sign Assert: {err}")))?;
    setup
        .db()
        .insert_garbled_setup_assert_presignatures(None, setup.source_outpoint(), &presignatures)
        .await?;
    setup
        .send_payload(
            transport,
            SetupPayload::WatchtowerAssertPreSignatures(presignatures),
        )
        .await
}

/// Step 9 (watchtower): completes `CircuitGenerated` with the operator's source signature and
/// queues it before releasing its own signature. Otherwise the operator and the aggregator could
/// prove the setup on Citrea and withhold the tx this watchtower needs to challenge.
///
/// The operator history is checked again first, because the operator decides how long the setup
/// takes and could send a malicious kickoff after the check at its start.
async fn finalize_watchtower<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    transport: &mut SetupTransport<'_>,
    watchtower_winternitz_pk: &winternitz::PublicKey,
) -> Result<(), SetupRpcError> {
    let operator_signature = match transport.recv().await? {
        SetupMessage::SourceSignature { signature } => signature,
        other => {
            return Err(SetupRpcError::unexpected(
                SetupMessageKind::SourceSignature,
                &other,
            ))
        }
    };
    let signature = setup.sign_circuit_generated_source(watchtower_winternitz_pk)?;
    let completed_tx = complete_circuit_generated(
        setup.paramset(),
        &setup.source_bound_setup,
        watchtower_winternitz_pk,
        operator_signature,
        signature,
    )
    .map_err(|err| Status::invalid_argument(format!("invalid operator source signature: {err}")))?;

    require_clean_operator_history(setup.participant, &setup.source_bound_setup.identity).await?;
    persist_completed_circuit_generated(setup, &completed_tx).await?;
    tracing::info!(
        source_outpoint = %setup.source_outpoint(),
        txid = %completed_tx.compute_txid(),
        "garbled setup completed"
    );

    let send_result = transport
        .send(SetupMessage::SourceSignature { signature })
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

/// Stores and queues the completed `CircuitGenerated`, and starts watching its challenge path and
/// the operator's kickoffs, in one database transaction.
async fn persist_completed_circuit_generated<C: CitreaClientT>(
    setup: &ActiveSetup<'_, C>,
    completed_tx: &bitcoin::Transaction,
) -> Result<(), BridgeError> {
    let operator_data = OperatorData {
        xonly_pk: setup.source_bound_setup.operator_xonly_pk,
        collateral_funding_outpoint: setup
            .source_bound_setup
            .identity
            .operator_collateral_outpoint,
    };
    let mut dbtx = setup.db().begin_transaction().await?;
    setup
        .db()
        .mark_garbled_setup_state_completed_tx(
            Some(&mut dbtx),
            &setup.source_bound_setup,
            completed_tx,
        )
        .await?;
    setup
        .participant
        .tx_sender
        .insert_try_to_send(
            &mut dbtx,
            Some(
                TxMetadata::new(TransactionType::CircuitGenerated)
                    .with_tag("operator", operator_data.xonly_pk)
                    .with_tag("watchtower", setup.source_bound_setup.watchtower_xonly_pk),
            ),
            completed_tx,
            FeePayingType::CPFP,
            None,
            &[],
        )
        .await?;
    setup.dispatch_challenge_ready(&mut dbtx).await?;
    crate::events::dispatch(
        &mut dbtx,
        crate::events::SystemEvent::NewKickoffWatcher {
            operator_data,
            reset: true,
        },
    )
    .await?;
    dbtx.commit().await?;
    Ok(())
}
