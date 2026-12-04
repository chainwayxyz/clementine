//! Shared participant runtime, handshake, and step helpers for garbled setup.

use std::sync::Arc;

use bitcoin::secp256k1::schnorr;
use circuits_lib::common::groth16::Groth16VerificationKey;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::Status;

use super::messages::{SetupMessage, SetupMessageKind, SetupStatus};
use super::source_utxo::{sign_operator_source_proof, sign_setup_status_response};
use super::transport::{SetupRpcError, SetupTransport};
use crate::actor::Actor;
use crate::chain::operator_history::ValidKickoffs;
use crate::citrea::state::CitreaStateResolver;
use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use crate::config::{BridgeConfig, SecurityCouncil};
use crate::database::{Database, DatabaseTransaction};
use crate::garbled_setup::assert_signatures::build_assert_tx;
use crate::garbled_setup::circuit_generated::sign_source;
use crate::garbled_setup::db::GarbledSetupMessageFailureReason;
use crate::garbled_setup::params::garbled_setup_crypto_session_for_watchtower_key;
use crate::garbled_setup::protocol::{
    Digest, GarbledSetupCryptoSession, GarbledSetupIdentity, GarbledSetupParticipantRole,
    SourceBoundGarbledSetup,
};
use crate::garbled_setup::setup_signatures::{
    build_setup_signature_batch, verify_setup_signature_batch,
};
use crate::garbled_setup::state::messages::{
    SetupPayload, SetupPayloadMetadata, SignedSetupMessage, VerifiedSetupPayload,
    WatchtowerSetupKeys,
};
use crate::garbled_setup::state::{GarbledSetupSecretRoot, PersistedSetupEntropy};
use crate::protocol::tx::assert_tx::DisproveHash;
use crate::protocol::{ChallengePathBuildData, TxHandler};
use crate::tx_sender::TxSenderClient;

/// Everything a participant needs to run its side of the setup.
pub struct SetupParticipant<C: CitreaClientT> {
    pub db: Database,
    pub rpc: ExtendedBitcoinRpc,
    pub signer: Actor,
    pub config: BridgeConfig,
    pub citrea_client: C,
    pub tx_sender: TxSenderClient,
    /// Concurrency slot of this setup, also held by its in-flight blocking crypto jobs.
    setup_permit: Arc<OwnedSemaphorePermit>,
    /// Kickoffs this setup's operator history checks already judged valid.
    pub(super) valid_kickoffs: ValidKickoffs,
}

impl<C: CitreaClientT> SetupParticipant<C> {
    /// Takes a concurrency slot from `setup_slots`, or fails when all slots are in use.
    pub fn new(
        db: Database,
        rpc: ExtendedBitcoinRpc,
        signer: Actor,
        config: BridgeConfig,
        citrea_client: C,
        tx_sender: TxSenderClient,
        setup_slots: &Arc<Semaphore>,
    ) -> Result<Self, Status> {
        let setup_permit = Arc::clone(setup_slots)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("too many garbled setups running"))?;
        Ok(Self {
            db,
            rpc,
            signer,
            config,
            citrea_client,
            tx_sender,
            setup_permit: Arc::new(setup_permit),
            valid_kickoffs: ValidKickoffs::default(),
        })
    }

    pub(super) fn paramset(&self) -> &'static ProtocolParamset {
        self.config.protocol_paramset()
    }

    pub(super) fn groth16_key(&self) -> Groth16VerificationKey {
        self.config.sp1_backend.groth16_key()
    }

    /// Step 1 (shared): receives `Start` and validates the local signer, bridge version,
    /// security council, actor eligibility, and LCP-verified operator collateral.
    pub(super) async fn recv_and_validate_start(
        &self,
        transport: &mut SetupTransport<'_>,
        role: GarbledSetupParticipantRole,
    ) -> Result<GarbledSetupIdentity, SetupRpcError> {
        let identity = match transport.recv().await? {
            SetupMessage::Start(identity) => identity,
            other => return Err(SetupRpcError::unexpected(SetupMessageKind::Start, &other)),
        };

        if identity.xonly_pk(role) != self.signer.xonly_pk {
            return Err(Status::permission_denied(format!(
                "{} Start public key does not match local signer",
                role.as_str()
            ))
            .into());
        }

        let local_bridge_version = self.paramset().bridge_version;
        if identity.bridge_version != local_bridge_version {
            return Err(Status::invalid_argument(format!(
                "garbled setup bridge version mismatch: expected {}, got {}",
                local_bridge_version, identity.bridge_version
            ))
            .into());
        }

        validate_setup_security_council(
            &self.config,
            &self.citrea_client,
            &identity.security_council,
        )
        .await?;
        validate_setup_actor_keys(self, &identity).await?;

        Ok(identity)
    }

    /// Step 2 (shared): answers `StatusRequest` with this node's signed local status. Returns
    /// `Some(CompletedSetup)` if this setup is already completed locally.
    pub(super) async fn exchange_local_status(
        &self,
        transport: &mut SetupTransport<'_>,
        identity: &GarbledSetupIdentity,
        role: GarbledSetupParticipantRole,
    ) -> Result<Option<CompletedSetup>, SetupRpcError> {
        match transport.recv().await? {
            SetupMessage::StatusRequest => {}
            other => {
                return Err(SetupRpcError::unexpected(
                    SetupMessageKind::StatusRequest,
                    &other,
                ))
            }
        }

        let status = self.local_setup_status(identity, role).await?;
        let signed = sign_setup_status_response(identity, status.clone(), &self.signer.keypair)
            .map_err(|err| Status::internal(format!("failed to sign setup status: {err}")))?;
        transport.send(SetupMessage::StatusResponse(signed)).await?;

        match status {
            SetupStatus::Completed(completed) => {
                let (context, completed_tx) = completed
                    .reconstruct_for_identity(identity, self.paramset())
                    .map_err(|err| {
                        Status::internal(format!("invalid locally completed setup tx: {err}"))
                    })?;
                Ok(Some(CompletedSetup {
                    context,
                    completed_tx,
                }))
            }
            SetupStatus::Unknown | SetupStatus::SourceAccepted(_) => Ok(None),
        }
    }

    async fn local_setup_status(
        &self,
        identity: &GarbledSetupIdentity,
        role: GarbledSetupParticipantRole,
    ) -> Result<SetupStatus, SetupRpcError> {
        let Some(record) = self
            .db
            .get_garbled_setup_local_status_for_identity(None, identity)
            .await
            .map_err(|err| Status::internal(format!("failed to load setup status: {err}")))?
        else {
            return Ok(SetupStatus::Unknown);
        };

        if let Some(completed) = record.completed {
            return Ok(SetupStatus::Completed(completed));
        }

        match role {
            GarbledSetupParticipantRole::Operator => Ok(SetupStatus::SourceAccepted(
                sign_operator_source_proof(record.source_outpoint, &self.signer.keypair),
            )),
            GarbledSetupParticipantRole::Watchtower => {
                tracing::info!(
                    source_outpoint = %record.source_outpoint,
                    "garbled setup source persisted locally; only the operator reports source proof status"
                );
                Ok(SetupStatus::Unknown)
            }
        }
    }

    /// Submits a locally completed setup to ClementineActors if this node has a Citrea key.
    /// Failures are only logged.
    pub(super) async fn prove_completed_setup(
        &self,
        role: GarbledSetupParticipantRole,
        completed: &CompletedSetup,
    ) {
        if self.config.citrea_secret_key().is_none() {
            return;
        }
        let source_utxo = completed.context.source_utxo(self.paramset());
        if let Err(err) = self
            .citrea_client
            .prove_garbled_setup(
                &completed.completed_tx,
                completed.context.operator_xonly_pk,
                completed.context.watchtower_xonly_pk,
                &source_utxo.txout,
                None,
            )
            .await
        {
            tracing::warn!(
                role = role.as_str(),
                error = %err,
                "failed to prove garbled setup on Citrea"
            );
        }
    }
}

/// A setup whose completed `CircuitGenerated` tx is persisted locally.
pub(super) struct CompletedSetup {
    pub context: SourceBoundGarbledSetup,
    pub completed_tx: bitcoin::Transaction,
}

/// A source-agreed setup session with its derived secret root.
pub(super) struct ActiveSetup<'a, C: CitreaClientT> {
    pub participant: &'a SetupParticipant<C>,
    pub role: GarbledSetupParticipantRole,
    pub source_bound_setup: SourceBoundGarbledSetup,
    pub secret_root: GarbledSetupSecretRoot,
}

impl<'a, C: CitreaClientT> ActiveSetup<'a, C> {
    pub(super) fn start(
        participant: &'a SetupParticipant<C>,
        role: GarbledSetupParticipantRole,
        source_bound_setup: SourceBoundGarbledSetup,
        setup_entropy: PersistedSetupEntropy,
    ) -> Result<Self, SetupRpcError> {
        let secret_root = GarbledSetupSecretRoot::derive(
            &participant.signer.keypair.secret_key(),
            &setup_entropy,
            &source_bound_setup.source_outpoint,
        )
        .map_err(|err| Status::internal(format!("failed to derive setup root: {err}")))?;
        Ok(Self {
            participant,
            role,
            source_bound_setup,
            secret_root,
        })
    }

    pub(super) fn db(&self) -> &Database {
        &self.participant.db
    }

    pub(super) fn signer(&self) -> &Actor {
        &self.participant.signer
    }

    pub(super) fn paramset(&self) -> &'static ProtocolParamset {
        self.participant.paramset()
    }

    pub(super) fn source_outpoint(&self) -> bitcoin::OutPoint {
        self.source_bound_setup.source_outpoint
    }

    /// Runs CPU-heavy setup work on the blocking thread pool, off the async workers.
    pub(super) async fn run_blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, SetupRpcError> {
        // Blocking jobs outlive a timed-out setup future, so they keep its slot until they end.
        let setup_permit = Arc::clone(&self.participant.setup_permit);
        tokio::task::spawn_blocking(move || {
            let _setup_permit = setup_permit;
            work()
        })
        .await
        .map_err(|err| Status::internal(format!("garbled setup crypto task failed: {err}")).into())
    }

    pub(super) fn setup_session_for_watchtower_key(
        &self,
        watchtower_winternitz_public_key: &winternitz::PublicKey,
    ) -> Result<GarbledSetupCryptoSession, BridgeError> {
        garbled_setup_crypto_session_for_watchtower_key(
            &self.source_bound_setup.identity,
            self.paramset(),
            self.participant.groth16_key(),
            watchtower_winternitz_public_key,
        )
    }

    /// Builds the complete challenge path once Steps 3-6 have fixed its keys, burn seed, and
    /// disprove hashes.
    pub(super) fn challenge_path(
        &self,
        watchtower_keys: &WatchtowerSetupKeys,
        burn_seed: Digest,
        disprove_hashes: &[DisproveHash],
    ) -> ChallengePathBuildData {
        self.source_bound_setup
            .identity
            .to_challenge_path_build_data(
                self.source_bound_setup.source_utxo(self.paramset()),
                watchtower_keys.winternitz_public_key.clone(),
                Some(watchtower_keys.assert_adaptor_key),
                disprove_hashes.to_vec(),
                Some(burn_seed),
            )
    }

    pub(super) fn build_assert_tx(
        &self,
        challenge_path: &ChallengePathBuildData,
    ) -> Result<TxHandler, SetupRpcError> {
        build_assert_tx(self.paramset(), challenge_path.clone())
            .map_err(|err| Status::internal(format!("failed to build Assert: {err}")).into())
    }

    /// Receives and verifies a peer payload for this setup source. The signature check and the
    /// decoding run on the blocking pool: a garbling payload is up to hundreds of MiB.
    pub(super) async fn recv_peer_payload(
        &self,
        transport: &mut SetupTransport<'_>,
    ) -> Result<VerifiedSetupPayload, SetupRpcError> {
        let signed = transport.recv_signed_payload().await?;
        let expected_signer = self.source_bound_setup.identity.xonly_pk(self.role.peer());
        let payload = self
            .run_blocking(move || VerifiedSetupPayload::from_signed(signed, expected_signer))
            .await?
            .map_err(|err| {
                Status::invalid_argument(format!("invalid signed setup payload: {err}"))
            })?;
        let source_outpoint = self.source_outpoint();
        if payload.metadata().source_outpoint != source_outpoint {
            return Err(Status::invalid_argument(format!(
                "signed setup source outpoint mismatch: expected {source_outpoint}, got {}",
                payload.metadata().source_outpoint
            ))
            .into());
        }
        Ok(payload)
    }

    /// Encodes and signs `payload` on the blocking pool, then sends it.
    pub(super) async fn send_payload(
        &self,
        transport: &mut SetupTransport<'_>,
        payload: SetupPayload,
    ) -> Result<(), SetupRpcError> {
        let source_outpoint = self.source_outpoint();
        let keypair = self.signer().keypair;
        let signed = self
            .run_blocking(move || SignedSetupMessage::sign(&source_outpoint, payload, &keypair))
            .await?
            .map_err(|err| Status::internal(format!("failed to sign setup payload: {err}")))?;
        transport.send(SetupMessage::Signed(signed)).await
    }

    /// Records why a peer payload failed validation and rejects it as an invalid argument.
    pub(super) async fn reject_validation<T>(
        &self,
        metadata: &SetupPayloadMetadata,
        detail: String,
    ) -> Result<T, SetupRpcError> {
        tracing::error!("Rejecting garbling setup payload due to validation error: {detail}");
        self.db()
            .insert_garbled_setup_message_failure(
                metadata.source_outpoint,
                metadata.variant,
                None,
                metadata.payload_hash,
                metadata.message_hash,
                Some(metadata.signature),
                GarbledSetupMessageFailureReason::ValidationError,
                Some(&detail),
            )
            .await
            .map_err(|err| {
                Status::internal(format!("failed to persist setup validation failure: {err}"))
            })?;
        Err(Status::invalid_argument(detail).into())
    }

    /// Step 8 (shared): sends this side's challenge-path signatures and verifies + persists the
    /// peer's signatures atomically with their replay metadata.
    pub(super) async fn exchange_setup_signatures(
        &self,
        transport: &mut SetupTransport<'_>,
        challenge_path: &ChallengePathBuildData,
    ) -> Result<(), SetupRpcError> {
        let local_batch =
            build_setup_signature_batch(self.role, challenge_path, self.paramset(), self.signer())
                .map_err(|err| {
                    Status::internal(format!("failed to build setup signature batch: {err}"))
                })?;
        self.send_payload(transport, SetupPayload::SetupSignatureBatch(local_batch))
            .await?;

        let peer_message = self.recv_peer_payload(transport).await?;
        let peer_role = self.role.peer();
        let (metadata, peer_batch) = peer_message.into_setup_signature_batch()?;
        let signatures = match verify_setup_signature_batch(
            peer_role,
            challenge_path,
            self.paramset(),
            peer_batch,
        ) {
            Ok(signatures) => signatures,
            Err(err) => {
                return self
                    .reject_validation(
                        &metadata,
                        format!(
                            "invalid {} setup signature batch: {err}",
                            peer_role.as_str()
                        ),
                    )
                    .await;
            }
        };

        let mut dbtx = self.db().begin_transaction().await?;
        self.db()
            .upsert_garbled_setup_state_payload_metadata(Some(&mut dbtx), &metadata)
            .await?;
        self.db()
            .insert_garbled_setup_state_challenge_path_signatures(
                Some(&mut dbtx),
                self.source_outpoint(),
                &signatures,
            )
            .await?;
        dbtx.commit().await.map_err(BridgeError::from)?;
        Ok(())
    }

    pub(super) fn sign_circuit_generated_source(
        &self,
        watchtower_winternitz_pk: &winternitz::PublicKey,
    ) -> Result<schnorr::Signature, SetupRpcError> {
        sign_source(
            self.paramset(),
            &self.source_bound_setup,
            watchtower_winternitz_pk,
            self.signer(),
        )
        .map_err(|err| Status::internal(format!("failed to sign source input: {err}")).into())
    }

    pub(super) async fn dispatch_challenge_ready(
        &self,
        dbtx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        crate::events::dispatch(
            dbtx,
            crate::events::SystemEvent::NewGarbledChallenge {
                source_outpoint: self.source_outpoint(),
            },
        )
        .await?;
        Ok(())
    }
}

async fn validate_setup_actor_keys<C: CitreaClientT>(
    participant: &SetupParticipant<C>,
    identity: &GarbledSetupIdentity,
) -> Result<(), SetupRpcError> {
    participant
        .citrea_client
        .validate_eligible_operator(identity.operator_xonly_pk)
        .await
        .map_err(|err| Status::failed_precondition(format!("invalid setup operator key: {err}")))?;

    // The binding this setup writes is where a watchtower later learns the operator's collateral,
    // so accept only the collateral authenticated by a storage proof against ClementineActors.
    let registered = CitreaStateResolver::new(
        participant.citrea_client.clone(),
        participant.rpc.clone(),
        &participant.config,
        Some(participant.db.clone()),
    )
    .verified_operator_collateral(identity.operator_xonly_pk)
    .await
    .map_err(|err| {
        Status::failed_precondition(format!("invalid setup operator collateral: {err}"))
    })?;
    if registered != identity.operator_collateral_outpoint {
        return Err(Status::failed_precondition(format!(
            "invalid setup operator collateral: operator {} collateral {} does not match ClementineActors collateral {registered}",
            identity.operator_xonly_pk, identity.operator_collateral_outpoint
        ))
        .into());
    }

    participant
        .citrea_client
        .validate_eligible_watchtower(identity.watchtower_xonly_pk)
        .await
        .map_err(|err| {
            Status::failed_precondition(format!("invalid setup watchtower key: {err}"))
        })?;

    Ok(())
}

async fn validate_setup_security_council(
    config: &BridgeConfig,
    citrea_client: &impl CitreaClientT,
    security_council: &SecurityCouncil,
) -> Result<(), SetupRpcError> {
    config
        .validate_security_council_matches_config(security_council)
        .map_err(|err| Status::invalid_argument(format!("{err}")))?;

    let contract_security_council = citrea_client.get_security_council().await.map_err(|err| {
        Status::failed_precondition(format!(
            "failed to fetch Citrea security council for setup validation: {err}"
        ))
    })?;
    if &contract_security_council != security_council {
        return Err(Status::invalid_argument(format!(
            "setup security council does not match Citrea contract: contract={contract_security_council:?}, setup={security_council:?}"
        ))
        .into());
    }

    Ok(())
}
