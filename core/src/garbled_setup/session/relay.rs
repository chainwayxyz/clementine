//! Aggregator-side relay for the garbled setup.
//!
//! The aggregator opens one `WatchtowerSetup` stream to the operator and one
//! to the watchtower, sends both a `Start`, and then forwards messages between
//! them. It does not reconstruct or verify the garbled setup transcript; it
//! reconstructs and verifies the canonical `CircuitGenerated` transaction from
//! the structured proof the operator returns in `Success`.
//!
//! Source UTXO management and completed transaction helpers live in sibling
//! modules so this file stays focused on stream relay state.

use bitcoin::XOnlyPublicKey;
use tonic::Status;

use super::messages::{SetupMessage, SetupMessageKind, SetupStatus, SourceCandidate};
use super::source_utxo::{
    validate_source_outpoint_ready_for_setup, verify_operator_source_proof,
    verify_setup_status_response, verify_watchtower_source_ack,
};
use super::transport::{SetupRpcError, SetupTransport};
use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::circuit_generated::CompletedCircuitGenerated;
use crate::garbled_setup::protocol::{GarbledSetupIdentity, SourceBoundGarbledSetup};
use clementine_config::FinalityDepth;
use clementine_extended_rpc::ExtendedBitcoinRpc;

pub struct GarbledSetupRelay<'op, 'wt> {
    operator: SetupTransport<'op>,
    watchtower: SetupTransport<'wt>,
}

pub struct GarbledSetupPeerStatuses {
    pub operator: SetupStatus,
    pub watchtower: SetupStatus,
}

impl<'op, 'wt> GarbledSetupRelay<'op, 'wt> {
    pub fn open_pair_streams(
        operator: SetupTransport<'op>,
        watchtower: SetupTransport<'wt>,
    ) -> Self {
        Self {
            operator,
            watchtower,
        }
    }

    pub async fn send_start(
        &mut self,
        identity: &GarbledSetupIdentity,
    ) -> Result<(), SetupRpcError> {
        let start = SetupMessage::Start(identity.clone());
        self.operator.send(start.clone()).await?;
        self.watchtower.send(start).await
    }

    pub async fn query_status(
        &mut self,
        identity: &GarbledSetupIdentity,
    ) -> Result<GarbledSetupPeerStatuses, SetupRpcError> {
        self.operator.send(SetupMessage::StatusRequest).await?;
        self.watchtower.send(SetupMessage::StatusRequest).await?;
        let operator = receive_verified_status_response(
            &mut self.operator,
            identity,
            identity.operator_xonly_pk,
        )
        .await?;
        let watchtower = receive_verified_status_response(
            &mut self.watchtower,
            identity,
            identity.watchtower_xonly_pk,
        )
        .await?;

        Ok(GarbledSetupPeerStatuses {
            operator,
            watchtower,
        })
    }

    pub async fn establish_source_agreement(
        &mut self,
        rpc: &ExtendedBitcoinRpc,
        paramset: &'static ProtocolParamset,
        finality_depth: FinalityDepth,
        candidate_context: &SourceBoundGarbledSetup,
    ) -> Result<SourceBoundGarbledSetup, SetupRpcError> {
        self.operator
            .send(SetupMessage::SourceCandidate(SourceCandidate {
                source_outpoint: candidate_context.source_outpoint,
            }))
            .await?;

        let operator_proof = match self.operator.recv().await? {
            SetupMessage::OperatorSourceProof(proof) => proof,
            other => {
                return Err(SetupRpcError::unexpected(
                    SetupMessageKind::OperatorSourceProof,
                    &other,
                ))
            }
        };
        let source_bound_setup = validate_source_outpoint_ready_for_setup(
            rpc,
            &candidate_context.identity,
            paramset,
            finality_depth,
            operator_proof.source_outpoint,
        )
        .await
        .map_err(|err| {
            Status::failed_precondition(format!("invalid operator source proof outpoint: {err}"))
        })?;
        if let Err(err) =
            verify_operator_source_proof(&operator_proof, source_bound_setup.operator_xonly_pk)
        {
            let reason = format!("invalid operator source proof: {err}");
            self.abort_both(reason.clone()).await;
            return Err(Status::invalid_argument(reason).into());
        }

        self.watchtower
            .send(SetupMessage::OperatorSourceProof(operator_proof.clone()))
            .await?;
        let watchtower_ack = match self.watchtower.recv().await? {
            SetupMessage::WatchtowerSourceAck(ack) => ack,
            other => {
                return Err(SetupRpcError::unexpected(
                    SetupMessageKind::WatchtowerSourceAck,
                    &other,
                ))
            }
        };
        if let Err(err) = verify_watchtower_source_ack(
            &watchtower_ack,
            &operator_proof,
            source_bound_setup.watchtower_xonly_pk,
        ) {
            let reason = format!("invalid watchtower source ack: {err}");
            self.abort_both(reason.clone()).await;
            return Err(Status::invalid_argument(reason).into());
        }

        self.operator
            .send(SetupMessage::WatchtowerSourceAck(watchtower_ack))
            .await?;

        Ok(source_bound_setup)
    }

    /// Sends `Success` to the operator and waits until it closes its stream.
    pub async fn deliver_success(
        &mut self,
        completed: CompletedCircuitGenerated,
    ) -> Result<(), SetupRpcError> {
        self.operator.send_success(completed).await?;
        self.operator.wait_closed().await
    }

    /// Forwards messages between the two participants until the operator returns the completed
    /// `CircuitGenerated` proof, then reconstructs the canonical transaction locally.
    ///
    /// The operator signs the source first. The watchtower completes the tx with that signature and
    /// queues it before it signs, and its signature goes back to the operator, which completes the
    /// tx too. The watchtower sends nothing after its signature, so its stream is read until then.
    pub async fn relay_until_completed(
        &mut self,
        paramset: &'static ProtocolParamset,
        source_bound_setup: &SourceBoundGarbledSetup,
    ) -> Result<bitcoin::Transaction, SetupRpcError> {
        let mut watchtower_signed = false;
        loop {
            tokio::select! {
                inbound = self.operator.recv() => match inbound? {
                    SetupMessage::Success(completed) => {
                        return match completed.reconstruct_for_source(source_bound_setup, paramset)
                        {
                            Ok(completed_tx) => Ok(completed_tx),
                            Err(err) => {
                                let reason = format!("invalid completed CircuitGenerated tx: {err}");
                                self.abort_both(reason.clone()).await;
                                Err(Status::invalid_argument(reason).into())
                            }
                        };
                    }
                    message => self.watchtower.send(message).await?,
                },
                inbound = self.watchtower.recv(), if !watchtower_signed => {
                    let message = inbound?;
                    watchtower_signed = matches!(message, SetupMessage::SourceSignature { .. });
                    self.operator.send(message).await?
                }
            }
        }
    }

    async fn abort_both(&mut self, reason: String) {
        let _ = self.operator.send_abort(reason.clone()).await;
        let _ = self.watchtower.send_abort(reason).await;
    }
}

async fn receive_verified_status_response(
    transport: &mut SetupTransport<'_>,
    identity: &GarbledSetupIdentity,
    expected_signer: XOnlyPublicKey,
) -> Result<SetupStatus, SetupRpcError> {
    match transport.recv().await? {
        SetupMessage::StatusResponse(response) => {
            verify_setup_status_response(identity, &response, expected_signer)
                .map_err(|err| Status::invalid_argument(format!("{err}")))?;
            Ok(response.status)
        }
        other => Err(SetupRpcError::unexpected(
            SetupMessageKind::StatusResponse,
            &other,
        )),
    }
}
