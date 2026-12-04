//! Aggregator-side coordination for one operator/watchtower garbled setup pair.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::Address;
use clementine_errors::BridgeError;
use eyre::Context;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tx_sender_types::{FeePayingType, TxMetadata};

use crate::aggregator::Aggregator;
use crate::citrea::CitreaClientT;
use crate::constants::{DEFAULT_CHANNEL_SIZE, SETUP_COMPLETION_TIMEOUT};
use crate::garbled_setup::circuit_generated::{
    validate_completed_setup_tx_for_identity, CompletedCircuitGenerated,
};
use crate::garbled_setup::protocol::{GarbledSetupIdentity, SourceBoundGarbledSetup};
use crate::garbled_setup::session::messages::SetupStatus;
use crate::garbled_setup::session::orchestration::GarbledSetupPairWork;
use crate::garbled_setup::session::relay::{GarbledSetupPeerStatuses, GarbledSetupRelay};
use crate::garbled_setup::session::source_utxo::{
    ensure_source_creation_tx_finalized, validate_completed_source_outpoint,
    validate_source_outpoint_ready_for_setup, verify_operator_source_proof,
};
use crate::garbled_setup::session::transport::{FrameSink, SetupTransport, SetupTransportConfig};
use crate::garbled_setup::GarbledSetupPairSuccess;

use crate::proto::WatchtowerSetupFrame;
use tonic::Streaming;

struct RecoveredSetup {
    context: SourceBoundGarbledSetup,
    completed_tx: bitcoin::Transaction,
    replay_for_operator: Option<CompletedCircuitGenerated>,
}

/// Owns the two participant gRPC setup streams and their outbound channels.
struct PairStreams {
    operator_tx: mpsc::Sender<WatchtowerSetupFrame>,
    watchtower_tx: mpsc::Sender<WatchtowerSetupFrame>,
    operator_stream: Streaming<WatchtowerSetupFrame>,
    watchtower_stream: Streaming<WatchtowerSetupFrame>,
    transport_config: SetupTransportConfig,
}

impl PairStreams {
    fn relay(&mut self) -> GarbledSetupRelay<'_, '_> {
        let operator = SetupTransport::new(
            "operator",
            FrameSink::Client(&self.operator_tx),
            &mut self.operator_stream,
            self.transport_config,
        );
        let watchtower = SetupTransport::new(
            "watchtower",
            FrameSink::Client(&self.watchtower_tx),
            &mut self.watchtower_stream,
            self.transport_config,
        );
        GarbledSetupRelay::open_pair_streams(operator, watchtower)
    }
}

/// Runs aggregator-side setup orchestration for one operator/watchtower pair.
pub(crate) struct AggregatorGarbledSetupPairRunner<'a, C: CitreaClientT> {
    aggregator: &'a Aggregator<C>,
    pair: GarbledSetupPairWork,
}

impl<'a, C> AggregatorGarbledSetupPairRunner<'a, C>
where
    C: CitreaClientT,
{
    pub(crate) fn new(aggregator: &'a Aggregator<C>, pair: GarbledSetupPairWork) -> Self {
        Self { aggregator, pair }
    }

    pub(crate) async fn run(&self) -> Result<GarbledSetupPairSuccess, BridgeError> {
        let identity = self.build_identity().await?;
        if let Some(success) = self.cached_completed_tx_success(&identity).await? {
            return Ok(success);
        }

        match tokio::time::timeout(SETUP_COMPLETION_TIMEOUT, self.run_streams(&identity)).await {
            Ok(result) => result,
            Err(_) => Err(BridgeError::from(eyre::eyre!(
                "garbled setup pair session timed out after {} seconds",
                SETUP_COMPLETION_TIMEOUT.as_secs()
            ))),
        }
    }

    async fn cached_completed_tx_success(
        &self,
        identity: &GarbledSetupIdentity,
    ) -> Result<Option<GarbledSetupPairSuccess>, BridgeError> {
        let Some((txid, completed_circuit_generated_tx_hex, completed_tx)) = self
            .aggregator
            .db
            .get_aggregator_garbled_setup_circuit_tx_for_setup(None, identity)
            .await?
        else {
            return Ok(None);
        };

        validate_completed_setup_tx_for_identity(
            identity,
            self.aggregator.config.protocol_paramset(),
            &completed_tx,
        )?;
        if completed_tx.compute_txid() != txid {
            return Err(BridgeError::from(eyre::eyre!(
                "cached garbled setup CircuitGenerated txid does not match stored transaction"
            )));
        }

        tracing::info!(
            %txid,
            completed_circuit_generated_tx_hex = %completed_circuit_generated_tx_hex,
            "garbled setup CircuitGenerated tx already cached"
        );
        Ok(Some(GarbledSetupPairSuccess {
            completed_circuit_generated_tx_hex,
            warning: None,
        }))
    }

    async fn build_identity(&self) -> Result<GarbledSetupIdentity, BridgeError> {
        Ok(GarbledSetupIdentity::new(
            self.aggregator.config.protocol_paramset().bridge_version,
            self.pair.operator_xonly_pk,
            self.pair.watchtower_xonly_pk,
            self.aggregator
                .citrea_client
                .get_operator_collateral(self.pair.operator_xonly_pk)
                .await?,
            self.aggregator.citrea_client.get_security_council().await?,
        ))
    }

    async fn run_streams(
        &self,
        identity: &GarbledSetupIdentity,
    ) -> Result<GarbledSetupPairSuccess, BridgeError> {
        let mut streams = self.open_pair_streams().await?;
        let mut relay = streams.relay();

        // Step 1: Send Start to both participants.
        relay
            .send_start(identity)
            .await
            .map_err(|err| BridgeError::from(eyre::eyre!("failed to send setup Start: {err}")))?;

        // Step 2: Query peer status and recover if either side already completed.
        let statuses = relay.query_status(identity).await.map_err(|err| {
            BridgeError::from(eyre::eyre!("failed to query setup peer status: {err}"))
        })?;
        if let Some(recovered) = self.completed_from_peer_status(identity, &statuses).await? {
            return self.finish_recovered_setup(&mut relay, recovered).await;
        }

        // Step 3: Pick or fund the source UTXO, then run source agreement.
        let candidate = match self
            .source_candidate_from_peer_status(identity, &statuses)
            .await?
        {
            Some(context) => context,
            None => self.resolve_or_create_source(identity).await?,
        };
        let context = relay
            .establish_source_agreement(
                &self.aggregator.rpc,
                self.aggregator.config.protocol_paramset(),
                self.aggregator.config.finality_depth,
                &candidate,
            )
            .await
            .map_err(|err| {
                BridgeError::from(eyre::eyre!(
                    "garbled setup source proof exchange failed: {err}"
                ))
            })?;

        // Steps 4-9: Relay interactive setup until the operator returns Success.
        let completed_tx = relay
            .relay_until_completed(self.aggregator.config.protocol_paramset(), &context)
            .await
            .map_err(|err| {
                BridgeError::from(eyre::eyre!(
                    "garbled setup relay failed before CircuitGenerated completed: {err}"
                ))
            })?;
        let completed_circuit_generated_tx_hex = serialize_hex(&completed_tx);
        tracing::info!(
            source_outpoint = %context.source_outpoint,
            txid = %completed_tx.compute_txid(),
            completed_circuit_generated_tx_hex = %completed_circuit_generated_tx_hex,
            "garbled setup completed"
        );
        self.persist_completed_tx(&context, &completed_tx).await?;

        Ok(GarbledSetupPairSuccess {
            completed_circuit_generated_tx_hex,
            warning: None,
        })
    }

    async fn open_pair_streams(&self) -> Result<PairStreams, BridgeError> {
        let mut operator_client = self
            .aggregator
            .entities
            .operators
            .client(self.pair.operator_index)
            .clone();
        let mut watchtower_client = self
            .aggregator
            .entities
            .watchtowers
            .client(self.pair.watchtower_index)
            .clone();
        let (operator_tx, operator_rx) = mpsc::channel(DEFAULT_CHANNEL_SIZE);
        let (watchtower_tx, watchtower_rx) = mpsc::channel(DEFAULT_CHANNEL_SIZE);
        let transport_config = SetupTransportConfig::from_grpc_max_message_size(
            self.aggregator.config.grpc.max_message_size,
        );
        let operator_stream = operator_client
            .watchtower_setup(ReceiverStream::new(operator_rx))
            .await
            .wrap_err("failed to open operator watchtower setup stream")?
            .into_inner();
        let watchtower_stream = watchtower_client
            .watchtower_setup(ReceiverStream::new(watchtower_rx))
            .await
            .wrap_err("failed to open watchtower setup stream")?
            .into_inner();
        Ok(PairStreams {
            operator_tx,
            watchtower_tx,
            operator_stream,
            watchtower_stream,
            transport_config,
        })
    }

    async fn finish_recovered_setup(
        &self,
        relay: &mut GarbledSetupRelay<'_, '_>,
        recovered: RecoveredSetup,
    ) -> Result<GarbledSetupPairSuccess, BridgeError> {
        let completed_circuit_generated_tx_hex = serialize_hex(&recovered.completed_tx);
        tracing::info!(
            txid = %recovered.completed_tx.compute_txid(),
            completed_circuit_generated_tx_hex = %completed_circuit_generated_tx_hex,
            "garbled setup recovered from peer status"
        );
        self.persist_completed_tx(&recovered.context, &recovered.completed_tx)
            .await?;
        let warning = match recovered.replay_for_operator {
            Some(completed) => {
                self.deliver_success(
                    relay,
                    &recovered.context,
                    &recovered.completed_tx,
                    completed,
                )
                .await
            }
            None => None,
        };
        Ok(GarbledSetupPairSuccess {
            completed_circuit_generated_tx_hex,
            warning,
        })
    }

    /// Stores the completed tx for the Citrea sync and queues it for broadcast.
    async fn persist_completed_tx(
        &self,
        context: &SourceBoundGarbledSetup,
        completed_tx: &bitcoin::Transaction,
    ) -> Result<(), BridgeError> {
        let mut dbtx = self.aggregator.db.begin_transaction().await?;
        self.aggregator
            .tx_sender
            .insert_try_to_send(
                &mut dbtx,
                Some(
                    TxMetadata::new(clementine_primitives::TransactionType::CircuitGenerated)
                        .with_tag("operator", context.operator_xonly_pk)
                        .with_tag("watchtower", context.watchtower_xonly_pk),
                ),
                completed_tx,
                FeePayingType::CPFP,
                None,
                &[],
            )
            .await?;
        self.aggregator
            .db
            .insert_aggregator_garbled_setup_circuit_tx(
                Some(&mut dbtx),
                context,
                self.aggregator.config.protocol_paramset(),
                completed_tx,
            )
            .await?;
        dbtx.commit()
            .await
            .wrap_err("failed to commit aggregator garbled setup CircuitGenerated tx")?;
        Ok(())
    }

    async fn completed_from_peer_status(
        &self,
        identity: &GarbledSetupIdentity,
        statuses: &GarbledSetupPeerStatuses,
    ) -> Result<Option<RecoveredSetup>, BridgeError> {
        let paramset = self.aggregator.config.protocol_paramset();
        let recovered = match (&statuses.operator, &statuses.watchtower) {
            (SetupStatus::Completed(operator), SetupStatus::Completed(watchtower)) => {
                let (context, completed_tx) =
                    operator.reconstruct_for_identity(identity, paramset)?;
                let (_watchtower_context, watchtower_tx) =
                    watchtower.reconstruct_for_identity(identity, paramset)?;
                if watchtower_tx.compute_txid() != completed_tx.compute_txid() {
                    return Err(BridgeError::from(eyre::eyre!(
                        "peers reported different completed CircuitGenerated transactions for setup"
                    )));
                }
                RecoveredSetup {
                    context,
                    completed_tx,
                    replay_for_operator: None,
                }
            }
            (SetupStatus::Completed(operator), _) => {
                let (context, completed_tx) =
                    operator.reconstruct_for_identity(identity, paramset)?;
                RecoveredSetup {
                    context,
                    completed_tx,
                    replay_for_operator: None,
                }
            }
            (_, SetupStatus::Completed(watchtower)) => {
                let (context, completed_tx) =
                    watchtower.reconstruct_for_identity(identity, paramset)?;
                RecoveredSetup {
                    context,
                    completed_tx,
                    replay_for_operator: Some(watchtower.clone()),
                }
            }
            _ => return Ok(None),
        };
        validate_completed_source_outpoint(
            &self.aggregator.rpc,
            &recovered.context,
            paramset,
            self.aggregator.config.finality_depth,
        )
        .await?;
        Ok(Some(recovered))
    }

    async fn source_candidate_from_peer_status(
        &self,
        identity: &GarbledSetupIdentity,
        statuses: &GarbledSetupPeerStatuses,
    ) -> Result<Option<SourceBoundGarbledSetup>, BridgeError> {
        let mut candidate: Option<SourceBoundGarbledSetup> = None;
        for status in [&statuses.operator, &statuses.watchtower] {
            let proof = match status {
                SetupStatus::SourceAccepted(proof) => proof,
                _ => continue,
            };

            verify_operator_source_proof(proof, identity.operator_xonly_pk)?;
            let context = validate_source_outpoint_ready_for_setup(
                &self.aggregator.rpc,
                identity,
                self.aggregator.config.protocol_paramset(),
                self.aggregator.config.finality_depth,
                proof.source_outpoint,
            )
            .await?;
            if let Some(existing) = &candidate {
                if existing.source_outpoint != context.source_outpoint {
                    return Err(BridgeError::from(eyre::eyre!(
                        "peers reported different source-only setup bindings: {} and {}",
                        existing.source_outpoint,
                        context.source_outpoint
                    )));
                }
            } else {
                candidate = Some(context);
            }
        }
        Ok(candidate)
    }

    /// Reuses the aggregator's persisted funded source, or funds a new source script and waits
    /// for it to finalize.
    async fn resolve_or_create_source(
        &self,
        identity: &GarbledSetupIdentity,
    ) -> Result<SourceBoundGarbledSetup, BridgeError> {
        let db = &self.aggregator.db;
        let rpc = &self.aggregator.rpc;
        let paramset = self.aggregator.config.protocol_paramset();
        let finality_depth = self.aggregator.config.finality_depth;
        if let Some(source_outpoint) = db
            .get_aggregator_garbled_setup_funded_source_for_setup(None, identity)
            .await?
        {
            let context = validate_source_outpoint_ready_for_setup(
                rpc,
                identity,
                paramset,
                finality_depth,
                source_outpoint,
            )
            .await?;
            tracing::info!(
                source_outpoint = %context.source_outpoint,
                "using aggregator-funded garbled setup source binding"
            );
            return Ok(context);
        }

        let txout = identity.source_script_txout(paramset.challenge_source_utxo_value);
        let address = Address::from_script(&txout.script_pubkey, paramset.network)
            .wrap_err("failed to derive challenge source address")?;
        let outpoint = rpc
            .send_to_address(&address, txout.value)
            .await
            .wrap_err("failed to create challenge source UTXO")?;
        db.insert_aggregator_garbled_setup_funded_source(None, identity, outpoint)
            .await?;
        ensure_source_creation_tx_finalized(rpc, paramset, finality_depth, outpoint.txid).await?;
        Ok(identity.with_source(outpoint))
    }

    async fn deliver_success(
        &self,
        relay: &mut GarbledSetupRelay<'_, '_>,
        context: &SourceBoundGarbledSetup,
        completed_tx: &bitcoin::Transaction,
        completed: CompletedCircuitGenerated,
    ) -> Option<String> {
        relay
            .deliver_success(completed)
            .await
            .map_err(|err| {
                let warning = format!("failed to send setup success: {err}");
                tracing::warn!(
                    source_outpoint = %context.source_outpoint,
                    txid = %completed_tx.compute_txid(),
                    error = %warning,
                    "garbled setup generated locally but Success delivery failed"
                );
                warning
            })
            .err()
    }
}
