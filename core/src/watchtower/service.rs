use crate::citrea::CitreaClientT;
use crate::garbled_setup::protocol::GarbledSetupParticipantRole;
use crate::garbled_setup::session::participant::SetupParticipant;
use crate::garbled_setup::session::setup_stream::spawn_participant_setup_stream;
use crate::node::server::{serve_grpc, ServerHandle};
use crate::proto::{clementine_watchtower_server::ClementineWatchtower, WatchtowerSetupFrame};
use crate::protocol::{BatchName, GarblingSetupBuildContext};
use crate::tx_signing::{create_and_sign_txs, TransactionRequestData};
use crate::watchtower::Watchtower;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{async_trait, Request, Response, Status, Streaming};

#[async_trait]
impl<C> ClementineWatchtower for Watchtower<C>
where
    C: CitreaClientT,
{
    type WatchtowerSetupStream = ReceiverStream<Result<WatchtowerSetupFrame, Status>>;

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn watchtower_setup(
        &self,
        request: Request<Streaming<WatchtowerSetupFrame>>,
    ) -> Result<Response<Self::WatchtowerSetupStream>, Status> {
        let participant = SetupParticipant::new(
            self.db.clone(),
            self.rpc.clone(),
            self.signer.clone(),
            self.config.clone(),
            self.citrea_client.clone(),
            self.tx_sender.clone(),
            &self.watchtower_setup_semaphore,
        )?;
        Ok(spawn_participant_setup_stream(
            request,
            participant,
            GarbledSetupParticipantRole::Watchtower,
        ))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_create_signed_txs(
        &self,
        request: Request<crate::proto::TransactionRequest>,
    ) -> Result<Response<crate::proto::SignedTxsWithType>, Status> {
        let transaction_request = request.into_inner();
        let transaction_data: TransactionRequestData = transaction_request.try_into()?;
        let requested_round = transaction_data.kickoff_data.kickoff_id.round;
        if requested_round.0 >= self.config.protocol_paramset().num_round_txs {
            return Err(Status::invalid_argument(format!(
                "round {requested_round} is past the last kickoff round"
            )));
        }
        let operator_xonly_pk = transaction_data.kickoff_data.operator_xonly_pk;
        let signable_setups = self
            .db
            .get_signable_garbled_setup_states_for_pair(
                None,
                operator_xonly_pk,
                self.signer.xonly_pk,
            )
            .await?;
        if signable_setups.is_empty() {
            return Err(Status::invalid_argument("Garbled setup is not signable"));
        }

        let mut raw_txs = Vec::new();
        for setup_state in signable_setups {
            let mut setup_ctx = GarblingSetupBuildContext::new(
                self.config.protocol_paramset(),
                setup_state.to_challenge_path_build_data(),
            );
            raw_txs.extend(
                create_and_sign_txs(
                    &self.signer,
                    BatchName::PostSetupWatchtowerSignable {
                        round: requested_round,
                    },
                    self.db.clone(),
                    &mut setup_ctx,
                )
                .await?,
            );
        }
        // Multiple setups of the same pair sign the same round's UnspentKickoffs.
        let mut seen = std::collections::HashSet::new();
        raw_txs.retain(|(tx_type, tx)| seen.insert((tx_type.clone(), tx.compute_txid())));

        Ok(Response::new(raw_txs.into()))
    }
}

/// Builds the watchtower, starts its background tasks and serves it on `listener`.
pub async fn serve<C: CitreaClientT>(
    config: crate::config::BridgeConfig,
    listener: tokio::net::TcpListener,
) -> Result<ServerHandle, clementine_errors::BridgeError> {
    let watchtower = Watchtower::<C>::new(config.clone()).await?;
    let tasks = watchtower.start_background_tasks().await?;
    let registered = watchtower.registered_keys.clone();
    let service = crate::proto::clementine_watchtower_server::ClementineWatchtowerServer::new(
        watchtower.clone(),
    )
    .max_encoding_message_size(config.grpc.max_message_size)
    .max_decoding_message_size(config.grpc.max_message_size);
    serve_grpc(
        listener,
        service,
        watchtower,
        tasks,
        "Watchtower",
        &config,
        registered,
    )
    .await
}
