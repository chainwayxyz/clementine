use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::citrea::CitreaClientT;
use crate::constants::{DEFAULT_CHANNEL_SIZE, SETUP_COMPLETION_TIMEOUT};
use crate::garbled_setup::protocol::GarbledSetupParticipantRole;
use crate::garbled_setup::session::operator::run_operator_setup;
use crate::garbled_setup::session::participant::SetupParticipant;
use crate::garbled_setup::session::transport::{FrameSink, SetupTransport, SetupTransportConfig};
use crate::garbled_setup::session::watchtower::run_watchtower_setup;
use crate::proto::WatchtowerSetupFrame;
use crate::utils::monitor_standalone_task;

/// Serves the aggregator's setup stream by running this node's side of the setup for `role` on
/// a spawned task.
pub(crate) fn spawn_participant_setup_stream<C: CitreaClientT>(
    request: Request<Streaming<WatchtowerSetupFrame>>,
    participant: SetupParticipant<C>,
    role: GarbledSetupParticipantRole,
) -> Response<ReceiverStream<Result<WatchtowerSetupFrame, Status>>> {
    let mut in_stream = request.into_inner();
    let (tx, rx) = mpsc::channel(DEFAULT_CHANNEL_SIZE);
    let tx_for_monitor = tx.clone();
    let transport_config =
        SetupTransportConfig::from_grpc_max_message_size(participant.config.grpc.max_message_size);
    let task_name = match role {
        GarbledSetupParticipantRole::Operator => "Operator watchtower setup",
        GarbledSetupParticipantRole::Watchtower => "Watchtower setup",
    };

    let handle = tokio::spawn(async move {
        let setup_future = async {
            let mut transport = SetupTransport::new(
                "aggregator",
                FrameSink::Server(&tx),
                &mut in_stream,
                transport_config,
            );
            let result = match role {
                GarbledSetupParticipantRole::Operator => {
                    run_operator_setup(&participant, &mut transport).await
                }
                GarbledSetupParticipantRole::Watchtower => {
                    run_watchtower_setup(&participant, &mut transport).await
                }
            };
            result.map_err(Status::from)
        };
        match tokio::time::timeout(SETUP_COMPLETION_TIMEOUT, setup_future).await {
            Ok(result) => result,
            Err(_) => Err(Status::deadline_exceeded(format!(
                "garbled setup timed out after {} seconds",
                SETUP_COMPLETION_TIMEOUT.as_secs()
            ))),
        }
    });
    monitor_standalone_task(handle, task_name, tx_for_monitor);

    Response::new(ReceiverStream::new(rx))
}
