//! Chunked framing of [`SetupMessage`]s over the `WatchtowerSetup` gRPC stream.
//!
//! Large Borsh payloads (commitments, responses) are split into
//! `WatchtowerSetupFrame` chunks bounded by the gRPC message size. The gRPC
//! stream keeps frames ordered and intact, so a frame only carries its chunk
//! and whether it is the last one of its message.
//!
//! [`SetupTransport`] wraps one direction-pair (an outbound frame sink plus an
//! inbound frame stream) and handles framing so protocol code only deals in
//! [`SetupMessage`] values.

use tokio::sync::mpsc;
use tonic::{Status, Streaming};

use super::messages::{SetupMessage, SetupMessageCodecError, SetupMessageKind};
use crate::garbled_setup::circuit_generated::CompletedCircuitGenerated;
use crate::garbled_setup::protocol::GarbledSetupProtocolError;
use crate::garbled_setup::state::messages::{SignedSetupMessage, UnexpectedSetupPayload};
use crate::proto::WatchtowerSetupFrame;
use clementine_config::MIN_GRPC_MESSAGE_SIZE;
use clementine_errors::BridgeError;

/// Maximum raw chunk bytes per `WatchtowerSetupFrame`, leaving headroom for protobuf framing
/// overhead so a full chunk still fits in `MIN_GRPC_MESSAGE_SIZE`.
const SETUP_MAX_CHUNK_SIZE: usize = MIN_GRPC_MESSAGE_SIZE - 64;
/// The largest message, `OperatorGarbledResponse`, is about 167 MiB at production parameters
/// (see the `vsss` `argo_time` bench).
const SETUP_MAX_MESSAGE_SIZE: usize = 320 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct SetupTransportConfig {
    pub max_chunk_size: usize,
    pub max_message_size: usize,
}

impl SetupTransportConfig {
    pub fn from_grpc_max_message_size(grpc_max_message_size: usize) -> Self {
        let half_grpc_limit = grpc_max_message_size.saturating_div(2).max(1);
        Self {
            max_chunk_size: half_grpc_limit.min(SETUP_MAX_CHUNK_SIZE),
            max_message_size: SETUP_MAX_MESSAGE_SIZE,
        }
    }
}

/// Error type used by the setup flow, relay, and transport code.
///
/// `From<SetupRpcError> for Status` maps locally produced errors onto gRPC
/// status codes, so flow code can use `?` everywhere and the gRPC handlers
/// stay thin.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SetupRpcError {
    #[error(transparent)]
    Status(Box<Status>),
    #[error(transparent)]
    Codec(#[from] SetupMessageCodecError),
    #[error(transparent)]
    Protocol(#[from] GarbledSetupProtocolError),
    #[error(transparent)]
    Bridge(#[from] BridgeError),
    #[error("watchtower setup message has {actual} bytes, max is {max}")]
    MessageTooLarge { max: usize, actual: usize },
    #[error("watchtower setup request stream closed before all frames were sent")]
    RequestStreamClosed,
    #[error("watchtower setup stream from {peer} ended")]
    StreamEnded { peer: &'static str },
    #[error("expected watchtower setup {expected}, got {actual}")]
    UnexpectedMessage {
        expected: SetupMessageKind,
        actual: SetupMessageKind,
    },
}

impl SetupRpcError {
    pub(crate) fn unexpected(expected: SetupMessageKind, actual: &SetupMessage) -> Self {
        Self::UnexpectedMessage {
            expected,
            actual: actual.kind(),
        }
    }
}

impl From<Status> for SetupRpcError {
    fn from(status: Status) -> Self {
        Self::Status(Box::new(status))
    }
}

impl From<UnexpectedSetupPayload> for SetupRpcError {
    fn from(err: UnexpectedSetupPayload) -> Self {
        Status::invalid_argument(err.to_string()).into()
    }
}

impl From<SetupRpcError> for Status {
    fn from(err: SetupRpcError) -> Self {
        match err {
            SetupRpcError::Status(status) => *status,
            SetupRpcError::Bridge(bridge) => bridge.into(),
            SetupRpcError::Codec(_)
            | SetupRpcError::MessageTooLarge { .. }
            | SetupRpcError::UnexpectedMessage { .. }
            | SetupRpcError::StreamEnded { .. } => Status::invalid_argument(err.to_string()),
            SetupRpcError::Protocol(_) | SetupRpcError::RequestStreamClosed => {
                Status::internal(err.to_string())
            }
        }
    }
}

/// Joins chunked frames back into [`SetupMessage`]s, rejecting messages over
/// the size limit.
struct SetupFrameReassembler {
    max_message_size: usize,
    buffer: Vec<u8>,
}

impl SetupFrameReassembler {
    fn new(config: SetupTransportConfig) -> Self {
        Self {
            max_message_size: config.max_message_size,
            buffer: Vec::new(),
        }
    }

    /// Appends one frame and returns the decoded message once its last chunk
    /// arrives.
    fn push_frame(
        &mut self,
        frame: WatchtowerSetupFrame,
    ) -> Result<Option<SetupMessage>, SetupRpcError> {
        let len = self.buffer.len() + frame.chunk.len();
        if len > self.max_message_size {
            return Err(SetupRpcError::MessageTooLarge {
                max: self.max_message_size,
                actual: len,
            });
        }
        self.buffer.extend_from_slice(&frame.chunk);
        if !frame.last {
            return Ok(None);
        }

        let payload = std::mem::take(&mut self.buffer);
        Ok(Some(SetupMessage::from_borsh_bytes(&payload)?))
    }
}

/// Encodes `message`, rejecting it if it is over the size limit. It consumes `message`, so only
/// the bytes stay in memory while they are sent.
fn encode_setup_message(
    config: SetupTransportConfig,
    message: SetupMessage,
) -> Result<Vec<u8>, SetupRpcError> {
    let payload = message.to_borsh_bytes()?;
    if payload.len() > config.max_message_size {
        return Err(SetupRpcError::MessageTooLarge {
            max: config.max_message_size,
            actual: payload.len(),
        });
    }
    Ok(payload)
}

/// Splits an encoded message into frames of at most `max_chunk_size` bytes, marking the final
/// frame as `last`. Each frame copies its chunk only when the iterator reaches it.
fn setup_frames(
    config: SetupTransportConfig,
    payload: &[u8],
) -> impl Iterator<Item = WatchtowerSetupFrame> + '_ {
    let chunk_size = config.max_chunk_size.max(1);
    let chunk_count = payload.len().div_ceil(chunk_size);
    payload
        .chunks(chunk_size)
        .enumerate()
        .map(move |(index, chunk)| WatchtowerSetupFrame {
            chunk: chunk.to_vec(),
            last: index + 1 == chunk_count,
        })
}

/// Outbound frame channel: clients send raw frames, servers send
/// `Result<_, Status>` items on their response stream.
pub enum FrameSink<'a> {
    Client(&'a mpsc::Sender<WatchtowerSetupFrame>),
    Server(&'a mpsc::Sender<Result<WatchtowerSetupFrame, Status>>),
}

impl FrameSink<'_> {
    async fn send(&self, frame: WatchtowerSetupFrame) -> Result<(), SetupRpcError> {
        match self {
            Self::Client(tx) => tx
                .send(frame)
                .await
                .map_err(|_| SetupRpcError::RequestStreamClosed),
            Self::Server(tx) => tx
                .send(Ok(frame))
                .await
                .map_err(|_| SetupRpcError::RequestStreamClosed),
        }
    }
}

/// Bidirectional [`SetupMessage`] transport over one gRPC setup stream.
///
/// Owns the inbound reassembler.
pub struct SetupTransport<'a> {
    peer: &'static str,
    sink: FrameSink<'a>,
    stream: &'a mut Streaming<WatchtowerSetupFrame>,
    /// Kept outside `recv` so chunks already received survive when a `recv`
    /// future is dropped by `select!`.
    reassembler: SetupFrameReassembler,
    config: SetupTransportConfig,
}

impl<'a> SetupTransport<'a> {
    /// `peer` names the other side of the stream in errors.
    pub fn new(
        peer: &'static str,
        sink: FrameSink<'a>,
        stream: &'a mut Streaming<WatchtowerSetupFrame>,
        config: SetupTransportConfig,
    ) -> Self {
        Self {
            peer,
            sink,
            stream,
            reassembler: SetupFrameReassembler::new(config),
            config,
        }
    }

    /// Frames and sends one message.
    ///
    /// Dropping this future can leave a partial message on the stream, so the
    /// transport must not be used again after that.
    pub async fn send(&mut self, message: SetupMessage) -> Result<(), SetupRpcError> {
        let payload = encode_setup_message(self.config, message).map_err(|err| {
            Status::internal(format!("failed to frame watchtower setup message: {err}"))
        })?;
        for frame in setup_frames(self.config, &payload) {
            self.sink.send(frame).await?;
        }
        Ok(())
    }

    pub async fn send_success(
        &mut self,
        completed: CompletedCircuitGenerated,
    ) -> Result<(), SetupRpcError> {
        self.send(SetupMessage::Success(completed)).await
    }

    pub async fn send_abort(&mut self, reason: impl Into<String>) -> Result<(), SetupRpcError> {
        self.send(SetupMessage::Abort {
            reason: reason.into(),
        })
        .await
    }

    /// Reads frames until one full message arrives, or returns `None` when the
    /// stream closes. A received `Abort` is returned as an `aborted` error.
    async fn next_message(&mut self) -> Result<Option<SetupMessage>, SetupRpcError> {
        while let Some(frame) = self.stream.message().await? {
            match self.reassembler.push_frame(frame)? {
                Some(SetupMessage::Abort { reason }) => return Err(Status::aborted(reason).into()),
                Some(message) => return Ok(Some(message)),
                None => {}
            }
        }
        Ok(None)
    }

    /// Receives the next message. A received `Abort` is returned as an
    /// `aborted` error.
    pub async fn recv(&mut self) -> Result<SetupMessage, SetupRpcError> {
        self.next_message()
            .await?
            .ok_or(SetupRpcError::StreamEnded { peer: self.peer })
    }

    /// Receives the next message, which must be a signed payload. The caller checks its
    /// signature and decodes its payload.
    pub async fn recv_signed_payload(&mut self) -> Result<SignedSetupMessage, SetupRpcError> {
        match self.recv().await? {
            SetupMessage::Signed(signed) => Ok(signed),
            other => Err(SetupRpcError::unexpected(SetupMessageKind::Signed, &other)),
        }
    }

    /// Waits until the stream closes, treating any further message as an
    /// error (used by the relay after `Success`).
    pub(crate) async fn wait_closed(&mut self) -> Result<(), SetupRpcError> {
        match self.next_message().await? {
            None => Ok(()),
            Some(message) => Err(Status::invalid_argument(format!(
                "expected watchtower setup stream from {} to close, got {}",
                self.peer,
                message.kind()
            ))
            .into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembles_chunked_borsh_message() {
        let config = SetupTransportConfig {
            max_chunk_size: 7,
            max_message_size: 1024,
        };
        let message = SetupMessage::Abort {
            reason: "payload larger than one frame".to_string(),
        };
        let payload = encode_setup_message(config, message.clone()).unwrap();
        let frames: Vec<_> = setup_frames(config, &payload).collect();
        assert!(frames.len() > 1);

        let mut reassembler = SetupFrameReassembler::new(config);
        let (last, rest) = frames.split_last().unwrap();
        for frame in rest {
            assert!(reassembler.push_frame(frame.clone()).unwrap().is_none());
        }

        let decoded = reassembler.push_frame(last.clone()).unwrap();
        assert_eq!(decoded, Some(message));
    }

    #[test]
    fn rejects_message_over_size_limit() {
        let config = SetupTransportConfig {
            max_chunk_size: 4,
            max_message_size: 6,
        };
        let mut reassembler = SetupFrameReassembler::new(config);
        let frame = |last| WatchtowerSetupFrame {
            chunk: vec![0; 4],
            last,
        };

        assert!(reassembler.push_frame(frame(false)).unwrap().is_none());
        assert!(matches!(
            reassembler.push_frame(frame(true)).unwrap_err(),
            SetupRpcError::MessageTooLarge { max: 6, actual: 8 }
        ));
    }
}
