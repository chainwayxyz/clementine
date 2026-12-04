//! Borsh messages exchanged over the `WatchtowerSetup` gRPC stream.
//!
//! Domain types serialize directly with Borsh (using [`crate::garbled_setup::codec`] adapters
//! for foreign types); validation happens inside the deserializers wherever a
//! type has invariants (key parsing, params/pair-id checks), and protocol-level
//! checks happen at the receive sites.

use bitcoin::secp256k1::schnorr;
use bitcoin::OutPoint;
use borsh::{BorshDeserialize, BorshSerialize};
use std::fmt;

use crate::garbled_setup::circuit_generated::CompletedCircuitGenerated;
use crate::garbled_setup::codec;
use crate::garbled_setup::protocol::GarbledSetupIdentity;
use crate::garbled_setup::state::messages::SignedSetupMessage;

#[derive(Debug, thiserror::Error)]
#[error("Borsh serialization error: {0}")]
pub struct SetupMessageCodecError(#[from] std::io::Error);

/// One message on the watchtower setup stream.
///
/// The aggregator relays these between the operator (garbler) and the
/// watchtower (evaluator); see the module docs of [`super`] for the full flow.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub enum SetupMessage {
    /// Aggregator -> both: opens a setup session for one operator/watchtower pair.
    Start(GarbledSetupIdentity),
    /// Aggregator -> participant: request local setup/source status for `Start`.
    StatusRequest,
    /// Participant -> aggregator: signed local status for the active `Start`.
    StatusResponse(SignedSetupStatusResponse),
    /// Aggregator -> operator: proposes a concrete source outpoint to validate.
    SourceCandidate(SourceCandidate),
    /// Operator -> watchtower: proves the operator persisted a source outpoint.
    OperatorSourceProof(OperatorSourceProof),
    /// Watchtower -> operator: proves the watchtower accepted the same source proof.
    WatchtowerSourceAck(WatchtowerSourceAck),
    /// Participant -> participant: source-bound signed setup payload.
    Signed(SignedSetupMessage),
    /// Signature on the `CircuitGenerated` source input. The operator sends it first and the
    /// aggregator forwards it to the watchtower, which replies with its own signature. The
    /// aggregator forwards that one back to the operator.
    SourceSignature {
        #[borsh(
            serialize_with = "codec::schnorr_signature::serialize",
            deserialize_with = "codec::schnorr_signature::deserialize"
        )]
        signature: schnorr::Signature,
    },
    /// Structured data to reconstruct the completed `CircuitGenerated` transaction. The operator
    /// sends it to the aggregator once it completes the tx, and the aggregator replays it to an
    /// operator that missed it.
    Success(CompletedCircuitGenerated),
    /// Either direction: abort the setup with a reason.
    Abort { reason: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetupMessageKind {
    Start,
    StatusRequest,
    StatusResponse,
    SourceCandidate,
    OperatorSourceProof,
    WatchtowerSourceAck,
    Signed,
    SourceSignature,
    Success,
    Abort,
}

impl SetupMessageKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::StatusRequest => "StatusRequest",
            Self::StatusResponse => "StatusResponse",
            Self::SourceCandidate => "SourceCandidate",
            Self::OperatorSourceProof => "OperatorSourceProof",
            Self::WatchtowerSourceAck => "WatchtowerSourceAck",
            Self::Signed => "Signed",
            Self::SourceSignature => "SourceSignature",
            Self::Success => "Success",
            Self::Abort => "Abort",
        }
    }
}

impl fmt::Display for SetupMessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl SetupMessage {
    pub fn to_borsh_bytes(&self) -> Result<Vec<u8>, SetupMessageCodecError> {
        Ok(borsh::to_vec(self)?)
    }

    pub fn from_borsh_bytes(bytes: &[u8]) -> Result<Self, SetupMessageCodecError> {
        Ok(borsh::from_slice(bytes)?)
    }

    pub fn kind(&self) -> SetupMessageKind {
        match self {
            Self::Start(_) => SetupMessageKind::Start,
            Self::StatusRequest => SetupMessageKind::StatusRequest,
            Self::StatusResponse(_) => SetupMessageKind::StatusResponse,
            Self::SourceCandidate(_) => SetupMessageKind::SourceCandidate,
            Self::OperatorSourceProof(_) => SetupMessageKind::OperatorSourceProof,
            Self::WatchtowerSourceAck(_) => SetupMessageKind::WatchtowerSourceAck,
            Self::Signed(_) => SetupMessageKind::Signed,
            Self::SourceSignature { .. } => SetupMessageKind::SourceSignature,
            Self::Success(_) => SetupMessageKind::Success,
            Self::Abort { .. } => SetupMessageKind::Abort,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub enum SetupStatus {
    Unknown,
    SourceAccepted(OperatorSourceProof),
    Completed(CompletedCircuitGenerated),
}

/// Signed status response for the setup identity named by `Start`.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct SignedSetupStatusResponse {
    pub status: SetupStatus,
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub signature: schnorr::Signature,
}

/// Status signature input. It binds status claims to the active setup identity;
/// source proof messages only sign the validated source outpoint.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize)]
pub(crate) struct SetupStatusSignedPayload<'a> {
    pub identity: &'a GarbledSetupIdentity,
    pub status: &'a SetupStatus,
}

/// Aggregator-proposed setup source. Peers still validate this outpoint before
/// accepting it.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct SourceCandidate {
    #[borsh(
        serialize_with = "codec::outpoint::serialize",
        deserialize_with = "codec::outpoint::deserialize"
    )]
    pub source_outpoint: OutPoint,
}

/// Operator signature over its persisted setup source outpoint.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct OperatorSourceProof {
    #[borsh(
        serialize_with = "codec::outpoint::serialize",
        deserialize_with = "codec::outpoint::deserialize"
    )]
    pub source_outpoint: OutPoint,
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub operator_signature: schnorr::Signature,
}

/// Watchtower signature over the operator's accepted source proof.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WatchtowerSourceAck {
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub watchtower_signature: schnorr::Signature,
}
