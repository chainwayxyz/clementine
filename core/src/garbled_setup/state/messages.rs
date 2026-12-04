//! Signed source-bound setup messages.

use bitcoin::consensus::encode;
use bitcoin::secp256k1::{schnorr, Keypair, Message, XOnlyPublicKey};
use bitcoin::OutPoint;
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_primitives::SECP;
use std::fmt;

use super::replay::{message_hash, payload_hash};
use crate::garbled_setup::assert_signatures::AssertPreSignatures;
use crate::garbled_setup::codec;
use crate::garbled_setup::protocol::{
    Digest, GarbledSetupChallenge, GarbledSetupCommitment, GarbledSetupResponse,
};
use crate::garbled_setup::setup_signatures::SetupSignatureBatch;

/// Canonical source outpoint bytes used in hashes, signatures, and KDF input.
pub(crate) fn source_outpoint_bytes(source_outpoint: &OutPoint) -> Vec<u8> {
    encode::serialize(source_outpoint)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SignedSetupMessageError {
    #[error("setup payload serialization failed: {0}")]
    Serialize(std::io::Error),
    #[error("setup payload deserialization failed: {0}")]
    Deserialize(std::io::Error),
    #[error("source outpoint bytes are not a valid consensus-encoded OutPoint: {0}")]
    SourceOutpoint(encode::Error),
    #[error("source outpoint bytes are not the canonical consensus encoding")]
    NonCanonicalSourceOutpoint,
    #[error("setup message signature verification failed")]
    InvalidSignature,
}

#[derive(Debug, thiserror::Error)]
#[error("expected {expected} payload, got {actual}")]
pub(crate) struct UnexpectedSetupPayload {
    expected: SetupPayloadVariant,
    actual: SetupPayloadVariant,
}

impl UnexpectedSetupPayload {
    fn new(expected: SetupPayloadVariant, actual: SetupPayloadVariant) -> Self {
        Self { expected, actual }
    }
}

/// Stable setup payload variants accepted for source-bound peer messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetupPayloadVariant {
    WatchtowerSetupKeys,
    OperatorGarbledCommitment,
    WatchtowerChallenge,
    OperatorGarbledResponse,
    WatchtowerAssertPreSignatures,
    SetupSignatureBatch,
}

impl SetupPayloadVariant {
    /// Stable database spelling for replay rows.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::WatchtowerSetupKeys => "watchtower_setup_keys",
            Self::OperatorGarbledCommitment => "operator_garbled_commitment",
            Self::WatchtowerChallenge => "watchtower_challenge",
            Self::OperatorGarbledResponse => "operator_garbled_response",
            Self::WatchtowerAssertPreSignatures => "watchtower_assert_presignatures",
            Self::SetupSignatureBatch => "setup_signature_batch",
        }
    }
}

/// The watchtower's per-setup public keys (setup Step 4).
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub(crate) struct WatchtowerSetupKeys {
    pub winternitz_public_key: winternitz::PublicKey,
    #[borsh(
        serialize_with = "codec::xonly_public_key::serialize",
        deserialize_with = "codec::xonly_public_key::deserialize"
    )]
    pub assert_adaptor_key: XOnlyPublicKey,
}

impl fmt::Display for SetupPayloadVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical Borsh payload enum for participant-to-participant setup messages.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub(crate) enum SetupPayload {
    WatchtowerSetupKeys(WatchtowerSetupKeys),
    OperatorGarbledCommitment(GarbledSetupCommitment),
    WatchtowerChallenge(GarbledSetupChallenge),
    OperatorGarbledResponse(GarbledSetupResponse),
    WatchtowerAssertPreSignatures(AssertPreSignatures),
    SetupSignatureBatch(SetupSignatureBatch),
}

impl SetupPayload {
    pub(crate) const fn variant(&self) -> SetupPayloadVariant {
        match self {
            Self::WatchtowerSetupKeys(_) => SetupPayloadVariant::WatchtowerSetupKeys,
            Self::OperatorGarbledCommitment(_) => SetupPayloadVariant::OperatorGarbledCommitment,
            Self::WatchtowerChallenge(_) => SetupPayloadVariant::WatchtowerChallenge,
            Self::OperatorGarbledResponse(_) => SetupPayloadVariant::OperatorGarbledResponse,
            Self::WatchtowerAssertPreSignatures(_) => {
                SetupPayloadVariant::WatchtowerAssertPreSignatures
            }
            Self::SetupSignatureBatch(_) => SetupPayloadVariant::SetupSignatureBatch,
        }
    }

    pub(crate) fn to_borsh_bytes(&self) -> Result<Vec<u8>, SignedSetupMessageError> {
        borsh::to_vec(self).map_err(SignedSetupMessageError::Serialize)
    }
}

/// Source-bound signed envelope for participant setup messages. The payload stays encoded, so a
/// receiver checks the signature before it decodes the payload, and the aggregator relays the
/// payload without decoding it.
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub(crate) struct SignedSetupMessage {
    pub source_outpoint_bytes: Vec<u8>,
    /// The Borsh encoding of a [`SetupPayload`].
    pub payload_bytes: Vec<u8>,
    #[borsh(
        serialize_with = "crate::garbled_setup::codec::schnorr_signature::serialize",
        deserialize_with = "crate::garbled_setup::codec::schnorr_signature::deserialize"
    )]
    pub signature: schnorr::Signature,
}

/// What setup persists about a verified payload, without the payload itself.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SetupPayloadMetadata {
    pub source_outpoint: OutPoint,
    pub variant: SetupPayloadVariant,
    pub payload_hash: Digest,
    pub message_hash: Digest,
    pub signature: schnorr::Signature,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VerifiedSetupPayload {
    metadata: SetupPayloadMetadata,
    payload: SetupPayload,
}

/// A verified payload split into its metadata and the data of the expected variant, or the error
/// for another variant.
type SplitPayload<T> = Result<(SetupPayloadMetadata, T), UnexpectedSetupPayload>;

/// Each `into_*` method takes the payload apart without cloning its data.
impl VerifiedSetupPayload {
    pub(crate) fn metadata(&self) -> &SetupPayloadMetadata {
        &self.metadata
    }

    fn unexpected<T>(&self, expected: SetupPayloadVariant) -> SplitPayload<T> {
        Err(UnexpectedSetupPayload::new(expected, self.metadata.variant))
    }

    pub(crate) fn into_watchtower_setup_keys(self) -> SplitPayload<WatchtowerSetupKeys> {
        match self.payload {
            SetupPayload::WatchtowerSetupKeys(keys) => Ok((self.metadata, keys)),
            _ => self.unexpected(SetupPayloadVariant::WatchtowerSetupKeys),
        }
    }

    pub(crate) fn into_operator_garbled_commitment(self) -> SplitPayload<GarbledSetupCommitment> {
        match self.payload {
            SetupPayload::OperatorGarbledCommitment(commitment) => Ok((self.metadata, commitment)),
            _ => self.unexpected(SetupPayloadVariant::OperatorGarbledCommitment),
        }
    }

    pub(crate) fn into_watchtower_challenge(self) -> SplitPayload<GarbledSetupChallenge> {
        match self.payload {
            SetupPayload::WatchtowerChallenge(challenge) => Ok((self.metadata, challenge)),
            _ => self.unexpected(SetupPayloadVariant::WatchtowerChallenge),
        }
    }

    pub(crate) fn into_operator_garbled_response(self) -> SplitPayload<GarbledSetupResponse> {
        match self.payload {
            SetupPayload::OperatorGarbledResponse(response) => Ok((self.metadata, response)),
            _ => self.unexpected(SetupPayloadVariant::OperatorGarbledResponse),
        }
    }

    pub(crate) fn into_watchtower_assert_presignatures(self) -> SplitPayload<AssertPreSignatures> {
        match self.payload {
            SetupPayload::WatchtowerAssertPreSignatures(presignatures) => {
                Ok((self.metadata, presignatures))
            }
            _ => self.unexpected(SetupPayloadVariant::WatchtowerAssertPreSignatures),
        }
    }

    pub(crate) fn into_setup_signature_batch(self) -> SplitPayload<SetupSignatureBatch> {
        match self.payload {
            SetupPayload::SetupSignatureBatch(batch) => Ok((self.metadata, batch)),
            _ => self.unexpected(SetupPayloadVariant::SetupSignatureBatch),
        }
    }

    pub(crate) fn from_signed(
        signed: SignedSetupMessage,
        expected_signer: XOnlyPublicKey,
    ) -> Result<Self, SignedSetupMessageError> {
        let source_outpoint = signed.source_outpoint()?;
        let message_hash = signed.verify_signature(expected_signer)?;
        let payload: SetupPayload = borsh::from_slice(&signed.payload_bytes)
            .map_err(SignedSetupMessageError::Deserialize)?;

        Ok(Self {
            metadata: SetupPayloadMetadata {
                source_outpoint,
                variant: payload.variant(),
                payload_hash: payload_hash(&signed.payload_bytes),
                message_hash,
                signature: signed.signature,
            },
            payload,
        })
    }
}

impl SignedSetupMessage {
    pub(crate) fn sign(
        source_outpoint: &OutPoint,
        payload: SetupPayload,
        signer: &Keypair,
    ) -> Result<Self, SignedSetupMessageError> {
        let source_outpoint_bytes = source_outpoint_bytes(source_outpoint);
        let payload_bytes = payload.to_borsh_bytes()?;
        let hash = message_hash(&source_outpoint_bytes, &payload_bytes);
        let signature = SECP.sign_schnorr_no_aux_rand(&Message::from_digest(hash), signer);
        Ok(Self {
            source_outpoint_bytes,
            payload_bytes,
            signature,
        })
    }

    pub(crate) fn source_outpoint(&self) -> Result<OutPoint, SignedSetupMessageError> {
        let source_outpoint = encode::deserialize::<OutPoint>(&self.source_outpoint_bytes)
            .map_err(SignedSetupMessageError::SourceOutpoint)?;
        if source_outpoint_bytes(&source_outpoint) != self.source_outpoint_bytes {
            return Err(SignedSetupMessageError::NonCanonicalSourceOutpoint);
        }
        Ok(source_outpoint)
    }

    /// Checks that `expected_signer` signed this message, and returns the message hash it signed.
    pub(crate) fn verify_signature(
        &self,
        expected_signer: XOnlyPublicKey,
    ) -> Result<Digest, SignedSetupMessageError> {
        let hash = message_hash(&self.source_outpoint_bytes, &self.payload_bytes);
        SECP.verify_schnorr(
            &self.signature,
            &Message::from_digest(hash),
            &expected_signer,
        )
        .map_err(|_| SignedSetupMessageError::InvalidSignature)?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{secp256k1::SecretKey, Txid};

    fn keypair(seed: u8) -> Keypair {
        Keypair::from_secret_key(&SECP, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn source(seed: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([seed; 32]),
            vout: 3,
        }
    }

    #[test]
    fn signed_message_verifies_for_source_bound_payload() {
        let signer = keypair(7);
        let payload = SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
            hidden_indices: vec![],
        });

        let signed = SignedSetupMessage::sign(&source(1), payload, &signer).unwrap();
        assert_eq!(signed.source_outpoint().unwrap(), source(1));
        signed
            .verify_signature(signer.x_only_public_key().0)
            .unwrap();

        let other = keypair(8);
        assert!(signed
            .verify_signature(other.x_only_public_key().0)
            .is_err());
    }

    #[test]
    fn verified_payload_preserves_signed_source_outpoint() {
        let signer = keypair(7);
        let payload = SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
            hidden_indices: vec![],
        });
        let signed = SignedSetupMessage::sign(&source(1), payload, &signer).unwrap();

        let verified =
            VerifiedSetupPayload::from_signed(signed, signer.x_only_public_key().0).unwrap();

        assert_eq!(verified.metadata().source_outpoint, source(1));
        assert_eq!(
            verified.metadata().variant,
            SetupPayloadVariant::WatchtowerChallenge
        );
    }

    #[test]
    fn verified_payload_rejects_invalid_signature() {
        let signer = keypair(7);
        let other = keypair(8);
        let payload = SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
            hidden_indices: vec![],
        });
        let signed = SignedSetupMessage::sign(&source(1), payload, &signer).unwrap();

        let err =
            VerifiedSetupPayload::from_signed(signed, other.x_only_public_key().0).unwrap_err();

        assert!(matches!(err, SignedSetupMessageError::InvalidSignature));
    }

    #[test]
    fn message_hash_changes_when_source_changes() {
        let payload = SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
            hidden_indices: vec![],
        })
        .to_borsh_bytes()
        .unwrap();
        let left = message_hash(&source_outpoint_bytes(&source(1)), &payload);
        let right = message_hash(&source_outpoint_bytes(&source(2)), &payload);

        assert_ne!(left, right);
    }
}
