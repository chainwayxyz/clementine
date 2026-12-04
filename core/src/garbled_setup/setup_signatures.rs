//! Ordinary challenge-path setup signatures exchanged during garbled setup.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{schnorr, Message};
use bitcoin::{Txid, XOnlyPublicKey};
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_errors::BridgeError;

use crate::actor::{verify_schnorr, Actor};
use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::codec;
use crate::garbled_setup::protocol::GarbledSetupParticipantRole;
use crate::protocol::sighash::{
    create_operator_setup_sighashes, create_watchtower_setup_sighashes, SetupSignatureSighash,
};
use crate::protocol::ChallengePathBuildData;

/// A Schnorr signature for one transaction input.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct OrdinarySignatureShare {
    #[borsh(
        serialize_with = "codec::txid::serialize",
        deserialize_with = "codec::txid::deserialize"
    )]
    pub txid: Txid,
    pub vin: u32,
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub signature: schnorr::Signature,
}

/// All challenge-path setup signatures produced by one participant.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct SetupSignatureBatch {
    pub signatures: Vec<OrdinarySignatureShare>,
}

impl GarbledSetupParticipantRole {
    pub(crate) fn expected_signer(self, challenge_path: &ChallengePathBuildData) -> XOnlyPublicKey {
        match self {
            Self::Operator => challenge_path.participating_operator.xonly_pk,
            Self::Watchtower => challenge_path.participating_watchtower.xonly_pk,
        }
    }

    fn sighashes(
        self,
        challenge_path: &ChallengePathBuildData,
        paramset: &'static ProtocolParamset,
    ) -> Result<Vec<SetupSignatureSighash>, BridgeError> {
        match self {
            Self::Operator => create_operator_setup_sighashes(paramset, challenge_path.clone()),
            Self::Watchtower => create_watchtower_setup_sighashes(paramset, challenge_path.clone()),
        }
    }
}

pub fn build_setup_signature_batch(
    role: GarbledSetupParticipantRole,
    challenge_path: &ChallengePathBuildData,
    paramset: &'static ProtocolParamset,
    signer: &Actor,
) -> Result<SetupSignatureBatch, BridgeError> {
    let expected_signer = role.expected_signer(challenge_path);
    if signer.xonly_pk != expected_signer {
        return Err(BridgeError::from(eyre::eyre!(
            "{} setup signature signer does not match setup context",
            role.as_str()
        )));
    }
    Ok(SetupSignatureBatch {
        signatures: sign_setup_sighashes(role.sighashes(challenge_path, paramset)?, signer)?,
    })
}

fn sign_setup_sighashes(
    sighashes: Vec<SetupSignatureSighash>,
    signer: &Actor,
) -> Result<Vec<OrdinarySignatureShare>, BridgeError> {
    sighashes
        .into_iter()
        .map(|sighash| {
            Ok(OrdinarySignatureShare {
                txid: sighash.txid,
                vin: sighash.vin,
                signature: signer.sign_with_tweak_data_deterministic(
                    sighash.signing_sighash.sighash,
                    sighash.signing_sighash.tweak_data,
                    None,
                )?,
            })
        })
        .collect()
}

pub fn verify_setup_signature_batch(
    role: GarbledSetupParticipantRole,
    challenge_path: &ChallengePathBuildData,
    paramset: &'static ProtocolParamset,
    batch: SetupSignatureBatch,
) -> Result<Vec<OrdinarySignatureShare>, BridgeError> {
    verify_setup_signatures(
        role.expected_signer(challenge_path),
        role.sighashes(challenge_path, paramset)?,
        batch.signatures,
        role,
    )
}

fn verify_setup_signatures(
    expected_signer: XOnlyPublicKey,
    sighashes: Vec<SetupSignatureSighash>,
    mut shares: Vec<OrdinarySignatureShare>,
    role: GarbledSetupParticipantRole,
) -> Result<Vec<OrdinarySignatureShare>, BridgeError> {
    let mut verified = Vec::with_capacity(sighashes.len());
    for sighash in sighashes {
        let Some(pos) = shares
            .iter()
            .position(|share| share.txid == sighash.txid && share.vin == sighash.vin)
        else {
            return Err(BridgeError::from(eyre::eyre!(
                "missing setup signature for {} vin {}",
                sighash.txid,
                sighash.vin
            )));
        };
        let share = shares.remove(pos);
        let message = Message::from_digest(sighash.signing_sighash.sighash.to_byte_array());
        verify_schnorr(
            &share.signature,
            &message,
            expected_signer,
            sighash.signing_sighash.tweak_data,
            None,
        )?;
        verified.push(share);
    }
    if !shares.is_empty() {
        return Err(BridgeError::from(eyre::eyre!(
            "{} setup signature batch has {} unexpected signatures",
            role.as_str(),
            shares.len()
        )));
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::garbled_setup::test_helpers::{actor, setup_challenge_path};

    #[test]
    fn setup_signature_batches_validate_expected_signers() {
        let operator = actor(1);
        let watchtower = actor(2);
        let challenge_path = setup_challenge_path(&operator, &watchtower);

        let operator_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Operator,
            &challenge_path,
            &REGTEST_PARAMSET,
            &operator,
        )
        .unwrap();
        verify_setup_signature_batch(
            GarbledSetupParticipantRole::Operator,
            &challenge_path,
            &REGTEST_PARAMSET,
            operator_batch,
        )
        .unwrap();

        let forged_operator_batch = SetupSignatureBatch {
            signatures: sign_setup_sighashes(
                GarbledSetupParticipantRole::Operator
                    .sighashes(&challenge_path, &REGTEST_PARAMSET)
                    .unwrap(),
                &watchtower,
            )
            .unwrap(),
        };
        assert!(verify_setup_signature_batch(
            GarbledSetupParticipantRole::Operator,
            &challenge_path,
            &REGTEST_PARAMSET,
            forged_operator_batch,
        )
        .is_err());

        let watchtower_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            &watchtower,
        )
        .unwrap();
        verify_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            watchtower_batch,
        )
        .unwrap();

        let forged_watchtower_batch = SetupSignatureBatch {
            signatures: sign_setup_sighashes(
                GarbledSetupParticipantRole::Watchtower
                    .sighashes(&challenge_path, &REGTEST_PARAMSET)
                    .unwrap(),
                &operator,
            )
            .unwrap(),
        };
        assert!(verify_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            forged_watchtower_batch,
        )
        .is_err());
    }

    #[test]
    fn setup_signature_batches_are_deterministic() {
        let operator = actor(1);
        let watchtower = actor(2);
        let challenge_path = setup_challenge_path(&operator, &watchtower);

        let operator_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Operator,
            &challenge_path,
            &REGTEST_PARAMSET,
            &operator,
        )
        .unwrap();
        let replayed_operator_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Operator,
            &challenge_path,
            &REGTEST_PARAMSET,
            &operator,
        )
        .unwrap();
        assert_eq!(operator_batch, replayed_operator_batch);

        let watchtower_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            &watchtower,
        )
        .unwrap();
        let replayed_watchtower_batch = build_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            &watchtower,
        )
        .unwrap();
        assert_eq!(watchtower_batch, replayed_watchtower_batch);
    }
}
