//! Protocol parameters and session derivation for the garbled setup.
//!
//! Converts the centralized cut-and-choose parameters and derives the Groth16
//! verifying key / public inputs that bind a setup session to one operator
//! key and one watchtower Winternitz key.

use bitcoin::secp256k1::XOnlyPublicKey;
use bridge_circuit_host::guests;
use circuits_lib::{
    common::groth16::{fix_groth16_public_inputs, groth16_public_inputs, Groth16VerificationKey},
    operator_kickoff_challenge::{
        structs::{CircuitWinternitzPublicKey, OperatorKickoffChallengeCircuitOutput},
        winternitz::winternitz_pubkey_commitment,
    },
};
use clementine_errors::BridgeError;
use eyre::Context as _;

use super::protocol::{
    GarbledSetupCryptoSession, GarbledSetupIdentity, GarbledSetupParams, GarbledSetupProofInputs,
};
use crate::actor::calc_tweaked_xonly_pk;
use crate::config::protocol::ProtocolParamset;
use crate::protocol::tx::circuit_generated::validate_watchtower_challenge_winternitz_pk;

/// Maximum number of garbled setups one node runs concurrently. Each setup can hold a few
/// decoded peer messages of up to the setup message size limit, so raising this multiplies the
/// worst-case memory use.
pub fn garbled_setup_concurrency_limit() -> usize {
    if cfg!(test) {
        3
    } else {
        1
    }
}

/// Converts the centralized protocol paramset into the wire-level
/// cut-and-choose parameters used by the garbling implementation.
pub fn garbled_setup_params(
    paramset: &ProtocolParamset,
) -> Result<GarbledSetupParams, BridgeError> {
    paramset.garbling.validate()?;
    GarbledSetupParams::new(paramset.garbling.circuit_count, paramset.garbling.cut_count)
        .map_err(|err| BridgeError::from(eyre::eyre!("invalid garbled setup params: {err}")))
}

/// Derives the Groth16 verifying key and fixed public inputs for the operator
/// kickoff challenge circuit, bound to the watchtower's Winternitz key.
pub fn garbled_setup_g16_proof_params(
    paramset: &'static ProtocolParamset,
    groth16_key: Groth16VerificationKey,
    operator_xonly_pk: XOnlyPublicKey,
    watchtower_challenge_winternitz_pk: &winternitz::PublicKey,
) -> Result<GarbledSetupProofInputs, BridgeError> {
    validate_watchtower_challenge_winternitz_pk(paramset, watchtower_challenge_winternitz_pk)?;
    let circuit_pubkey = CircuitWinternitzPublicKey {
        digit_pubkeys: watchtower_challenge_winternitz_pk.clone(),
    };
    let output = OperatorKickoffChallengeCircuitOutput {
        watchtower_winternitz_pubkey_commitment: winternitz_pubkey_commitment(&circuit_pubkey),
        operator_tweaked_xonly_pk: calc_tweaked_xonly_pk(operator_xonly_pk, None)?.serialize(),
        genesis_state_hash: paramset.genesis_chain_state_hash,
    };
    let journal = borsh::to_vec(&output).wrap_err(BridgeError::BorshError)?;
    let program = guests::operator_kickoff_challenge(paramset.network)?.key;
    let public_inputs = groth16_public_inputs(&program.groth16, &journal);
    let verifying_key = groth16_key.verifying_key().map_err(|err| {
        BridgeError::from(eyre::eyre!(
            "failed to deserialize Groth16 verifying key: {err}"
        ))
    })?;
    let (groth16_verifying_key, public_inputs) =
        fix_groth16_public_inputs(verifying_key, public_inputs, &[0, 1, 2, 3, 4]).map_err(
            |err| {
                BridgeError::from(eyre::eyre!(
                    "failed to fix garbled setup public inputs: {err}"
                ))
            },
        )?;
    Ok(GarbledSetupProofInputs {
        groth16_verifying_key,
        public_inputs,
    })
}

/// Expands a setup identity into the full crypto session once the watchtower's
/// Winternitz key is known.
pub fn garbled_setup_crypto_session_for_watchtower_key(
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    groth16_key: Groth16VerificationKey,
    watchtower_challenge_winternitz_pk: &winternitz::PublicKey,
) -> Result<GarbledSetupCryptoSession, BridgeError> {
    let proof_inputs = garbled_setup_g16_proof_params(
        paramset,
        groth16_key,
        identity.operator_xonly_pk,
        watchtower_challenge_winternitz_pk,
    )?;
    GarbledSetupCryptoSession::new(garbled_setup_params(paramset)?, proof_inputs).map_err(|err| {
        BridgeError::from(eyre::eyre!("invalid derived garbled setup session: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;

    #[test]
    fn garbled_setup_params_come_from_protocol_paramset() {
        let mut paramset = REGTEST_PARAMSET;
        paramset.garbling.circuit_count = 5;
        paramset.garbling.cut_count = 2;

        let params = garbled_setup_params(&paramset).unwrap();
        assert_eq!(params.circuit_count, 5);
        assert_eq!(params.cut_count, 2);
    }

    #[test]
    fn rejects_wrong_length_watchtower_winternitz_pk() {
        let operator = crate::actor::Actor::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap(),
            REGTEST_PARAMSET.network,
        );
        let short_pk = vec![[1u8; 20]; 3];
        let err = garbled_setup_g16_proof_params(
            &REGTEST_PARAMSET,
            Groth16VerificationKey::DevForTesting,
            operator.xonly_pk,
            &short_pk,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("watchtower Winternitz public key has 3 digits"),
            "unexpected error: {err}"
        );
    }
}
