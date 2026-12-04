use crate::{
    actor::{Actor, WinternitzDerivationPath},
    config::protocol::ProtocolParamset,
};
#[cfg(test)]
use ark_ec::AffineRepr as _;
#[cfg(test)]
use bitcoin::hashes::Hash;
use bitcoin::{secp256k1::SecretKey, OutPoint, Transaction};
#[cfg(test)]
use bridge_circuit_host::operator_kickoff_challenge_host::{
    OperatorKickoffChallengeHostEvidence, OperatorKickoffChallengeHostInput,
};
#[cfg(test)]
use circuits_lib::{
    common::{
        groth16::{CircuitGroth16Proof, Groth16VerificationKey},
        op_return::parse_op_return_data,
    },
    operator_kickoff_challenge::{
        structs::{
            CircuitWinternitzPublicKey, OperatorKickoffChallengeCircuitOutput,
            WatchtowerClaimWinternitzSignature, WatchtowerKickoffClaimProof,
        },
        winternitz::{winternitz_pubkey_commitment, WatchtowerClaimWinternitzPayload},
    },
};
use clementine_config::CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN;
#[cfg(test)]
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq)]
pub struct TestParams {
    /// Contains the secret keys for all simulated signer nodes in the test environment.
    pub all_signers_secret_keys: Vec<SecretKey>,

    /// Contains the secret keys for all simulated watchtower nodes in the test environment.
    pub all_watchtower_secret_keys: Vec<SecretKey>,

    /// Contains the secret keys for all simulated operator nodes in the test.
    pub all_operators_secret_keys: Vec<SecretKey>,

    /// A flag to generate blocks to the address of the wallet.
    pub generate_to_address: bool,

    /// A secret key for generating signatures of optimistic payout verification.
    /// It should match the aggregator_verification_address in BridgeConfig.
    pub aggregator_verification_secret_key: Option<alloy::signers::k256::ecdsa::SigningKey>,

    /// Secret keys belonging to the security council.
    /// Test contract setup derives the on-chain security council from these keys.
    pub sec_council_secret_keys: Vec<SecretKey>,

    /// A flag to let the test Bitcoin node relay and mine non-standard transactions.
    ///
    /// Extended rounds and the kickoffs spending them create zero-value connectors, which
    /// default policy rejects as dust.
    pub accept_non_standard_txs: bool,

    /// A flag to corrupt the operator challenge proof before Assert is sent.
    #[cfg(test)]
    pub disrupt_proof: bool,

    #[cfg(test)]
    pub watchtower_kickoff_claim_proof_override:
        Option<WatchtowerKickoffClaimProofOverrideForTesting>,

    #[cfg(test)]
    pub operator_kickoff_challenge_proof_override:
        Option<OperatorKickoffChallengeProofOverrideForTesting>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchtowerKickoffClaimProofOverrideForTesting {
    CorruptGroth16Proof,
    ClaimFirstTruthfulKickoffAfterTarget,
    AddToBlockHeight(u32),
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorKickoffChallengeProofOverrideForTesting {
    WrongFixedG16Inputs,
    DummyProof,
}

#[cfg(test)]
pub(crate) struct OperatorKickoffChallengeProofInputOverrideForTesting {
    pub watchtower_claim_proof: WatchtowerKickoffClaimProof,
    pub watchtower_winternitz_pubkey: CircuitWinternitzPublicKey,
    pub watchtower_claim_signature: WatchtowerClaimWinternitzSignature,
}

#[cfg(test)]
impl WatchtowerKickoffClaimProofOverrideForTesting {
    pub fn uses_truthful_kickoff_claim_for_testing(self) -> bool {
        matches!(self, Self::ClaimFirstTruthfulKickoffAfterTarget)
    }
}

impl TestParams {
    #[cfg(test)]
    pub fn end_round_after_num_kickoffs_override_for_testing(&self) -> Option<usize> {
        if self
            .watchtower_kickoff_claim_proof_override_for_testing()
            .is_some_and(|override_| override_.uses_truthful_kickoff_claim_for_testing())
        {
            Some(2)
        } else {
            None
        }
    }
}

#[cfg(test)]
fn is_kickoff_shape_for_testing(tx: &Transaction) -> bool {
    if tx.input.len() != 1 {
        return false;
    }
    if tx.output.len() != 3 {
        return false;
    }
    let Some(payload) = parse_op_return_data(&tx.output[1].script_pubkey) else {
        return false;
    };
    if payload.len() != 64 {
        return false;
    }
    bitcoin::Txid::from_slice(&payload[..32]).is_ok()
}

#[cfg(test)]
async fn first_kickoff_shape_after_target_for_testing(
    rpc: &ExtendedBitcoinRpc,
    target_txid: bitcoin::Txid,
    target_kickoff_block_height: u32,
) -> eyre::Result<(bitcoin::Txid, u32)> {
    let mut claimed_height = target_kickoff_block_height;
    let mut claimed_txid = None;

    while claimed_txid.is_none() {
        let block = rpc
            .get_block_by_height(u64::from(claimed_height))
            .await
            .map_err(|err| {
                eyre::eyre!("failed to fetch claimed block height {claimed_height}: {err}")
            })?;
        claimed_txid = block
            .txdata
            .iter()
            .filter(|tx| is_kickoff_shape_for_testing(tx))
            .map(Transaction::compute_txid)
            .find(|txid| *txid != target_txid);
        claimed_height = claimed_height
            .checked_add(1)
            .ok_or_else(|| eyre::eyre!("claimed block height overflow"))?;
    }

    let claimed_height = claimed_height
        .checked_sub(1)
        .expect("claimed_height was incremented after assignment");
    Ok((claimed_txid.expect("set above"), claimed_height))
}

impl TestParams {
    #[cfg(test)]
    pub fn watchtower_kickoff_claim_proof_override_for_testing(
        &self,
    ) -> Option<WatchtowerKickoffClaimProofOverrideForTesting> {
        self.watchtower_kickoff_claim_proof_override
    }

    #[cfg(test)]
    pub fn operator_kickoff_challenge_proof_override_for_testing(
        &self,
    ) -> Option<OperatorKickoffChallengeProofOverrideForTesting> {
        self.operator_kickoff_challenge_proof_override
    }

    #[cfg(test)]
    pub(crate) fn use_wrong_fixed_g16_inputs_for_testing(&self) -> bool {
        matches!(
            self.operator_kickoff_challenge_proof_override_for_testing(),
            Some(OperatorKickoffChallengeProofOverrideForTesting::WrongFixedG16Inputs)
        )
    }

    #[cfg(test)]
    pub(crate) fn use_dummy_operator_kickoff_challenge_proof_for_testing(&self) -> bool {
        matches!(
            self.operator_kickoff_challenge_proof_override_for_testing(),
            Some(OperatorKickoffChallengeProofOverrideForTesting::DummyProof)
        )
    }

    #[cfg(test)]
    pub(crate) fn allow_operator_assert_proof_mismatch_for_testing(&self) -> bool {
        self.use_wrong_fixed_g16_inputs_for_testing()
            || self.use_dummy_operator_kickoff_challenge_proof_for_testing()
    }

    #[cfg(test)]
    pub(crate) fn resolve_operator_payout_evidence_for_testing(
        &self,
        payout_evidence: Result<OperatorKickoffChallengeHostEvidence, BridgeError>,
    ) -> Result<OperatorKickoffChallengeHostEvidence, BridgeError> {
        match payout_evidence {
            Ok(payout_evidence) => Ok(payout_evidence),
            Err(err) if self.use_dummy_operator_kickoff_challenge_proof_for_testing() => {
                tracing::warn!(
                    ?err,
                    "Using dummy operator assert proof placeholder for test"
                );
                Ok(OperatorKickoffChallengeHostEvidence::WatchtowerClaimHeightAboveOperatorTip)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(test)]
    pub(crate) fn operator_assert_proof_override_for_testing(
        &self,
        input: &OperatorKickoffChallengeHostInput,
        genesis_state_hash: [u8; 32],
    ) -> eyre::Result<Option<([u8; 128], OperatorKickoffChallengeCircuitOutput)>> {
        if !self.use_dummy_operator_kickoff_challenge_proof_for_testing() {
            return Ok(None);
        }

        let proof = CircuitGroth16Proof::new(
            ark_bn254::G1Affine::generator(),
            ark_bn254::G2Affine::generator(),
            ark_bn254::G1Affine::generator(),
        );
        let compressed_proof = proof.to_compressed()?;
        let output = OperatorKickoffChallengeCircuitOutput {
            watchtower_winternitz_pubkey_commitment: winternitz_pubkey_commitment(
                &input.watchtower_winternitz_pubkey,
            ),
            operator_tweaked_xonly_pk: input.operator_tweaked_xonly_pk,
            genesis_state_hash,
        };

        Ok(Some((compressed_proof, output)))
    }

    #[cfg(test)]
    pub(crate) fn operator_kickoff_challenge_proof_input_override_for_testing(
        &self,
        source_outpoint: OutPoint,
        paramset: &'static ProtocolParamset,
        groth16_key: Groth16VerificationKey,
    ) -> eyre::Result<Option<OperatorKickoffChallengeProofInputOverrideForTesting>> {
        if !self.use_wrong_fixed_g16_inputs_for_testing() {
            return Ok(None);
        }

        Ok(Some(wrong_fixed_g16_inputs_for_testing(
            source_outpoint,
            paramset,
            groth16_key,
        )?))
    }

    #[cfg(test)]
    pub(crate) fn maybe_override_operator_kickoff_challenge_proof_inputs_for_testing(
        &self,
        source_outpoint: OutPoint,
        paramset: &'static ProtocolParamset,
        watchtower_claim_proof: WatchtowerKickoffClaimProof,
        watchtower_winternitz_pubkey: CircuitWinternitzPublicKey,
        watchtower_claim_signature: WatchtowerClaimWinternitzSignature,
    ) -> eyre::Result<(
        WatchtowerKickoffClaimProof,
        CircuitWinternitzPublicKey,
        WatchtowerClaimWinternitzSignature,
    )> {
        if let Some(override_) = self.operator_kickoff_challenge_proof_input_override_for_testing(
            source_outpoint,
            paramset,
            watchtower_claim_proof.groth16_key,
        )? {
            return Ok((
                override_.watchtower_claim_proof,
                override_.watchtower_winternitz_pubkey,
                override_.watchtower_claim_signature,
            ));
        }

        Ok((
            watchtower_claim_proof,
            watchtower_winternitz_pubkey,
            watchtower_claim_signature,
        ))
    }

    #[cfg(test)]
    pub async fn maybe_override_watchtower_kickoff_claim_proof_for_testing(
        &self,
        rpc: &ExtendedBitcoinRpc,
        proof: &mut WatchtowerKickoffClaimProof,
        target_kickoff_tx: &Transaction,
        target_kickoff_block_height: u32,
        genesis_height: u32,
    ) -> eyre::Result<()> {
        let Some(override_) = self.watchtower_kickoff_claim_proof_override_for_testing() else {
            return Ok(());
        };

        match override_ {
            WatchtowerKickoffClaimProofOverrideForTesting::CorruptGroth16Proof => {
                proof.compressed_g16_proof[0] ^= 1;
            }
            WatchtowerKickoffClaimProofOverrideForTesting::ClaimFirstTruthfulKickoffAfterTarget => {
                let target_txid = target_kickoff_tx.compute_txid();
                let (claimed_txid, claimed_height) = first_kickoff_shape_after_target_for_testing(
                    rpc,
                    target_txid,
                    target_kickoff_block_height,
                )
                .await?;
                proof.winternitz_claim.kickoff_tx_id = claimed_txid.to_byte_array();
                proof.winternitz_claim.block_height =
                    claimed_height.checked_sub(genesis_height).ok_or_else(|| {
                        eyre::eyre!(
                            "claimed block height {} is below genesis height {}",
                            claimed_height,
                            genesis_height
                        )
                    })?;
            }
            WatchtowerKickoffClaimProofOverrideForTesting::AddToBlockHeight(delta) => {
                proof.winternitz_claim.block_height =
                    proof.winternitz_claim.block_height.saturating_add(delta);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
/// Builds a malicious operator challenge input with non-setup Winternitz public inputs.
fn wrong_fixed_g16_inputs_for_testing(
    source_outpoint: OutPoint,
    paramset: &'static ProtocolParamset,
    groth16_key: Groth16VerificationKey,
) -> eyre::Result<OperatorKickoffChallengeProofInputOverrideForTesting> {
    let payload = [0u8; CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN as usize];

    let watchtower_claim_proof = WatchtowerClaimWinternitzPayload::from_bytes(&payload)?
        .into_watchtower_claim_proof(groth16_key);

    let malicious_actor = Actor::new(SecretKey::from_slice(&[9u8; 32])?, paramset.network);
    let path = WinternitzDerivationPath::for_challenge_path_source(source_outpoint);
    let secret_key = malicious_actor.get_derived_winternitz_sk(path)?;
    let digit_pubkeys = malicious_actor.derive_winternitz_pk(path, paramset)?;
    let witness = winternitz::WINTERNITZ_MESSAGE_VERIFIER.sign(
        &path.get_params(paramset),
        &secret_key,
        &payload,
    );
    let digit_signatures = witness
        .iter()
        .step_by(2)
        .map(signature_digit_for_testing)
        .collect::<eyre::Result<Vec<_>>>()?;
    if digit_signatures.len() != digit_pubkeys.len() {
        return Err(eyre::eyre!(
            "malicious Winternitz signature has {} digits, expected {}",
            digit_signatures.len(),
            digit_pubkeys.len()
        ));
    }

    tracing::warn!(
        "Using malicious Winternitz key and all-zero watchtower payload for fixed-input mismatch test"
    );
    Ok(OperatorKickoffChallengeProofInputOverrideForTesting {
        watchtower_claim_proof,
        watchtower_winternitz_pubkey: CircuitWinternitzPublicKey { digit_pubkeys },
        watchtower_claim_signature: WatchtowerClaimWinternitzSignature { digit_signatures },
    })
}

#[cfg(test)]
fn signature_digit_for_testing(bytes: &[u8]) -> eyre::Result<[u8; 20]> {
    bytes.try_into().map_err(|_| {
        eyre::eyre!(
            "Winternitz signature digit has length {}, expected 20",
            bytes.len()
        )
    })
}

impl Default for TestParams {
    fn default() -> Self {
        Self {
            all_signers_secret_keys: vec![
                SecretKey::from_str(
                    "1111111111111111111111111111111111111111111111111111111111111111",
                )
                .expect("known valid input"),
                SecretKey::from_str(
                    "2222222222222222222222222222222222222222222222222222222222222222",
                )
                .expect("known valid input"),
            ],
            all_watchtower_secret_keys: vec![
                SecretKey::from_str(
                    "6666666666666666666666666666666666666666666666666666666666666666",
                )
                .expect("known valid input"),
                SecretKey::from_str(
                    "7777777777777777777777777777777777777777777777777777777777777777",
                )
                .expect("known valid input"),
            ],
            all_operators_secret_keys: vec![
                SecretKey::from_str(
                    "3333333333333333333333333333333333333333333333333333333333333333",
                )
                .expect("known valid input"),
                SecretKey::from_str(
                    "4444444444444444444444444444444444444444444444444444444444444444",
                )
                .expect("known valid input"),
            ],
            generate_to_address: true,
            accept_non_standard_txs: false,
            #[cfg(test)]
            disrupt_proof: false,
            #[cfg(test)]
            watchtower_kickoff_claim_proof_override: None,
            #[cfg(test)]
            operator_kickoff_challenge_proof_override: None,
            aggregator_verification_secret_key: Some(
                alloy::signers::k256::ecdsa::SigningKey::from_slice(
                    &hex::decode(
                        "7ee82330d90423649d065f2c31f342a323c0d7b29a72eff10d88a9b8b00bed87",
                    )
                    .expect("valid hex"),
                )
                .expect("valid secret key"),
            ),
            sec_council_secret_keys: vec![
                SecretKey::from_str(
                    "5555555555555555555555555555555555555555555555555555555555555555",
                )
                .expect("known valid input"),
                SecretKey::from_str(
                    "6666666666666666666666666666666666666666666666666666666666666666",
                )
                .expect("known valid input"),
            ],
        }
    }
}
