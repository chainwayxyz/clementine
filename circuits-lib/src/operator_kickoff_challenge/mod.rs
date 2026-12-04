//! Operator kickoff challenge circuit.
//!
//! This circuit proves that a watchtower kickoff claim is not admissible.

#[cfg(test)]
mod claimed_block;
mod claimed_kickoff;
pub mod payout;
pub mod structs;
pub mod winternitz;

use bitcoin::hashes::Hash;

use crate::{
    common::{
        claimed_block::{
            find_block_tx_by_txid, verify_claimed_block, ClaimedBlockVerificationError,
        },
        groth16::{verify_sp1_groth16, Groth16VerificationKey},
        header_chain::verify_header_chain_output,
        kickoff::KickoffVerificationError,
        light_client::{verify_light_client_proof, LightClientCircuitOutput},
        network::{is_mainnet, BitcoinNetwork, BITCOIN_NETWORK},
        program_key::ProgramKey,
        zkvm::ZkvmGuest,
    },
    header_chain::BlockHeaderCircuitOutput,
    operator_kickoff_challenge::structs::{
        OperatorKickoffChallengeCircuitInput, OperatorKickoffChallengeCircuitOutput,
        OperatorKickoffChallengeEvidence,
    },
    watchtower_kickoff_claim::structs::WorkOnlyCircuitJournal,
};

use self::{
    claimed_kickoff::claimed_kickoff_tx_is_malformed,
    payout::{
        verify_operator_payout_evidence, verify_operator_payout_kickoff,
        OperatorPayoutEvidenceVerificationError,
    },
    winternitz::{
        verify_watchtower_claim_winternitz_signature, winternitz_pubkey_commitment,
        WatchtowerClaimWinternitzPayload,
    },
};

// Watchtower kickoff claim program keys are generated from the checked-in ELFs by
// scripts/build_sp1_guests.py.
include!("../generated/watchtower_kickoff_claim_program_keys.rs");

pub const WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY: ProgramKey = match BITCOIN_NETWORK {
    BitcoinNetwork::Regtest => REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
    BitcoinNetwork::Signet => SIGNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
    BitcoinNetwork::Testnet4 => TESTNET4_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
    BitcoinNetwork::Mainnet => MAINNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
};

pub fn watchtower_kickoff_claim_program_key(network: bitcoin::Network) -> Option<ProgramKey> {
    match network {
        bitcoin::Network::Bitcoin => Some(MAINNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY),
        bitcoin::Network::Testnet4 => Some(TESTNET4_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY),
        bitcoin::Network::Signet => Some(SIGNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY),
        bitcoin::Network::Regtest => Some(REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY),
        _ => None,
    }
}

pub fn operator_kickoff_challenge_circuit(guest: &impl ZkvmGuest) {
    let input: OperatorKickoffChallengeCircuitInput = guest.read_from_host();

    let hcp = verify_header_chain_output(guest, &input.hcp_proof);
    assert!(
        input.watchtower_claim_proof.groth16_key == Groth16VerificationKey::Production
            || !is_mainnet(),
        "The development Groth16 key is not allowed on mainnet"
    );
    let claim_is_valid =
        verify_watchtower_claim(&input, &hcp, &WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY.groth16)
            .unwrap_or_else(|error| panic!("{error:?}"));
    if claim_is_valid {
        let lcp_output = input
            .evidence
            .payout_lcp()
            .map(|proof| verify_light_client_proof(guest, proof));
        verify_operator_evidence(&input, &hcp, lcp_output.as_ref())
            .unwrap_or_else(|error| panic!("{error:?}"));
    }

    guest.commit(&OperatorKickoffChallengeCircuitOutput {
        watchtower_winternitz_pubkey_commitment: winternitz_pubkey_commitment(
            &input.watchtower_winternitz_pubkey,
        ),
        operator_tweaked_xonly_pk: input.operator_tweaked_xonly_pk,
        genesis_state_hash: hcp.genesis_state_hash,
    });
}

/// Why the operator cannot prove its challenge of a watchtower kickoff claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorChallengeError {
    WatchtowerSignatureInvalid,
    EmptyHeaderChain,
    TotalWorkNotGreater,
    ClaimHeightCovered { claimed: u32, operator_tip: u32 },
    ClaimHeightNotCovered { claimed: u32, operator_tip: u32 },
    ClaimedBlock(ClaimedBlockVerificationError),
    KickoffInClaimedBlock,
    KickoffTxidMismatch,
    KickoffObeysRules,
    MalformedKickoffParent(KickoffVerificationError),
    Payout(OperatorPayoutEvidenceVerificationError),
}

/// Checks the watchtower's claim, the first half of the operator's challenge. The guest and the
/// host run it before [`verify_operator_evidence`].
///
/// The signature must verify. `Ok(false)` means the claim's Groth16 proof of
/// `watchtower_claim_program` does not verify, so the challenge succeeds without evidence;
/// `Ok(true)` means the evidence must be checked.
pub fn verify_watchtower_claim(
    input: &OperatorKickoffChallengeCircuitInput,
    hcp: &BlockHeaderCircuitOutput,
    watchtower_claim_program: &[u8; 32],
) -> Result<bool, OperatorChallengeError> {
    let claim_proof = &input.watchtower_claim_proof;
    let winternitz_payload =
        WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(claim_proof).to_bytes();
    if !verify_watchtower_claim_winternitz_signature(
        &input.watchtower_winternitz_pubkey,
        &input.watchtower_claim_signature,
        &winternitz_payload,
    ) {
        return Err(OperatorChallengeError::WatchtowerSignatureInvalid);
    }

    let work_only_journal = borsh::to_vec(&WorkOnlyCircuitJournal {
        output: claim_proof.work_only_output.clone(),
        genesis_state_hash: hcp.genesis_state_hash,
    })
    .expect("work-only journal serialization cannot fail");
    Ok(verify_sp1_groth16(
        &claim_proof.compressed_g16_proof,
        watchtower_claim_program,
        &work_only_journal,
        claim_proof.groth16_key,
    ))
}

/// Checks the operator's evidence against a valid watchtower claim and the verified header chain
/// output `hcp`. `lcp_output` is the verified light client output of valid-payout evidence, and
/// `None` for the other evidence.
pub fn verify_operator_evidence(
    input: &OperatorKickoffChallengeCircuitInput,
    hcp: &BlockHeaderCircuitOutput,
    lcp_output: Option<&LightClientCircuitOutput>,
) -> Result<(), OperatorChallengeError> {
    let claim_proof = &input.watchtower_claim_proof;
    let claim = &claim_proof.winternitz_claim;
    let operator_block_hashes_mmr = &hcp.chain_state.block_hashes_mmr;
    let operator_tip = operator_block_hashes_mmr
        .size
        .checked_sub(1)
        .ok_or(OperatorChallengeError::EmptyHeaderChain)?;
    let operator_total_work: [u8; 16] = hcp.chain_state.total_work[16..32]
        .try_into()
        .expect("slice length is 16 bytes");
    if operator_total_work <= claim_proof.work_only_output.total_work {
        return Err(OperatorChallengeError::TotalWorkNotGreater);
    }

    match &input.evidence {
        OperatorKickoffChallengeEvidence::WatchtowerClaimHeightAboveOperatorTip => {
            if claim.block_height <= operator_tip {
                return Err(OperatorChallengeError::ClaimHeightCovered {
                    claimed: claim.block_height,
                    operator_tip,
                });
            }
        }
        OperatorKickoffChallengeEvidence::KickoffTxMissingFromClaimedBlock(witness) => {
            if claim.block_height > operator_tip {
                return Err(OperatorChallengeError::ClaimHeightNotCovered {
                    claimed: claim.block_height,
                    operator_tip,
                });
            }
            verify_claimed_block(
                &witness.claimed_block_txs,
                &witness.claimed_block_header,
                &witness.mmr_inclusion_proof,
                operator_block_hashes_mmr,
                claim.block_height,
            )
            .map_err(OperatorChallengeError::ClaimedBlock)?;
            if find_block_tx_by_txid(&witness.claimed_block_txs, claim.kickoff_tx_id).is_some() {
                return Err(OperatorChallengeError::KickoffInClaimedBlock);
            }
        }
        OperatorKickoffChallengeEvidence::ClaimedKickoffTxMalformed {
            kickoff_tx,
            kickoff_parent_tx,
        } => {
            if kickoff_tx.compute_txid().to_byte_array() != claim.kickoff_tx_id {
                return Err(OperatorChallengeError::KickoffTxidMismatch);
            }
            if !claimed_kickoff_tx_is_malformed(
                kickoff_tx,
                kickoff_parent_tx,
                input.operator_tweaked_xonly_pk,
            )
            .map_err(OperatorChallengeError::MalformedKickoffParent)?
            {
                return Err(OperatorChallengeError::KickoffObeysRules);
            }
        }
        OperatorKickoffChallengeEvidence::KickoffTxExistsWithValidPayout {
            kickoff_tx,
            kickoff_parent_tx,
            payout_proof,
        } => {
            if kickoff_tx.compute_txid().to_byte_array() != claim.kickoff_tx_id {
                return Err(OperatorChallengeError::KickoffTxidMismatch);
            }
            let kickoff_op_return = verify_operator_payout_kickoff(
                kickoff_tx,
                kickoff_parent_tx,
                input.operator_tweaked_xonly_pk,
            )
            .map_err(OperatorChallengeError::Payout)?;
            verify_operator_payout_evidence(
                kickoff_op_return,
                payout_proof,
                lcp_output.expect("valid-payout evidence comes with its light client output"),
                operator_block_hashes_mmr.clone(),
                claim.block_height,
            )
            .map_err(OperatorChallengeError::Payout)?;
        }
    }
    Ok(())
}
