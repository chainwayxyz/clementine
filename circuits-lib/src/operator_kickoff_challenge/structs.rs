use borsh::{BorshDeserialize, BorshSerialize};

use crate::{
    common::{
        groth16::Groth16VerificationKey, recursive_proof::RecursiveProof, spv::SPV,
        storage_proof::StorageProof, transaction::CircuitTransaction,
    },
    header_chain::{mmr_native::MMRInclusionProof, CircuitBlockHeader},
    watchtower_kickoff_claim::structs::WorkOnlyCircuitOutput,
};

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct CircuitWinternitzPublicKey {
    pub digit_pubkeys: Vec<[u8; 20]>,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WatchtowerClaimWinternitzSignature {
    pub digit_signatures: Vec<[u8; 20]>,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WatchtowerKickoffClaimWinternitzClaim {
    pub kickoff_tx_id: [u8; 32],
    pub block_height: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WatchtowerKickoffClaimProof {
    pub compressed_g16_proof: [u8; 128],
    /// Not part of the signed claim: the operator selects it for its own prover.
    pub groth16_key: Groth16VerificationKey,
    pub work_only_output: WorkOnlyCircuitOutput,
    pub winternitz_claim: WatchtowerKickoffClaimWinternitzClaim,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct KickoffBlockNonInclusionWitness {
    /// Header for the watchtower-claimed kickoff block.
    pub claimed_block_header: CircuitBlockHeader,
    /// Full transaction list for the watchtower-claimed kickoff block.
    pub claimed_block_txs: Vec<CircuitTransaction>,
    /// Inclusion proof for `claimed_block_header.compute_block_hash()` in the
    /// operator HCP block-hash MMR.
    pub mmr_inclusion_proof: MMRInclusionProof,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct OperatorPayoutProof {
    /// LCP authenticating the Bridge storage that associates the kickoff move with the payout.
    pub lcp: RecursiveProof,
    /// Inclusion proof for the LCP block hash in the HCP block-hash MMR.
    pub lcp_mmr_proof: MMRInclusionProof,
    pub payout_spv: SPV,
    pub storage_proof: StorageProof,
    pub payout_input_index: u32,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub enum OperatorKickoffChallengeEvidence {
    WatchtowerClaimHeightAboveOperatorTip,
    KickoffTxMissingFromClaimedBlock(KickoffBlockNonInclusionWitness),
    ClaimedKickoffTxMalformed {
        kickoff_tx: CircuitTransaction,
        kickoff_parent_tx: CircuitTransaction,
    },
    KickoffTxExistsWithValidPayout {
        kickoff_tx: CircuitTransaction,
        kickoff_parent_tx: CircuitTransaction,
        payout_proof: OperatorPayoutProof,
    },
}

impl OperatorKickoffChallengeEvidence {
    /// The light client proof of valid-payout evidence, the only evidence that has one.
    pub fn payout_lcp(&self) -> Option<&RecursiveProof> {
        match self {
            Self::KickoffTxExistsWithValidPayout { payout_proof, .. } => Some(&payout_proof.lcp),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct OperatorKickoffChallengeCircuitInput {
    pub watchtower_claim_proof: WatchtowerKickoffClaimProof,
    pub watchtower_winternitz_pubkey: CircuitWinternitzPublicKey,
    pub watchtower_claim_signature: WatchtowerClaimWinternitzSignature,
    pub operator_tweaked_xonly_pk: [u8; 32],
    /// Header chain proof whose journal provides the verified chain state.
    pub hcp_proof: RecursiveProof,
    pub evidence: OperatorKickoffChallengeEvidence,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct OperatorKickoffChallengeCircuitOutput {
    pub watchtower_winternitz_pubkey_commitment: [u8; 32],
    pub operator_tweaked_xonly_pk: [u8; 32],
    pub genesis_state_hash: [u8; 32],
}
