use bitcoin::Network;
use circuits_lib::{
    common::receipt::Receipt,
    header_chain::BlockHeaderCircuitOutput,
    operator_kickoff_challenge::structs::{
        WatchtowerKickoffClaimProof, WatchtowerKickoffClaimWinternitzClaim,
    },
    watchtower_kickoff_claim::structs::{WorkOnlyCircuitInput, WorkOnlyCircuitJournal},
};
use eyre::{eyre, Context, Result};

use crate::{
    guests,
    sp1::{prove_groth16, verify_header_chain, Backend},
};

#[derive(Clone, Debug)]
pub struct WatchtowerKickoffClaimHostInput {
    pub kickoff_tx_id: [u8; 32],
    pub kickoff_relative_block_height: u32,
    /// Header chain proof backing the claim. Its journal is the chain state, so there
    /// is no separate copy to keep in step.
    pub hcp: Receipt,
}

/// Proves the work-only watchtower claim.
pub async fn prove_work_only_watchtower_claim(
    network: Network,
    backend: Backend,
    input: WatchtowerKickoffClaimHostInput,
) -> Result<WatchtowerKickoffClaimProof> {
    let hcp = verify_header_chain(input.hcp, network)
        .await
        .wrap_err("failed to verify header chain proof")?;

    let guest = guests::watchtower_kickoff_claim(network)?;
    tracing::info!(?network, ?backend, "Proving watchtower kickoff claim");
    let receipt = prove_groth16(
        &guest,
        &WorkOnlyCircuitInput {
            hcp_proof: hcp.guest_proof(),
        },
        hcp.assumption().as_slice(),
        backend,
    )
    .await
    .wrap_err("failed to prove watchtower kickoff claim")?;

    let journal: WorkOnlyCircuitJournal =
        borsh::from_slice(&receipt.journal).wrap_err("failed to deserialize journal")?;
    verify_work_only_watchtower_claim_journal(&hcp.output, &journal)?;

    Ok(WatchtowerKickoffClaimProof {
        compressed_g16_proof: receipt.compressed_proof,
        groth16_key: backend.groth16_key(),
        work_only_output: journal.output,
        winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
            kickoff_tx_id: input.kickoff_tx_id,
            block_height: input.kickoff_relative_block_height,
        },
    })
}

fn verify_work_only_watchtower_claim_journal(
    hcp: &BlockHeaderCircuitOutput,
    journal: &WorkOnlyCircuitJournal,
) -> Result<()> {
    let expected_total_work: [u8; 16] = hcp.chain_state.total_work[16..32]
        .try_into()
        .expect("slice length is 16 bytes");
    if journal.output.total_work != expected_total_work {
        return Err(eyre!("watchtower output total work mismatch"));
    }
    if journal.genesis_state_hash != hcp.genesis_state_hash {
        return Err(eyre!("watchtower journal genesis state hash mismatch"));
    }
    Ok(())
}
