use bitcoin::Network;
use circuits_lib::{
    common::{
        light_client::LightClientCircuitOutput, receipt::Receipt, spv::SPV,
        storage_proof::StorageProof, transaction::CircuitTransaction,
    },
    header_chain::{mmr_native::MMRInclusionProof, BlockHeaderCircuitOutput},
    operator_kickoff_challenge::{
        structs::{
            CircuitWinternitzPublicKey, KickoffBlockNonInclusionWitness,
            OperatorKickoffChallengeCircuitInput, OperatorKickoffChallengeCircuitOutput,
            OperatorKickoffChallengeEvidence, OperatorPayoutProof,
            WatchtowerClaimWinternitzSignature, WatchtowerKickoffClaimProof,
        },
        verify_operator_evidence, verify_watchtower_claim, watchtower_kickoff_claim_program_key,
        winternitz::winternitz_pubkey_commitment,
    },
};
use eyre::{eyre, Context, Result};

use crate::{
    guests::{self, unsupported},
    sp1::{prove_groth16, verify_header_chain, verify_light_client, Backend, Verified},
};

/// Host-side form of [`OperatorPayoutProof`], holding the LCP receipt rather than the
/// guest-facing proof built from it.
#[derive(Clone, Debug)]
pub struct OperatorPayoutProofSource {
    /// LCP authenticating the Bridge storage that associates the kickoff move with the payout.
    pub lcp: Receipt,
    /// Inclusion proof for the LCP block hash in the HCP block-hash MMR.
    pub lcp_mmr_proof: MMRInclusionProof,
    pub payout_spv: SPV,
    pub storage_proof: StorageProof,
    pub payout_input_index: u32,
}

/// Host-side form of [`OperatorKickoffChallengeEvidence`].
///
/// It differs only in the valid-payout variant, which carries the LCP receipt. Only that
/// variant consults Citrea state, so nesting the LCP here is what makes it present exactly
/// when the evidence uses one.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum OperatorKickoffChallengeHostEvidence {
    WatchtowerClaimHeightAboveOperatorTip,
    KickoffTxMissingFromClaimedBlock(KickoffBlockNonInclusionWitness),
    ClaimedKickoffTxMalformed {
        kickoff_tx: CircuitTransaction,
        kickoff_parent_tx: CircuitTransaction,
    },
    KickoffTxExistsWithValidPayout {
        kickoff_tx: CircuitTransaction,
        kickoff_parent_tx: CircuitTransaction,
        payout_proof: OperatorPayoutProofSource,
    },
}

impl OperatorKickoffChallengeHostEvidence {
    /// Verifies the LCP the evidence carries and builds the guest form, along with the
    /// verified LCP.
    async fn build(
        self,
        network: Network,
    ) -> Result<(
        OperatorKickoffChallengeEvidence,
        Option<Verified<LightClientCircuitOutput>>,
    )> {
        Ok(match self {
            Self::WatchtowerClaimHeightAboveOperatorTip => (
                OperatorKickoffChallengeEvidence::WatchtowerClaimHeightAboveOperatorTip,
                None,
            ),
            Self::KickoffTxMissingFromClaimedBlock(witness) => (
                OperatorKickoffChallengeEvidence::KickoffTxMissingFromClaimedBlock(witness),
                None,
            ),
            Self::ClaimedKickoffTxMalformed {
                kickoff_tx,
                kickoff_parent_tx,
            } => (
                OperatorKickoffChallengeEvidence::ClaimedKickoffTxMalformed {
                    kickoff_tx,
                    kickoff_parent_tx,
                },
                None,
            ),
            Self::KickoffTxExistsWithValidPayout {
                kickoff_tx,
                kickoff_parent_tx,
                payout_proof,
            } => {
                let lcp = verify_light_client(payout_proof.lcp, network)
                    .await
                    .wrap_err("failed to verify light client proof")?;
                (
                    OperatorKickoffChallengeEvidence::KickoffTxExistsWithValidPayout {
                        kickoff_tx,
                        kickoff_parent_tx,
                        payout_proof: OperatorPayoutProof {
                            lcp: lcp.guest_proof(),
                            lcp_mmr_proof: payout_proof.lcp_mmr_proof,
                            payout_spv: payout_proof.payout_spv,
                            storage_proof: payout_proof.storage_proof,
                            payout_input_index: payout_proof.payout_input_index,
                        },
                    },
                    Some(lcp),
                )
            }
        })
    }
}

/// Everything the host needs to prove an operator kickoff challenge.
#[derive(Clone, Debug)]
pub struct OperatorKickoffChallengeHostInput {
    pub watchtower_claim_proof: WatchtowerKickoffClaimProof,
    pub watchtower_winternitz_pubkey: CircuitWinternitzPublicKey,
    pub watchtower_claim_signature: WatchtowerClaimWinternitzSignature,
    pub operator_tweaked_xonly_pk: [u8; 32],
    /// Header chain proof backing the operator's view of the chain.
    pub hcp: Receipt,
    pub evidence: OperatorKickoffChallengeHostEvidence,
}

/// Proves the operator kickoff challenge and returns its compressed Groth16 proof.
pub async fn prove_operator_kickoff_challenge(
    network: Network,
    backend: Backend,
    host_input: OperatorKickoffChallengeHostInput,
) -> Result<([u8; 128], OperatorKickoffChallengeCircuitOutput)> {
    let hcp = verify_header_chain(host_input.hcp, network)
        .await
        .wrap_err("failed to verify header chain proof")?;
    let (evidence, lcp) = host_input.evidence.build(network).await?;
    let input = OperatorKickoffChallengeCircuitInput {
        watchtower_claim_proof: host_input.watchtower_claim_proof,
        watchtower_winternitz_pubkey: host_input.watchtower_winternitz_pubkey,
        watchtower_claim_signature: host_input.watchtower_claim_signature,
        operator_tweaked_xonly_pk: host_input.operator_tweaked_xonly_pk,
        hcp_proof: hcp.guest_proof(),
        evidence,
    };
    let claim_is_valid = verify_operator_kickoff_challenge_input(
        network,
        &input,
        &hcp.output,
        lcp.as_ref().map(|lcp| &lcp.output),
    )?;
    // The guest verifies the LCP only for a valid claim, and SP1 requires the proofs it is
    // given to be exactly those that the guest verifies.
    let lcp_assumption = lcp
        .as_ref()
        .filter(|_| claim_is_valid)
        .and_then(Verified::assumption);
    let assumptions: Vec<&Receipt> = hcp.assumption().into_iter().chain(lcp_assumption).collect();

    let guest = guests::operator_kickoff_challenge(network)?;
    tracing::info!(?network, ?backend, "Proving operator kickoff challenge");
    let receipt = prove_groth16(&guest, &input, &assumptions, backend)
        .await
        .wrap_err("failed to prove operator kickoff challenge")?;

    let output: OperatorKickoffChallengeCircuitOutput =
        borsh::from_slice(&receipt.journal).wrap_err("failed to deserialize journal")?;
    verify_operator_kickoff_challenge_output(&input, &hcp.output, &output)?;

    Ok((receipt.compressed_proof, output))
}

/// Runs the circuit's challenge check before proving, so a challenge the circuit would reject
/// fails here with its reason. Returns whether the watchtower claim is valid.
///
/// `lcp` is the output of the LCP that the valid-payout evidence carries.
fn verify_operator_kickoff_challenge_input(
    network: Network,
    input: &OperatorKickoffChallengeCircuitInput,
    hcp: &BlockHeaderCircuitOutput,
    lcp: Option<&LightClientCircuitOutput>,
) -> Result<bool> {
    if !input
        .watchtower_claim_proof
        .groth16_key
        .is_allowed_on(network)
    {
        return Err(eyre!(
            "the development Groth16 key is not allowed on mainnet"
        ));
    }
    let watchtower_claim_key =
        watchtower_kickoff_claim_program_key(network).ok_or_else(|| unsupported(network))?;
    let claim_is_valid = verify_watchtower_claim(input, hcp, &watchtower_claim_key.groth16)
        .map_err(|error| eyre!("{error:?}"))?;
    if !claim_is_valid {
        return Ok(false);
    }
    verify_operator_evidence(input, hcp, lcp).map_err(|error| eyre!("{error:?}"))?;
    Ok(true)
}

fn verify_operator_kickoff_challenge_output(
    input: &OperatorKickoffChallengeCircuitInput,
    hcp: &BlockHeaderCircuitOutput,
    output: &OperatorKickoffChallengeCircuitOutput,
) -> Result<()> {
    let expected_commitment = winternitz_pubkey_commitment(&input.watchtower_winternitz_pubkey);
    if output.watchtower_winternitz_pubkey_commitment != expected_commitment {
        return Err(eyre!(
            "operator output watchtower Winternitz pubkey commitment mismatch"
        ));
    }
    if output.operator_tweaked_xonly_pk != input.operator_tweaked_xonly_pk {
        return Err(eyre!(
            "operator output tweaked xonly public key does not match input"
        ));
    }
    if output.genesis_state_hash != hcp.genesis_state_hash {
        return Err(eyre!("operator output genesis state hash mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute::LockTime, hashes::Hash, script::PushBytesBuf, transaction::Version, Amount,
        Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };
    use circuits_lib::{
        common::{
            groth16::Groth16VerificationKey,
            light_client::{
                LatestDaState, LightClientCircuitOutput, REGTEST_LIGHT_CLIENT_PROGRAM_KEY,
            },
            merkle_tree::BlockInclusionProof,
            receipt::{Proof, Receipt},
            recursive_proof::RecursiveProof,
            spv::SPV,
            storage_proof::StorageProof,
            transaction::CircuitTransaction,
            verification_mode::GuestVerificationMode,
        },
        header_chain::{
            mmr_guest::MMRGuest, mmr_native::MMRInclusionProof, BlockHeaderCircuitOutput,
            ChainState, CircuitBlockHeader, HeaderChainCircuitInput, HeaderChainPrevProofType,
        },
        operator_kickoff_challenge::{
            payout::OperatorPayoutEvidenceVerificationError,
            structs::{
                OperatorKickoffChallengeCircuitInput, OperatorKickoffChallengeCircuitOutput,
                OperatorKickoffChallengeEvidence, OperatorPayoutProof, WatchtowerKickoffClaimProof,
                WatchtowerKickoffClaimWinternitzClaim,
            },
            winternitz::{sign_watchtower_claim_winternitz, WatchtowerClaimWinternitzPayload},
            OperatorChallengeError, REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
        },
        watchtower_kickoff_claim::structs::{WorkOnlyCircuitJournal, WorkOnlyCircuitOutput},
    };

    use crate::{
        dev_groth16, guests,
        sp1::{prove_compressed, prove_groth16, verify_light_client, Backend},
        watchtower_kickoff_claim_host::{
            prove_work_only_watchtower_claim, WatchtowerKickoffClaimHostInput,
        },
    };

    const OPERATOR_TWEAKED_PK: [u8; 32] = [0x11; 32];
    const MOVE_TXID: [u8; 32] = [0x22; 32];
    const PAYOUT_OPERATOR_PK: [u8; 32] = [0x33; 32];

    /// Operator work used with a real watchtower Groth16 proof. Must stay strictly between 0
    /// and the watchtower's work, so a verifying proof is a guest panic and a failing one is not.
    const OPERATOR_WORK_BELOW_WATCHTOWER: [u8; 16] = {
        let mut work = [0u8; 16];
        work[15] = 1;
        work
    };

    /// Executes the regtest operator guest on `input`.
    async fn execute_operator_guest(
        input: &OperatorKickoffChallengeCircuitInput,
    ) -> Result<OperatorKickoffChallengeCircuitOutput, String> {
        let receipt = prove_groth16(
            &guests::operator_kickoff_challenge(Network::Regtest).unwrap(),
            input,
            &[],
            Backend::Mock,
        )
        .await
        .map_err(|err| format!("{err:?}"))?;
        Ok(borsh::from_slice(&receipt.journal).unwrap())
    }

    fn signed_claim_input(
        watchtower_claim_proof: WatchtowerKickoffClaimProof,
        hcp: &BlockHeaderCircuitOutput,
        evidence: OperatorKickoffChallengeEvidence,
    ) -> OperatorKickoffChallengeCircuitInput {
        let payload =
            WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(&watchtower_claim_proof)
                .to_bytes();
        let (watchtower_winternitz_pubkey, watchtower_claim_signature) =
            sign_watchtower_claim_winternitz(b"operator-challenge-test", &payload);
        OperatorKickoffChallengeCircuitInput {
            watchtower_claim_proof,
            watchtower_winternitz_pubkey,
            watchtower_claim_signature,
            operator_tweaked_xonly_pk: OPERATOR_TWEAKED_PK,
            hcp_proof: RecursiveProof {
                journal: borsh::to_vec(hcp).unwrap(),
                verification_mode: GuestVerificationMode::SkipForTesting,
            },
            evidence,
        }
    }

    #[tokio::test]
    #[ignore = "requires real SP1 CPU proving; run by the dedicated CI job"]
    async fn operator_verifies_real_watchtower_challenge() {
        // One regtest header is enough to produce non-zero, honestly accumulated work while
        // keeping the real header-chain proof small.
        let header_chain = guests::header_chain(Network::Regtest).unwrap();
        let genesis_header =
            CircuitBlockHeader::from(bitcoin::constants::genesis_block(Network::Regtest).header);
        let header_chain_input = HeaderChainCircuitInput {
            method_id: header_chain.key.recursion,
            prev_proof: HeaderChainPrevProofType::GenesisBlock(ChainState::genesis_state()),
            block_headers: vec![genesis_header],
        };
        let hcp_receipt = prove_compressed(&header_chain, &header_chain_input, &[], Backend::Cpu)
            .await
            .unwrap();
        assert!(matches!(hcp_receipt.inner, Proof::Compressed(_)));
        let watchtower_hcp: BlockHeaderCircuitOutput =
            borsh::from_slice(&hcp_receipt.journal.bytes).unwrap();

        let claim = prove_work_only_watchtower_claim(
            Network::Regtest,
            Backend::Cpu,
            WatchtowerKickoffClaimHostInput {
                kickoff_tx_id: [0; 32],
                kickoff_relative_block_height: 1,
                hcp: hcp_receipt,
            },
        )
        .await
        .unwrap();
        assert_eq!(claim.groth16_key, Groth16VerificationKey::Production);
        assert_ne!(claim.work_only_output.total_work, [0; 16]);
        assert!(claim.work_only_output.total_work > OPERATOR_WORK_BELOW_WATCHTOWER);

        let mut operator_hcp = watchtower_hcp;
        operator_hcp.chain_state.total_work[16..].copy_from_slice(&OPERATOR_WORK_BELOW_WATCHTOWER);
        let run = |claim: WatchtowerKickoffClaimProof| {
            let input = signed_claim_input(
                claim,
                &operator_hcp,
                OperatorKickoffChallengeEvidence::WatchtowerClaimHeightAboveOperatorTip,
            );
            async move { execute_operator_guest(&input).await }
        };

        let insufficient_work = format!("{:?}", OperatorChallengeError::TotalWorkNotGreater);
        let error = run(claim.clone())
            .await
            .expect_err("a verifying watchtower Groth16 must fail the operator work comparison");
        assert!(
            error.contains(&insufficient_work),
            "expected `{insufficient_work}` in guest error, got `{error}`"
        );

        let mut tampered = claim;
        tampered.compressed_g16_proof[0] ^= 1;
        let output = run(tampered)
            .await
            .expect("a tampered Groth16 must be ignored so the operator's lower work still wins");
        assert_eq!(output.operator_tweaked_xonly_pk, OPERATOR_TWEAKED_PK);
        assert_eq!(output.genesis_state_hash, operator_hcp.genesis_state_hash);
    }

    #[tokio::test]
    async fn mock_lcp_reaches_payout_check_inside_operator_elf() {
        let hcp = synthetic_regtest_hcp();
        let lcp = LightClientCircuitOutput {
            l2_state_root: [0; 32],
            lcp_state_root: [0; 32],
            light_client_proof_method_id: REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion,
            latest_da_state: LatestDaState::default(),
            last_l2_height: 0,
            last_sequencer_commitment_index: 0,
        };
        let lcp_receipt = Receipt::mock(
            REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion,
            borsh::to_vec(&lcp).unwrap(),
        );
        let lcp = verify_light_client(lcp_receipt, Network::Regtest)
            .await
            .unwrap();
        assert!(lcp.assumption().is_none(), "mock receipts have no proof");
        let input = input_reaching_lcp_verification(lcp.guest_proof(), &hcp);

        let payout_error = format!(
            "{:?}",
            OperatorPayoutEvidenceVerificationError::PayoutBlockNotInHcpMmr
        );
        let error = super::verify_operator_kickoff_challenge_input(
            Network::Regtest,
            &input,
            &hcp,
            Some(&lcp.output),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(&payout_error),
            "host check did not reach the payout check: {error}"
        );
        let error = execute_operator_guest(&input).await.unwrap_err();
        assert!(
            error.contains(&payout_error),
            "operator ELF did not advance past LCP verification: {error}"
        );
    }

    /// An input whose watchtower claim verifies under the development key, so the guest
    /// checks the valid-payout evidence with `lcp`.
    fn input_reaching_lcp_verification(
        lcp: RecursiveProof,
        hcp: &BlockHeaderCircuitOutput,
    ) -> OperatorKickoffChallengeCircuitInput {
        let parent_tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: p2tr_script_pubkey(OPERATOR_TWEAKED_PK),
            }],
        };
        let mut op_return_data = Vec::with_capacity(64);
        op_return_data.extend(MOVE_TXID);
        op_return_data.extend(PAYOUT_OPERATOR_PK);
        let kickoff_tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: parent_tx.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                empty_output(),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(op_return_data).unwrap(),
                    ),
                },
                empty_output(),
            ],
        };

        let work_only_output = WorkOnlyCircuitOutput {
            total_work: [0; 16],
        };
        let journal = borsh::to_vec(&WorkOnlyCircuitJournal {
            output: work_only_output.clone(),
            genesis_state_hash: hcp.genesis_state_hash,
        })
        .unwrap();
        let watchtower_claim_proof = WatchtowerKickoffClaimProof {
            compressed_g16_proof: dev_groth16::prove(
                &REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY.groth16,
                &journal,
            )
            .unwrap()
            .to_compressed()
            .unwrap(),
            groth16_key: Groth16VerificationKey::DevForTesting,
            work_only_output,
            winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
                kickoff_tx_id: kickoff_tx.compute_txid().to_byte_array(),
                block_height: 1,
            },
        };

        signed_claim_input(
            watchtower_claim_proof,
            hcp,
            OperatorKickoffChallengeEvidence::KickoffTxExistsWithValidPayout {
                kickoff_tx: CircuitTransaction(kickoff_tx),
                kickoff_parent_tx: CircuitTransaction(parent_tx),
                payout_proof: invalid_payout_proof(lcp),
            },
        )
    }

    fn synthetic_regtest_hcp() -> BlockHeaderCircuitOutput {
        let mut block_hashes_mmr = MMRGuest::new();
        block_hashes_mmr.append([0x44; 32]);
        let mut chain_state = ChainState::new();
        chain_state.total_work[31] = 1;
        chain_state.block_hashes_mmr = block_hashes_mmr;
        BlockHeaderCircuitOutput {
            method_id: guests::header_chain(Network::Regtest)
                .unwrap()
                .key
                .recursion,
            genesis_state_hash: [0x55; 32],
            chain_state,
        }
    }

    fn invalid_payout_proof(lcp: RecursiveProof) -> OperatorPayoutProof {
        let payout_tx = CircuitTransaction(Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        });
        OperatorPayoutProof {
            lcp,
            lcp_mmr_proof: MMRInclusionProof::new(0, 0, vec![]),
            payout_spv: SPV::new(
                payout_tx,
                BlockInclusionProof::new(0, vec![]),
                CircuitBlockHeader {
                    version: 0,
                    prev_block_hash: [0; 32],
                    merkle_root: [0; 32],
                    time: 0,
                    bits: 0,
                    nonce: 0,
                },
                MMRInclusionProof::new(0, 0, vec![]),
            ),
            storage_proof: StorageProof::default(),
            payout_input_index: 0,
        }
    }

    fn p2tr_script_pubkey(tweaked_pk: [u8; 32]) -> ScriptBuf {
        let mut script = Vec::with_capacity(34);
        script.push(0x51);
        script.push(0x20);
        script.extend(tweaked_pk);
        ScriptBuf::from_bytes(script)
    }

    fn empty_output() -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }
    }
}
