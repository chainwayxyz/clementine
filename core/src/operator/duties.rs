use super::Operator;
use crate::actor::{calc_tweaked_xonly_pk, WinternitzDerivationPath};
use crate::chain::payout_discovery::find_finalized_spend;
use crate::citrea::CitreaClientT;
use crate::garbled_setup::assert_signatures::{build_assert_tx, complete_assert_witness};
use crate::garbled_setup::db::GarbledChallengeOperatorProofRecord;
use crate::garbled_setup::live_challenge::{
    cross_checked_finalized_height, operator_has_live_round_freeze,
};
use crate::header_chain::HeaderChainProver;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::kickoff::kickoff_move_txid_and_payout_op_return_data;
use crate::protocol::winternitz::{
    extract_winternitz_commits, extract_winternitz_commits_with_sigs,
};
use crate::protocol::BatchName;
use crate::states::{Duty, DutyHandler, DutyTx};
use crate::tx_signing::signed_challenge_txs;
use crate::utils::TxMetadata;
use bitcoin::hashes::Hash;
use bitcoin::OutPoint;
use bitcoincore_rpc::RpcApi;
use bridge_circuit_host::operator_kickoff_challenge_host::{
    prove_operator_kickoff_challenge, OperatorKickoffChallengeHostEvidence,
    OperatorKickoffChallengeHostInput, OperatorPayoutProofSource,
};
use circuits_lib::{
    common::{
        groth16::{
            verify_groth16_with_public_inputs, verify_sp1_groth16, CircuitGroth16Proof,
            Groth16VerificationKey,
        },
        kickoff::{verify_kickoff, KickoffVerificationError},
        merkle_tree::BitcoinMerkleTree,
        receipt::Receipt,
        spv::SPV,
        transaction::CircuitTransaction,
    },
    header_chain::{BlockHeaderCircuitOutput, CircuitBlockHeader},
    operator_kickoff_challenge::{
        self,
        structs::{
            CircuitWinternitzPublicKey, KickoffBlockNonInclusionWitness,
            OperatorKickoffChallengeCircuitOutput, WatchtowerClaimWinternitzSignature,
            WatchtowerKickoffClaimProof, WatchtowerKickoffClaimWinternitzClaim,
        },
        winternitz::WatchtowerClaimWinternitzPayload,
    },
    watchtower_kickoff_claim::structs::WorkOnlyCircuitJournal,
};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;

fn challenge_path_err(message: impl std::fmt::Display) -> BridgeError {
    BridgeError::from(eyre::eyre!("{message}"))
}

fn extract_watchtower_post_challenge_commit(
    witness: bitcoin::Witness,
    source_outpoint: OutPoint,
    paramset: &'static crate::config::protocol::ProtocolParamset,
) -> Result<Vec<u8>, BridgeError> {
    let path = WinternitzDerivationPath::for_challenge_path_source(source_outpoint);
    let mut commits = extract_winternitz_commits(witness, &[path], paramset)?;
    if commits.len() != 1 {
        return Err(challenge_path_err(format!(
            "expected one PostChallenge Winternitz commit, got {}",
            commits.len()
        )));
    }
    Ok(commits.remove(0))
}

/// The Winternitz payload does not carry the Groth16 key, so the claim proof gets `groth16_key`.
fn extract_watchtower_post_challenge_proof_signatures(
    witness: bitcoin::Witness,
    source_outpoint: OutPoint,
    paramset: &'static crate::config::protocol::ProtocolParamset,
    groth16_key: Groth16VerificationKey,
) -> Result<
    (
        WatchtowerKickoffClaimProof,
        WatchtowerClaimWinternitzSignature,
    ),
    BridgeError,
> {
    let payload =
        extract_watchtower_post_challenge_commit(witness.clone(), source_outpoint, paramset)?;
    let proof = WatchtowerClaimWinternitzPayload::from_bytes(&payload)
        .map_err(challenge_path_err)?
        .into_watchtower_claim_proof(groth16_key);

    let path = WinternitzDerivationPath::for_challenge_path_source(source_outpoint);
    let mut stacks = extract_winternitz_commits_with_sigs(witness, &[path], paramset)
        .map_err(challenge_path_err)?;
    if stacks.len() != 1 {
        return Err(challenge_path_err(format!(
            "expected one PostChallenge Winternitz signature stack, got {}",
            stacks.len()
        )));
    }
    let params = path.get_params(paramset);
    let message_digits =
        (params.message_byte_len() * 8).div_ceil(paramset.winternitz_log_d) as usize;
    let checksum_digits = params.total_digit_len() as usize - message_digits;
    let stack_items = stacks.remove(0);
    let expected_pairs = message_digits + checksum_digits;
    let expected_stack_items = expected_pairs * 2;
    if stack_items.len() != expected_stack_items {
        return Err(challenge_path_err(format!(
            "Winternitz stack item count {} does not match expected {}",
            stack_items.len(),
            expected_stack_items
        )));
    }
    let (pairs, _) = stack_items.as_chunks::<2>();
    let mut message_sigs = pairs[..message_digits]
        .iter()
        .map(|[signature, _]| signature_digit(signature.as_slice()))
        .collect::<Result<Vec<_>, BridgeError>>()?;
    let checksum_sigs = pairs[message_digits..]
        .iter()
        .map(|[signature, _]| signature_digit(signature.as_slice()))
        .collect::<Result<Vec<_>, BridgeError>>()?;
    message_sigs.extend(checksum_sigs);

    Ok((
        proof,
        WatchtowerClaimWinternitzSignature {
            digit_signatures: message_sigs,
        },
    ))
}

fn signature_digit(bytes: &[u8]) -> Result<[u8; 20], BridgeError> {
    bytes.try_into().map_err(|_| {
        challenge_path_err(format!(
            "Winternitz signature digit has length {}, expected 20",
            bytes.len()
        ))
    })
}

fn verify_watchtower_claim_groth16_proof(
    network: bitcoin::Network,
    proof: &WatchtowerKickoffClaimProof,
    genesis_state_hash: [u8; 32],
) -> Result<bool, BridgeError> {
    let program = operator_kickoff_challenge::watchtower_kickoff_claim_program_key(network)
        .ok_or_else(|| challenge_path_err(format!("unsupported Bitcoin network: {network:?}")))?;
    let journal = borsh::to_vec(&WorkOnlyCircuitJournal {
        output: proof.work_only_output.clone(),
        genesis_state_hash,
    })
    .wrap_err("failed to serialize watchtower claim journal")
    .map_err(BridgeError::from)?;

    Ok(verify_sp1_groth16(
        &proof.compressed_g16_proof,
        &program.groth16,
        &journal,
        proof.groth16_key,
    ))
}

async fn kickoff_missing_evidence(
    header_chain_prover: &HeaderChainProver,
    rpc: &ExtendedBitcoinRpc,
    hcp: &BlockHeaderCircuitOutput,
    claimed_absolute_height: u32,
    kickoff_txid: [u8; 32],
) -> Result<OperatorKickoffChallengeHostEvidence, BridgeError> {
    let claimed_block = rpc
        .get_block_by_height(u64::from(claimed_absolute_height))
        .await
        .map_err(|err| challenge_path_err(format!("failed to fetch claimed block: {err}")))?;
    let claimed_block_txs = claimed_block
        .txdata
        .iter()
        .cloned()
        .map(CircuitTransaction::from)
        .collect::<Vec<_>>();
    if claimed_block
        .txdata
        .iter()
        .any(|tx| tx.compute_txid().to_byte_array() == kickoff_txid)
    {
        return Err(challenge_path_err(
            "claimed block contains kickoff tx; non-inclusion evidence is unavailable",
        ));
    }

    let mmr_inclusion_proof = header_chain_prover
        .generate_mmr_inclusion_proof(None, hcp, claimed_absolute_height)
        .await
        .map_err(challenge_path_err)?;

    Ok(
        OperatorKickoffChallengeHostEvidence::KickoffTxMissingFromClaimedBlock(
            KickoffBlockNonInclusionWitness {
                claimed_block_header: CircuitBlockHeader::from(claimed_block.header),
                claimed_block_txs,
                mmr_inclusion_proof,
            },
        ),
    )
}

async fn valid_payout_evidence<C>(
    operator: &Operator<C>,
    hcp: &BlockHeaderCircuitOutput,
    kickoff_block_height: u32,
    kickoff_tx: bitcoin::Transaction,
    kickoff_parent_tx: bitcoin::Transaction,
) -> Result<OperatorKickoffChallengeHostEvidence, BridgeError>
where
    C: CitreaClientT,
{
    let kickoff_txid = kickoff_tx.compute_txid();

    let (move_txid, _) =
        kickoff_move_txid_and_payout_op_return_data(&kickoff_tx).ok_or_else(|| {
            challenge_path_err(format!(
                "claimed kickoff tx {kickoff_txid} does not contain a valid kickoff OP_RETURN"
            ))
        })?;

    let pre_kickoff_height = kickoff_block_height.saturating_sub(1);
    let move_evidence = operator
        .db
        .get_operator_kickoff_move_evidence(None, move_txid)
        .await?
        .ok_or_else(|| {
            challenge_path_err(format!(
                "no pre-acquired payout mapping found for kickoff move {move_txid}"
            ))
        })?;
    let deposit_index = move_evidence.deposit_index;

    let retained_withdrawal = operator
        .db
        .get_retained_operator_withdrawal(None, deposit_index)
        .await?
        .ok_or_else(|| {
            challenge_path_err(format!(
                "no detected payout found for deposit index {deposit_index}"
            ))
        })?;
    let payout = find_finalized_spend(
        &operator.rpc,
        retained_withdrawal.outpoint,
        pre_kickoff_height,
    )
    .await?
    .ok_or_else(|| {
        challenge_path_err(format!(
            "no payout for deposit index {deposit_index} exists by kickoff height {kickoff_block_height}"
        ))
    })?;
    let expected_op_return_data = operator.signer.xonly_pk.serialize();
    if payout.op_return_data.as_deref() != Some(expected_op_return_data.as_slice()) {
        return Err(challenge_path_err(format!(
            "payout OP_RETURN mismatch for deposit index {deposit_index}: expected {:?}, got {:?}",
            expected_op_return_data, payout.op_return_data
        )));
    }

    let payout_block_height = payout.block_height;
    let payout_block = operator
        .rpc
        .get_block_by_height(payout_block_height.into())
        .await
        .map_err(|error| challenge_path_err(format!("failed to fetch payout block: {error}")))?;
    let payout_tx_index = payout_block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == payout.txid)
        .ok_or_else(|| {
            challenge_path_err(format!(
                "payout tx {} is not in block {}",
                payout.txid, payout_block_height
            ))
        })?;
    let payout_tx = payout_block.txdata[payout_tx_index].clone();

    let lcp = move_evidence.lcp_receipt;
    let storage_proof = move_evidence.storage_proof;
    if storage_proof.index != deposit_index {
        return Err(challenge_path_err(format!(
            "retained LCP storage proof index is {}, expected {deposit_index}",
            storage_proof.index
        )));
    }
    let payout_input_index = payout_tx
        .input
        .iter()
        .position(|input| input.previous_output == retained_withdrawal.outpoint)
        .ok_or_else(|| {
            challenge_path_err("payout tx does not spend the proved withdrawal outpoint")
        })?;

    let payout_block_txs = payout_block
        .txdata
        .iter()
        .cloned()
        .map(CircuitTransaction::from)
        .collect::<Vec<_>>();
    let block_inclusion_proof = BitcoinMerkleTree::new_mid_state(&payout_block_txs).generate_proof(
        u32::try_from(payout_tx_index).wrap_err("failed to convert payout tx index to u32")?,
    );
    let mmr_inclusion_proof = operator
        .header_chain_prover
        .generate_mmr_inclusion_proof(None, hcp, payout_block_height)
        .await
        .map_err(challenge_path_err)?;

    let lcp_mmr_proof = operator
        .header_chain_prover
        .generate_mmr_inclusion_proof(None, hcp, move_evidence.l1_height)
        .await
        .map_err(challenge_path_err)?;

    let payout_proof = OperatorPayoutProofSource {
        lcp,
        lcp_mmr_proof,
        payout_spv: SPV::new(
            CircuitTransaction::from(payout_tx),
            block_inclusion_proof,
            CircuitBlockHeader::from(payout_block.header),
            mmr_inclusion_proof,
        ),
        storage_proof,
        payout_input_index: u32::try_from(payout_input_index)
            .wrap_err("failed to convert payout input index to u32")?,
    };

    Ok(
        OperatorKickoffChallengeHostEvidence::KickoffTxExistsWithValidPayout {
            kickoff_tx: CircuitTransaction::from(kickoff_tx),
            kickoff_parent_tx: CircuitTransaction::from(kickoff_parent_tx),
            payout_proof,
        },
    )
}

async fn parent_tx_for_claimed_tx<C>(
    operator: &Operator<C>,
    claimed_tx: &bitcoin::Transaction,
) -> Result<bitcoin::Transaction, BridgeError>
where
    C: CitreaClientT,
{
    let outpoint = claimed_tx
        .input
        .first()
        .ok_or_else(|| challenge_path_err("claimed kickoff tx has no inputs"))?
        .previous_output;

    // if coinbase tx, use a dummy tx, this is fine because circuit checks that input is coinbase and stops early, oesn't access other fields of the parent tx
    if outpoint.is_null() {
        return Ok(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        });
    }

    operator
        .rpc
        .get_raw_transaction(&outpoint.txid, None)
        .await
        .map_err(|err| {
            challenge_path_err(format!(
                "failed to fetch parent tx {} for claimed kickoff tx: {err}",
                outpoint.txid
            ))
        })
}

#[cfg(test)]
fn disrupt_groth16_proof(
    compressed_proof: &mut [u8; 128],
    source_outpoint: OutPoint,
) -> Result<(), BridgeError> {
    let start = usize::from(source_outpoint.txid.to_byte_array()[0]) % compressed_proof.len();

    for offset in 0..compressed_proof.len() {
        let idx = (start + offset) % compressed_proof.len();
        for bit in 0..8 {
            let mut candidate = *compressed_proof;
            candidate[idx] ^= 1 << bit;
            if CircuitGroth16Proof::from_compressed(&candidate).is_ok() {
                *compressed_proof = candidate;
                tracing::warn!(
                    byte_idx = idx,
                    bit,
                    "Disrupted operator Groth16 proof for test"
                );
                return Ok(());
            }
        }
    }

    Err(challenge_path_err(
        "failed to find a deserializable one-byte operator proof mutation",
    ))
}

impl<C> Operator<C>
where
    C: CitreaClientT,
{
    /// Picks the evidence that the operator's challenge proof answers `watchtower_claim` with.
    async fn select_evidence(
        &self,
        hcp: &BlockHeaderCircuitOutput,
        watchtower_claim: &WatchtowerKickoffClaimWinternitzClaim,
        watchtower_claim_is_valid: bool,
        operator_tweaked_xonly_pk: [u8; 32],
    ) -> Result<OperatorKickoffChallengeHostEvidence, BridgeError> {
        let kickoff_txid = bitcoin::Txid::from_byte_array(watchtower_claim.kickoff_tx_id);
        if !watchtower_claim_is_valid {
            // Evidence is irrelevant when the watchtower Groth16 proof is invalid;
            // the circuit exits before checking the evidence branch.
            tracing::info!(
                %kickoff_txid,
                claimed_block_height = watchtower_claim.block_height,
                "watchtower Groth16 proof verification failed; using height-above-tip evidence placeholder"
            );
            return Ok(OperatorKickoffChallengeHostEvidence::WatchtowerClaimHeightAboveOperatorTip);
        }

        let claimed_relative_height = watchtower_claim.block_height;
        let operator_relative_height = hcp
            .chain_state
            .block_hashes_mmr
            .size
            .checked_sub(1)
            .ok_or_else(|| {
                challenge_path_err("operator HCP MMR must contain at least one block hash")
            })?;
        if claimed_relative_height > operator_relative_height {
            tracing::info!(
                claimed_relative_height,
                operator_relative_height,
                "Watchtower claimed block height is above operator tip; using height-above-tip evidence placeholder"
            );
            return Ok(OperatorKickoffChallengeHostEvidence::WatchtowerClaimHeightAboveOperatorTip);
        }

        let genesis_height = self.config.protocol_paramset().genesis_height;
        let claimed_absolute_height = genesis_height
            .checked_add(claimed_relative_height)
            .ok_or_else(|| {
                challenge_path_err(format!(
                    "watchtower claimed relative block height {} overflows genesis height {}",
                    claimed_relative_height, genesis_height
                ))
            })?;
        let claimed_block = self
            .rpc
            .get_block_by_height(u64::from(claimed_absolute_height))
            .await
            .map_err(|err| {
                challenge_path_err(format!(
                    "failed to fetch claimed block height {}: {err}",
                    claimed_absolute_height
                ))
            })?;
        let Some(kickoff_tx) = claimed_block
            .txdata
            .iter()
            .find(|tx| tx.compute_txid() == kickoff_txid)
        else {
            tracing::info!(
                %kickoff_txid,
                claimed_block_height = claimed_absolute_height,
                "Watchtower claimed block does not contain kickoff tx; generating missing evidence"
            );
            return kickoff_missing_evidence(
                &self.header_chain_prover,
                &self.rpc,
                hcp,
                claimed_absolute_height,
                watchtower_claim.kickoff_tx_id,
            )
            .await;
        };

        let kickoff_parent_tx = parent_tx_for_claimed_tx(self, kickoff_tx).await?;
        let kickoff_is_malformed = match verify_kickoff(
            &CircuitTransaction::from(kickoff_tx.clone()),
            &CircuitTransaction::from(kickoff_parent_tx.clone()),
            operator_tweaked_xonly_pk,
        ) {
            Ok(_) => false,
            Err(
                KickoffVerificationError::Malformed | KickoffVerificationError::ParentKeyMismatch,
            ) => true,
            Err(
                err @ (KickoffVerificationError::ParentTxidMismatch
                | KickoffVerificationError::ParentVoutOutOfBounds),
            ) => {
                return Err(challenge_path_err(format!(
                    "failed to verify claimed kickoff tx rules: {err:?}"
                )));
            }
        };
        if kickoff_is_malformed {
            tracing::info!(
                %kickoff_txid,
                claimed_block_height = claimed_absolute_height,
                "Watchtower claimed block contains malformed kickoff tx; generating malformed evidence"
            );
            return Ok(
                OperatorKickoffChallengeHostEvidence::ClaimedKickoffTxMalformed {
                    kickoff_tx: CircuitTransaction::from(kickoff_tx.clone()),
                    kickoff_parent_tx: CircuitTransaction::from(kickoff_parent_tx),
                },
            );
        }

        tracing::info!(
            %kickoff_txid,
            claimed_block_height = claimed_absolute_height,
            "Watchtower claimed block contains valid kickoff tx; generating valid payout evidence"
        );
        let payout_evidence = valid_payout_evidence(
            self,
            hcp,
            claimed_absolute_height,
            kickoff_tx.clone(),
            kickoff_parent_tx,
        )
        .await;
        #[cfg(test)]
        let payout_evidence = self
            .config
            .test_params
            .resolve_operator_payout_evidence_for_testing(payout_evidence);
        payout_evidence
    }

    /// The operator's header chain proof: the latest stored one if it is good enough, otherwise
    /// one up to its finalized tip. Reusing a stored proof keeps the input of the operator's proof
    /// the same when a duty retry starts after more blocks are finalized.
    ///
    /// A valid watchtower claim needs more work than it commits to, passed as
    /// `claimed_total_work`. Until the finalized tip has more, this errors, so the duty retries
    /// after more blocks are finalized. The tip's work is checked before the expensive proof.
    async fn operator_hcp(
        &self,
        claimed_total_work: Option<[u8; 16]>,
    ) -> Result<(BlockHeaderCircuitOutput, Receipt), BridgeError> {
        let tip = match self
            .header_chain_prover
            .latest_proven_tip_with_work()
            .await?
        {
            Some(proven)
                if claimed_total_work
                    .is_none_or(|claimed| proven.circuit_total_work() > claimed) =>
            {
                proven
            }
            _ => {
                let tip = self.header_chain_prover.finalized_tip_with_work().await?;
                if let Some(claimed_total_work) = claimed_total_work {
                    if tip.circuit_total_work() <= claimed_total_work {
                        return Err(challenge_path_err(format!(
                            "operator finalized tip total work {} at height {} does not exceed watchtower claimed total work {}; waiting for more blocks",
                            hex::encode(tip.circuit_total_work()),
                            tip.height,
                            hex::encode(claimed_total_work),
                        )));
                    }
                }
                tip
            }
        };

        let (hcp, receipt) = self
            .header_chain_prover
            .hcp_output_and_receipt(tip.hash)
            .await?;
        if hcp.genesis_state_hash != self.config.protocol_paramset().genesis_chain_state_hash {
            return Err(challenge_path_err(
                "operator HCP genesis state hash does not match protocol paramset",
            ));
        }
        if hcp.chain_state.total_work != tip.total_work {
            return Err(challenge_path_err(format!(
                "operator HCP total work {} at height {} does not match Bitcoin RPC chainwork {}",
                hex::encode(hcp.chain_state.total_work),
                tip.height,
                hex::encode(tip.total_work),
            )));
        }
        Ok((hcp, receipt))
    }

    /// Finalizes one independently randomized proof per setup source. A retry returns
    /// the persisted winner without proving or drawing fresh randomness. No database
    /// transaction spans proof generation.
    async fn operator_assert_proof(
        &self,
        source_outpoint: OutPoint,
        post_challenge_witness: bitcoin::Witness,
        setup_pair: &crate::garbled_setup::state::GarbledState,
    ) -> Result<([u8; 128], OperatorKickoffChallengeCircuitOutput), BridgeError> {
        if let Some(stored) = self
            .db
            .get_garbled_challenge_operator_proof(None, source_outpoint)
            .await?
        {
            tracing::info!(
                %source_outpoint,
                "Reusing the stored operator assert proof"
            );
            return Ok((stored.compressed_g16_proof, stored.circuit_output));
        }

        let groth16_key = self.config.sp1_backend.groth16_key();
        let (watchtower_claim_proof, watchtower_claim_signature) =
            extract_watchtower_post_challenge_proof_signatures(
                post_challenge_witness,
                source_outpoint,
                self.config.protocol_paramset(),
                groth16_key,
            )?;
        let watchtower_winternitz_pubkey = CircuitWinternitzPublicKey {
            digit_pubkeys: setup_pair
                .watchtower_challenge_winternitz_public_key()
                .clone(),
        };
        #[cfg(test)]
        let (watchtower_claim_proof, watchtower_winternitz_pubkey, watchtower_claim_signature) =
            self.config
                .test_params
                .maybe_override_operator_kickoff_challenge_proof_inputs_for_testing(
                    source_outpoint,
                    self.config.protocol_paramset(),
                    watchtower_claim_proof,
                    watchtower_winternitz_pubkey,
                    watchtower_claim_signature,
                )
                .map_err(challenge_path_err)?;
        let watchtower_claim_is_valid = verify_watchtower_claim_groth16_proof(
            self.config.protocol_paramset().network,
            &watchtower_claim_proof,
            self.config.protocol_paramset().genesis_chain_state_hash,
        )?;
        let (hcp, hcp_receipt) = self
            .operator_hcp(
                watchtower_claim_is_valid
                    .then_some(watchtower_claim_proof.work_only_output.total_work),
            )
            .await?;
        let operator_tweaked_xonly_pk =
            calc_tweaked_xonly_pk(self.signer.xonly_pk, None)?.serialize();
        let evidence = self
            .select_evidence(
                &hcp,
                &watchtower_claim_proof.winternitz_claim,
                watchtower_claim_is_valid,
                operator_tweaked_xonly_pk,
            )
            .await?;
        let network = self.config.protocol_paramset().network;
        let input = OperatorKickoffChallengeHostInput {
            watchtower_claim_proof,
            watchtower_winternitz_pubkey,
            watchtower_claim_signature,
            operator_tweaked_xonly_pk,
            hcp: hcp_receipt,
            evidence,
        };
        let (compressed_proof, output) = '_operator_assert_proof: {
            #[cfg(test)]
            if let Some((compressed_proof, output)) = self
                .config
                .test_params
                .operator_assert_proof_override_for_testing(&input, hcp.genesis_state_hash)
                .map_err(challenge_path_err)?
            {
                tracing::warn!("Using structurally valid dummy operator Groth16 proof for test");
                break '_operator_assert_proof (compressed_proof, output);
            }

            prove_operator_kickoff_challenge(network, self.config.sp1_backend, input)
                .await
                .wrap_err("operator proof failed")?
        };

        let proof_points =
            CircuitGroth16Proof::from_compressed(&compressed_proof).map_err(challenge_path_err)?;
        let proof_inputs = crate::garbled_setup::params::garbled_setup_g16_proof_params(
            self.config.protocol_paramset(),
            groth16_key,
            setup_pair.operator_xonly_pk(),
            setup_pair.watchtower_challenge_winternitz_public_key(),
        )?;
        let was_valid = verify_groth16_with_public_inputs(
            &proof_points,
            &proof_inputs.groth16_verifying_key,
            &proof_inputs.public_inputs,
        );
        if !was_valid {
            #[cfg(test)]
            let allow_mismatch = self
                .config
                .test_params
                .allow_operator_assert_proof_mismatch_for_testing();
            #[cfg(not(test))]
            let allow_mismatch = false;
            if !allow_mismatch {
                return Err(challenge_path_err(
                    "operator assert proof does not verify against fixed public-input key",
                ));
            }
            #[cfg(test)]
            tracing::warn!("Allowing mismatched operator assert Groth16 proof for test");
        }

        let randomized = super::proof_randomizer::rerandomize_operator_proof(
            &proof_inputs.groth16_verifying_key,
            proof_points,
            &mut rand::rngs::OsRng,
        )?;
        if verify_groth16_with_public_inputs(
            &randomized,
            &proof_inputs.groth16_verifying_key,
            &proof_inputs.public_inputs,
        ) != was_valid
        {
            return Err(challenge_path_err("rerandomization changed proof validity"));
        }
        let compressed_proof = randomized.to_compressed().map_err(challenge_path_err)?;
        #[cfg(test)]
        let mut compressed_proof = compressed_proof;
        #[cfg(test)]
        if self.config.test_params.disrupt_proof {
            disrupt_groth16_proof(&mut compressed_proof, source_outpoint)?;
        }
        let stored = self
            .db
            .get_or_insert_final_operator_proof(
                source_outpoint,
                &GarbledChallengeOperatorProofRecord {
                    compressed_g16_proof: compressed_proof,
                    circuit_output: output,
                },
            )
            .await?;
        Ok((stored.compressed_g16_proof, stored.circuit_output))
    }
}

#[tonic::async_trait]
impl<C> DutyHandler for Operator<C>
where
    C: CitreaClientT,
{
    async fn handle_duty(&self, duty: Duty) -> Result<Vec<DutyTx>, BridgeError> {
        match duty {
            Duty::QueueUnspentKickoffs { .. } | Duty::QueueKickoffCheck { .. } => {
                // Watchtower duties.
                Ok(Vec::new())
            }
            // The operator's challenge-path txs all spend a freeze, so they wait for one.
            Duty::QueueGarbledChallengePathTxs { .. }
            | Duty::GarbledChallengeSendPostChallenge { .. } => Ok(Vec::new()),
            Duty::QueueGarbledFreezeTxs {
                source_outpoint,
                round_idx,
            } => {
                signed_challenge_txs(
                    &self.signer,
                    &self.db,
                    self.config.protocol_paramset(),
                    source_outpoint,
                    BatchName::Txs(vec![
                        TransactionType::ChallengeTimeout(round_idx),
                        TransactionType::DisproveTimeout(round_idx),
                    ]),
                )
                .await
            }
            Duty::GarbledChallengeSendAssert {
                source_outpoint,
                post_challenge_witness,
            } => {
                let mut dbtx = self.db.begin_transaction().await?;
                let setup_pair = self
                    .db
                    .get_garbled_setup_state(Some(&mut dbtx), source_outpoint)
                    .await?
                    .ok_or_else(|| {
                        challenge_path_err(format!(
                            "missing garbled setup source {}",
                            source_outpoint
                        ))
                    })?;
                dbtx.commit().await?;

                let (compressed_proof, _output) = self
                    .operator_assert_proof(source_outpoint, post_challenge_witness, &setup_pair)
                    .await?;

                // The row values follow only from the proof, which is reused on retry, so a
                // retry reveals the same labels.
                let proof = CircuitGroth16Proof::from_compressed(&compressed_proof)
                    .map_err(challenge_path_err)?;
                let row_values = vsss::argo::row_values(&vsss::argo::ProofBits::from_proof(
                    &ark_groth16::Proof {
                        a: *proof.a(),
                        b: *proof.b(),
                        c: *proof.c(),
                    },
                ));
                let garbler_secrets = setup_pair.regenerate_operator_garbler_secrets(
                    &self.signer.keypair.secret_key(),
                    self.config.protocol_paramset(),
                )?;
                let mut dbtx = self.db.begin_transaction().await?;
                let presignatures = self
                    .db
                    .get_garbled_setup_assert_presignatures(Some(&mut dbtx), source_outpoint)
                    .await?
                    .ok_or_else(|| {
                        challenge_path_err(format!(
                            "missing Assert pre-signatures for setup source {source_outpoint}"
                        ))
                    })?;
                let mut assert_tx = build_assert_tx(
                    self.config.protocol_paramset(),
                    setup_pair.to_challenge_path_build_data(),
                )?;
                complete_assert_witness(
                    &mut assert_tx,
                    &setup_pair.assert_adaptor_key(),
                    &presignatures,
                    &row_values,
                    &garbler_secrets,
                    &self.signer,
                )?;
                let assert_tx = assert_tx.ensure_fully_signed()?.into_transaction();
                dbtx.commit().await?;
                Ok(vec![DutyTx::new(
                    TxMetadata::new(TransactionType::Assert)
                        .with_tag("operator", self.signer.xonly_pk)
                        .with_tag("watchtower", setup_pair.identity().watchtower_xonly_pk),
                    assert_tx,
                )])
            }
            Duty::GarbledChallengeProcessAssert { .. } => Ok(Vec::new()),
            Duty::QueueBurnUnusedKickoffs {
                round_idx,
                unused_connectors,
            } => {
                tracing::info!(
                    "Operator {:?} called queue burn unused kickoffs with round_idx: {:?}, unused_connectors: {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                    unused_connectors,
                );

                let txs = self
                    .build_burn_unused_kickoff_connectors(round_idx, unused_connectors)
                    .await?;
                tracing::info!(
                    "Operator {:?} built burn-unused-kickoffs for round {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                Ok(txs)
            }
            Duty::QueueExtendedRound { round_idx } => {
                tracing::info!(
                    operator = %self.signer.xonly_pk,
                    round = %round_idx,
                    "Built extended round."
                );
                self.build_round_tx(TransactionType::ExtendedRound(round_idx))
            }
            Duty::QueueEndRound { round_idx } => {
                tracing::info!(
                    "Operator {:?} called queue end round with round_idx: {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                tracing::info!(
                    "Operator {:?} built end-round for round {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                self.build_round_tx(TransactionType::EndRound(round_idx))
            }
            Duty::QueueReadyToReimburse { round_idx } => {
                tracing::info!(
                    "Operator {:?} called queue ready to reimburse with round_idx: {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                // The round machine dispatches when the timelock passes and leaves safety to
                // this handler.
                // Cross-checked against the public chain, not the local tip alone: this guard
                // reads existence from the local node, so a node that lags or is eclipsed would
                // report a live FreezeRound as never created.
                let finalized_height =
                    cross_checked_finalized_height(&self.rpc, &self.config).await?;
                if operator_has_live_round_freeze(
                    &self.db,
                    &self.rpc,
                    self.config.protocol_paramset(),
                    self.signer.xonly_pk,
                    round_idx,
                    finalized_height,
                )
                .await?
                {
                    return Err(challenge_path_err(format!(
                        "ReadyToReimburse for round {round_idx} is unsafe while a freeze of the round is live; retrying"
                    )));
                }

                tracing::info!(
                    "Operator {:?} built ready-to-reimburse for round {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                self.build_round_tx(TransactionType::ReadyToReimburse(round_idx))
            }
            Duty::QueueRound { round_idx } => {
                tracing::info!(
                    "Operator {:?} called queue round with round_idx: {:?}",
                    self.signer.xonly_pk,
                    round_idx,
                );

                self.build_round_tx(TransactionType::Round(round_idx))
            }
            Duty::StartKickoff {
                kickoff_id,
                deposit_data,
            } => {
                tracing::info!(
                    "Operator {:?} called start kickoff with kickoff_id: {}",
                    self.signer.xonly_pk,
                    kickoff_id,
                );

                self.start_kickoff(kickoff_id, *deposit_data).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stored_final_proof_retry_needs_no_witness_or_randomness() {
        use crate::garbled_setup::{
            protocol::GarbledSetupParticipantRole, state::GarbledState, test_helpers,
        };
        use crate::test::common::{
            citrea::MockCitreaClient, create_regtest_rpc, create_test_config_with_thread_name,
        };
        use ark_ec::AffineRepr;
        let mut config = create_test_config_with_thread_name().await;
        let _node = create_regtest_rpc(&mut config).await;
        config.actor =
            crate::config::ActorSettings::Operator(crate::config::OperatorConfig::default());
        let operator = Operator::<MockCitreaClient>::new(config.clone())
            .await
            .unwrap();
        let tower = test_helpers::actor(61);
        let setup = test_helpers::source_bound_setup(&operator.signer, &tower);
        let source_utxo = setup.source_utxo(config.protocol_paramset());
        let entropy = test_helpers::test_setup_entropy();
        operator
            .db
            .upsert_garbled_setup_state_intro(
                None,
                &setup.identity,
                &source_utxo,
                GarbledSetupParticipantRole::Operator.as_str(),
                &entropy,
            )
            .await
            .unwrap();
        let state = GarbledState::from_persisted(
            setup.identity.clone(),
            source_utxo,
            GarbledSetupParticipantRole::Operator,
            entropy,
            test_helpers::watchtower_winternitz_pk(&tower, &setup),
            tower.xonly_pk,
            [2u8; 32],
            vec![[1u8; 20]],
            None,
            None,
        );
        let proof = CircuitGroth16Proof::new(
            ark_bn254::G1Affine::generator(),
            ark_bn254::G2Affine::generator(),
            ark_bn254::G1Affine::generator(),
        );
        let record = GarbledChallengeOperatorProofRecord {
            compressed_g16_proof: proof.to_compressed().unwrap(),
            circuit_output: OperatorKickoffChallengeCircuitOutput {
                watchtower_winternitz_pubkey_commitment: [1; 32],
                operator_tweaked_xonly_pk: [2; 32],
                genesis_state_hash: [3; 32],
            },
        };
        operator
            .db
            .get_or_insert_final_operator_proof(setup.source_outpoint, &record)
            .await
            .unwrap();
        let restarted = Operator::<MockCitreaClient>::new(config).await.unwrap();
        // Empty witnesses cannot prove a new claim. Even concurrent retries must
        // return the exact durable bytes before parsing one or sampling randomness.
        let (a, b) = tokio::join!(
            operator.operator_assert_proof(setup.source_outpoint, bitcoin::Witness::new(), &state),
            restarted.operator_assert_proof(setup.source_outpoint, bitcoin::Witness::new(), &state),
        );
        let a = a.unwrap();
        let b = b.unwrap();
        assert_eq!(a, b);
        assert_eq!(a.0, record.compressed_g16_proof);
        let rows = |bytes: &[u8; 128]| {
            let proof = CircuitGroth16Proof::from_compressed(bytes).unwrap();
            vsss::argo::row_values(&vsss::argo::ProofBits::from_proof(&proof.into()))
        };
        assert_eq!(rows(&a.0), rows(&record.compressed_g16_proof));
    }
    use crate::actor::Actor;
    use crate::config::protocol::REGTEST_PARAMSET;
    use bitcoin::secp256k1::SecretKey;
    use circuits_lib::operator_kickoff_challenge::{
        structs::WatchtowerKickoffClaimWinternitzClaim,
        winternitz::{
            verify_watchtower_claim_winternitz_signature, WatchtowerClaimWinternitzPayload,
        },
    };
    use circuits_lib::watchtower_kickoff_claim::structs::WorkOnlyCircuitOutput;

    #[test]
    fn extracts_post_challenge_winternitz_signature_in_verifier_order() {
        let actor = Actor::new(
            SecretKey::from_slice(&[7u8; 32]).unwrap(),
            bitcoin::Network::Regtest,
        );
        let source_outpoint = OutPoint {
            txid: bitcoin::Txid::from_byte_array([8u8; 32]),
            vout: 0,
        };
        let path = WinternitzDerivationPath::for_challenge_path_source(source_outpoint);
        let proof = WatchtowerKickoffClaimProof {
            compressed_g16_proof: [3u8; 128],
            groth16_key: Groth16VerificationKey::DevForTesting,
            work_only_output: WorkOnlyCircuitOutput {
                total_work: [5u8; 16],
            },
            winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
                kickoff_tx_id: [4u8; 32],
                block_height: 42,
            },
        };
        let payload =
            WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(&proof).to_bytes();

        let secret_key = actor.get_derived_winternitz_sk(path).unwrap();
        let winternitz_witness = winternitz::WINTERNITZ_MESSAGE_VERIFIER.sign(
            &path.get_params(&REGTEST_PARAMSET),
            &secret_key,
            &payload,
        );
        let mut witness = bitcoin::Witness::new();
        witness.push([0u8; 64]);
        for item in winternitz_witness.iter() {
            witness.push(item);
        }

        let (extracted_proof, extracted_signature) =
            extract_watchtower_post_challenge_proof_signatures(
                witness,
                source_outpoint,
                &REGTEST_PARAMSET,
                Groth16VerificationKey::DevForTesting,
            )
            .unwrap();
        let pubkey = CircuitWinternitzPublicKey {
            digit_pubkeys: actor.derive_winternitz_pk(path, &REGTEST_PARAMSET).unwrap(),
        };

        assert_eq!(extracted_proof, proof);
        assert!(verify_watchtower_claim_winternitz_signature(
            &pubkey,
            &extracted_signature,
            &payload
        ));
    }
}
