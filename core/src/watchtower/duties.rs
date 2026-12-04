use super::Watchtower;
use crate::actor::WinternitzDerivationPath;
use crate::chain::kickoff_check::{classify_kickoff, KickoffVerdict};
use crate::citrea::CitreaClientT;
use crate::config::protocol::{ProtocolParamset, CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN};
use crate::database::DatabaseTransaction;
use crate::garbled_setup::assert_signatures::extract_row_secrets;
use crate::garbled_setup::db::GarbledChallengeTargetRecord;
use crate::garbled_setup::params::garbled_setup_crypto_session_for_watchtower_key;
use crate::garbled_setup::state::GarbledState;
use crate::garbled_setup::AssertPreSignatures;
use crate::protocol::create::{all_slashes, all_unspent_kickoffs, BatchName};
use crate::protocol::ids::{RoundIdx, TransactionType};
use crate::protocol::round_chain::round_chain_layout;
use crate::protocol::tx::post_challenge::PostChallengeInput;
use crate::protocol::{BuildContextView, GarblingSetupBuildContext};
use crate::states::{Duty, DutyHandler, DutyTx};
use crate::tx_signing::{
    apply_schnorr_signatures, create_and_sign_txs, load_garbling_setup_build_context,
    signed_challenge_txs, SavedSchnorrSignature,
};
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Transaction, XOnlyPublicKey};
use bridge_circuit_host::watchtower_kickoff_claim_host::{
    prove_work_only_watchtower_claim, WatchtowerKickoffClaimHostInput,
};
use circuits_lib::common::groth16::Groth16VerificationKey;
use circuits_lib::operator_kickoff_challenge::winternitz::WatchtowerClaimWinternitzPayload;
use clementine_errors::BridgeError;
use eyre::Context;
use tonic::async_trait;
use tx_builder::script::ScriptLeaf;
use tx_builder::witness::WitnessInput;
use tx_builder::witness_material::WitnessMaterialExt;
use tx_sender_types::TxMetadata;

fn challenge_path_err(message: impl std::fmt::Display) -> BridgeError {
    BridgeError::from(eyre::eyre!("{message}"))
}

/// The round `kickoff_tx` spends from, which is the round to freeze against it: slashing that
/// round before `Round(r + 1)` exists is what stops the kickoff's Reimburse. A watchtower that sees
/// the kickoff once it is final under its finality depth freezes it in time, see
/// `docs/timelocks.md`. A kickoff sent before the setup is not caught this way, which is why
/// watchtowers refuse a setup with an operator that has a finalized invalid kickoff.
fn kickoff_round(
    setup_ctx: &GarblingSetupBuildContext,
    kickoff_tx: &Transaction,
) -> Result<RoundIdx, BridgeError> {
    let parent = kickoff_tx
        .input
        .first()
        .map(|input| input.previous_output.txid)
        .ok_or_else(|| challenge_path_err("kickoff has no input"))?;
    round_chain_layout(setup_ctx.operator()?, setup_ctx.params())?
        .rounds
        .iter()
        .find(|round| round.round_collateral.txid == parent || round.extended_round_txid == parent)
        .map(|round| round.round)
        .ok_or_else(|| {
            challenge_path_err(format!(
                "kickoff {} does not spend a round of the operator",
                kickoff_tx.compute_txid()
            ))
        })
}

/// Extracts the proof labels that the Assert witness revealed and evaluates the hidden Argo
/// instances on them. Returns the hidden-instance position and key of an invalid proof, or `None`
/// for a valid one. CPU-bound, so callers run it on the blocking pool.
fn recover_argo_key(
    paramset: &'static ProtocolParamset,
    groth16_key: Groth16VerificationKey,
    setup_pair: &GarbledState,
    presignatures: &AssertPreSignatures,
    assert_witness: &bitcoin::Witness,
) -> Result<Option<(usize, vsss::argo::Secret)>, BridgeError> {
    let (row_values, row_secrets) = extract_row_secrets(presignatures, assert_witness)?;
    let session = garbled_setup_crypto_session_for_watchtower_key(
        setup_pair.identity(),
        paramset,
        groth16_key,
        setup_pair.watchtower_challenge_winternitz_public_key(),
    )?;
    Ok(setup_pair
        .evaluator_data()?
        .recover_key(&session.statement, &row_values, &row_secrets))
}

impl<C> Watchtower<C>
where
    C: CitreaClientT,
{
    /// Starts a malicious-kickoff challenge when its setup exists.
    ///
    /// Records the challenge target and returns the FreezeRound of the kickoff's round, see
    /// [`kickoff_round`], for the caller to queue.
    pub(crate) async fn challenge_kickoff(
        &self,
        dbtx: DatabaseTransaction<'_>,
        operator_xonly_pk: XOnlyPublicKey,
        kickoff_tx: &Transaction,
        height: u32,
        reason: &str,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let bridge_version = self.config.protocol_paramset().bridge_version;
        let Some(record) = self
            .db
            .get_garbled_setup_state_for_challenge(
                Some(&mut *dbtx),
                bridge_version,
                &self.config.security_council,
                operator_xonly_pk,
                self.signer.xonly_pk,
            )
            .await?
        else {
            // Done, not deferred. This watchtower has not established a setup with the operator
            // by now, so it cannot challenge, and it does not have to: a malicious kickoff stays
            // malicious and remains challengeable, and the watchtowers that did finish their setup
            // will challenge it. The bridge's active operator-watchtower requirement means an
            // active operator has such watchtowers.
            tracing::warn!(
                operator_xonly_pk = %operator_xonly_pk,
                kickoff_txid = %kickoff_tx.compute_txid(),
                "Malicious kickoff cannot be challenged because its garbled setup is missing"
            );
            return Ok(Vec::new());
        };
        let source_outpoint = *record.source_outpoint();
        let kickoff_txid = kickoff_tx.compute_txid();

        // A setup challenges one kickoff: `garbled_challenge_targets` holds one row per setup
        // source, and binding a second kickoff to it is rejected. An error below rolls the binding
        // back with the caller's transaction.
        match self
            .db
            .get_garbled_challenge_target(Some(&mut *dbtx), source_outpoint)
            .await?
        {
            Some(existing) if existing.kickoff_tx.compute_txid() != kickoff_txid => {
                tracing::warn!(
                    %kickoff_txid,
                    challenged_kickoff_txid = %existing.kickoff_tx.compute_txid(),
                    operator_xonly_pk = %operator_xonly_pk,
                    reason,
                    "Kickoff is malicious, but this setup already challenges another kickoff; skipping"
                );
                return Ok(Vec::new());
            }
            // The same kickoff: either a retry, or the same transaction seen again at another
            // height. Keep the recorded target and rebuild its FreezeRound.
            Some(_) => {}
            None => {
                self.db
                    .insert_garbled_challenge_target(
                        Some(&mut *dbtx),
                        source_outpoint,
                        kickoff_tx,
                        height,
                    )
                    .await?;
            }
        }

        let setup_ctx = GarblingSetupBuildContext::new(
            self.config.protocol_paramset(),
            record.to_challenge_path_build_data(),
        );
        let freeze_round = kickoff_round(&setup_ctx, kickoff_tx)?;

        tracing::warn!(
            %kickoff_txid,
            operator_xonly_pk = %operator_xonly_pk,
            reason,
            "challenging kickoff"
        );

        self.build_freeze_round(source_outpoint, setup_ctx, freeze_round)
            .await
    }

    /// Builds the FreezeRound of `round`.
    async fn build_freeze_round(
        &self,
        source_outpoint: OutPoint,
        mut setup_ctx: GarblingSetupBuildContext,
        round: RoundIdx,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let tx_type = TransactionType::FreezeRound(round);
        let operator_xonly_pk = setup_ctx.operator_xonly_pk();
        let tx = create_and_sign_txs(
            &self.signer,
            BatchName::Tx(tx_type.clone()),
            self.db.clone(),
            &mut setup_ctx,
        )
        .await?
        .into_iter()
        .find_map(|(signed_type, tx)| (signed_type == tx_type).then_some(tx))
        .ok_or_else(|| challenge_path_err(format!("could not sign {tx_type:?}")))?;

        tracing::warn!(
            source_outpoint = %source_outpoint,
            ?tx_type,
            txid = %tx.compute_txid(),
            "built FreezeRound for malicious kickoff"
        );

        Ok(vec![DutyTx::new(
            TxMetadata::new(tx_type)
                .with_tag("operator", operator_xonly_pk)
                .with_tag("watchtower", self.signer.xonly_pk),
            tx,
        )])
    }

    /// Builds the presigned UnspentKickoff of every connector of `round_idx`, or of its extended
    /// round if `extended_round`. The caller queues them.
    ///
    /// Every alternative spends the same EndRound collateral and therefore conflicts with the
    /// others; confirmation of any one is sufficient to slash the operator. An alternative whose
    /// connector the operator already spent can never confirm, and the tx sender does not send a
    /// transaction whose input is spent on chain.
    async fn build_unspent_kickoffs(
        &self,
        dbtx: DatabaseTransaction<'_>,
        round_idx: RoundIdx,
        operator_xonly_pk: XOnlyPublicKey,
        extended_round: bool,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let bridge_version = self.config.protocol_paramset().bridge_version;
        let Some(record) = self
            .db
            .get_garbled_setup_state_for_challenge(
                Some(&mut *dbtx),
                bridge_version,
                &self.config.security_council,
                operator_xonly_pk,
                self.signer.xonly_pk,
            )
            .await?
        else {
            // Done, not deferred, as in `challenge_kickoff`: with no setup for this pair there
            // are no presigned alternatives to queue, and the watchtowers that did establish one
            // with this operator queue theirs.
            tracing::info!(
                bridge_version,
                operator_xonly_pk = %operator_xonly_pk,
                watchtower_xonly_pk = %self.signer.xonly_pk,
                round = %round_idx,
                "skipping unspent kickoff queueing because generated garbled setup pair is missing"
            );
            return Ok(Vec::new());
        };

        let mut setup_ctx = GarblingSetupBuildContext::new(
            self.config.protocol_paramset(),
            record.to_challenge_path_build_data(),
        );
        let requested: Vec<_> = all_unspent_kickoffs(&setup_ctx, round_idx)
            .into_iter()
            .filter(|tx_type| {
                matches!(tx_type, TransactionType::UnspentKickoff(_, connector)
                    if connector.needs_extended_round() == extended_round)
            })
            .collect();
        let requested_count = requested.len();
        let signed = create_and_sign_txs(
            &self.signer,
            BatchName::Txs(requested),
            self.db.clone(),
            &mut setup_ctx,
        )
        .await?;
        if signed.len() != requested_count {
            return Err(challenge_path_err(format!(
                "signed {} of {requested_count} UnspentKickoff txs for round {round_idx}",
                signed.len()
            )));
        }

        tracing::info!(
            operator_xonly_pk = %operator_xonly_pk,
            round = %round_idx,
            extended_round,
            "built unspent kickoff txs after EndRound"
        );
        Ok(signed
            .into_iter()
            .map(|(tx_type, tx)| {
                DutyTx::new(
                    TxMetadata::new(tx_type).with_tag("operator", operator_xonly_pk),
                    tx,
                )
            })
            .collect())
    }

    /// Evaluates the hidden Argo instances on the proof that Assert revealed. An invalid proof
    /// gives an Argo key, and the watchtower builds Disprove with its preimage. The caller queues
    /// it. A valid proof gives no key, and the operator wins by DisproveTimeout.
    async fn process_garbled_challenge_assert(
        &self,
        source_outpoint: OutPoint,
        assert_witness: bitcoin::Witness,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let presignatures = self
            .db
            .get_garbled_setup_assert_presignatures(None, source_outpoint)
            .await?
            .ok_or_else(|| {
                challenge_path_err(format!(
                    "missing Assert pre-signatures for setup source {source_outpoint}"
                ))
            })?;
        let setup_pair = self
            .db
            .get_garbled_setup_state(None, source_outpoint)
            .await?
            .ok_or_else(|| {
                challenge_path_err(format!("missing garbled setup source {source_outpoint}"))
            })?;
        let challenge_path = setup_pair.to_challenge_path_build_data();

        let paramset = self.config.protocol_paramset();
        let groth16_key = self.config.sp1_backend.groth16_key();
        let recovered = tokio::task::spawn_blocking(move || {
            recover_argo_key(
                paramset,
                groth16_key,
                &setup_pair,
                &presignatures,
                &assert_witness,
            )
        })
        .await
        .wrap_err("Failed to join the Argo key recovery task")??;
        let Some((hidden_idx, key)) = recovered else {
            tracing::info!(
                %source_outpoint,
                "Assert revealed a proof that releases no Argo key; not sending Disprove"
            );
            return Ok(Vec::new());
        };

        let mut setup_ctx = GarblingSetupBuildContext::new(paramset, challenge_path);
        let operator_xonly_pk = setup_ctx.operator_xonly_pk();
        let tx_type = TransactionType::Disprove(hidden_idx);
        let mut disprove_tx = crate::protocol::build_tx(&mut setup_ctx, tx_type.clone())?;
        self.signer
            .sign_preimage(&mut disprove_tx, vsss::argo::disprove_preimage(&key))?;
        let disprove_tx = disprove_tx.ensure_fully_signed()?.into_transaction();
        tracing::info!(
            %source_outpoint,
            hidden_idx,
            txid = %disprove_tx.compute_txid(),
            "built Disprove from the Argo key of an invalid operator proof"
        );

        Ok(vec![DutyTx::new(
            TxMetadata::new(tx_type)
                .with_tag("operator", operator_xonly_pk)
                .with_tag("watchtower", self.signer.xonly_pk),
            disprove_tx,
        )])
    }

    /// Commits the watchtower's claim in a PostChallenge and queues it.
    ///
    /// A proved payload is stored before the PostChallenge is built, and a retry reuses it instead
    /// of proving again, because the payload carries `total_work` and the Groth16 proof, both of
    /// which move with the header chain proof tip. A failure after the proof then does not pay
    /// for another proof, and every attempt signs the same message with the one-time Winternitz key.
    async fn send_garbled_challenge_post_challenge(
        &self,
        source_outpoint: OutPoint,
        min_hcp_height: u32,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let target = self
            .db
            .get_garbled_challenge_target(None, source_outpoint)
            .await?
            .ok_or_else(|| {
                challenge_path_err(format!(
                    "missing garbled challenge target for setup source {}",
                    source_outpoint
                ))
            })?;

        let payload = match target.post_challenge_payload.clone() {
            Some(payload) => {
                tracing::info!(%source_outpoint, "Reusing the stored PostChallenge payload");
                payload
            }
            None => {
                let payload = self
                    .prove_post_challenge_payload(&target, min_hcp_height)
                    .await?;
                self.db
                    .set_garbled_challenge_post_challenge_payload(None, source_outpoint, &payload)
                    .await?;
                payload
            }
        };

        self.build_post_challenge(source_outpoint, payload).await
    }

    /// Proves the watchtower claim and returns the payload to commit.
    ///
    /// Holds no database transaction across the proof. Waits until the header chain prover has
    /// ingested at least `min_hcp_height` (the `FreezeRound` height plus `POST_CHALLENGE_DELAY`),
    /// so `PostChallenge` never commits to a lagging HCP tip that weakens the C3 work race.
    async fn prove_post_challenge_payload(
        &self,
        target: &GarbledChallengeTargetRecord,
        min_hcp_height: u32,
    ) -> Result<Vec<u8>, BridgeError> {
        let required_height = min_hcp_height.max(target.kickoff_block_height);
        let (tip_hash, tip_height) = self.header_chain_prover.finalized_tip().await?;
        if tip_height < u64::from(required_height) {
            return Err(challenge_path_err(format!(
                "watchtower HCP tip height {tip_height} is below required height {required_height} (deadline {min_hcp_height}, kickoff {}); waiting for header chain prover to catch up",
                target.kickoff_block_height
            )));
        }
        let (hcp, hcp_receipt) = self
            .header_chain_prover
            .hcp_output_and_receipt(tip_hash)
            .await?;
        if hcp.genesis_state_hash != self.config.protocol_paramset().genesis_chain_state_hash {
            return Err(challenge_path_err(
                "watchtower HCP genesis state hash does not match protocol paramset",
            ));
        }
        let kickoff_relative_height = target
            .kickoff_block_height
            .checked_sub(self.config.protocol_paramset().genesis_height)
            .ok_or_else(|| {
                challenge_path_err(format!(
                    "kickoff block height {} is below genesis height {}",
                    target.kickoff_block_height,
                    self.config.protocol_paramset().genesis_height
                ))
            })?;
        let network = self.config.protocol_paramset().network;
        let input = WatchtowerKickoffClaimHostInput {
            kickoff_tx_id: target.kickoff_tx.compute_txid().to_byte_array(),
            kickoff_relative_block_height: kickoff_relative_height,
            hcp: hcp_receipt,
        };
        let proof = prove_work_only_watchtower_claim(network, self.config.sp1_backend, input)
            .await
            .wrap_err("watchtower proof failed")?;
        #[cfg(test)]
        let mut proof = proof;
        #[cfg(test)]
        self.config
            .test_params
            .maybe_override_watchtower_kickoff_claim_proof_for_testing(
                &self.rpc,
                &mut proof,
                &target.kickoff_tx,
                target.kickoff_block_height,
                self.config.protocol_paramset().genesis_height,
            )
            .await
            .map_err(challenge_path_err)?;
        let payload =
            WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(&proof).to_bytes();
        if payload.len() != CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN as usize {
            return Err(challenge_path_err(format!(
                "watchtower proof payload length {} does not match protocol Winternitz length {}",
                payload.len(),
                CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN
            )));
        }

        Ok(payload)
    }

    /// Commits the stored `payload` in a PostChallenge and returns it for the caller to queue.
    async fn build_post_challenge(
        &self,
        source_outpoint: OutPoint,
        payload: Vec<u8>,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;
        let shares = self
            .db
            .get_garbled_setup_challenge_path_signatures(Some(&mut dbtx), source_outpoint)
            .await?;
        let mut setup_ctx = load_garbling_setup_build_context(
            &self.db,
            Some(&mut dbtx),
            source_outpoint,
            self.config.protocol_paramset(),
        )
        .await?;
        let operator_xonly_pk = setup_ctx.operator_xonly_pk();
        let signatures = shares
            .into_iter()
            .map(|share| SavedSchnorrSignature::from_setup_share(share, operator_xonly_pk))
            .collect::<Vec<_>>();
        let source_outpoint = setup_ctx.challenge_path().source_utxo.outpoint;
        let mut post_challenge_tx =
            crate::protocol::build_tx(&mut setup_ctx, TransactionType::PostChallenge)?;
        apply_schnorr_signatures(&self.signer, &mut post_challenge_tx, &signatures, None)?;
        let input = PostChallengeInput::ChallengeConnector;
        let script = post_challenge_tx
            .named_leaf_script_for_input(input)?
            .ok_or_else(|| challenge_path_err("PostChallenge Winternitz leaf is missing"))?;
        let ScriptLeaf::WinternitzCommit(script) = script else {
            return Err(challenge_path_err(
                "PostChallenge challenge connector does not use a Winternitz leaf",
            ));
        };
        let path = WinternitzDerivationPath::for_challenge_path_source(source_outpoint);
        let winternitz_input = self.signer.build_winternitz_commit_input(
            script,
            post_challenge_tx.tap_sighash_for_input(input)?,
            post_challenge_tx.sighash_type_for_input(input)?,
            &[(payload.clone(), path)],
        )?;
        post_challenge_tx.fill_witness_entry(
            input.witness_input(WitnessInput::WinternitzCommit(winternitz_input)),
        )?;
        let post_challenge_tx = post_challenge_tx.ensure_fully_signed()?.into_transaction();
        tracing::info!(
            source_outpoint = %source_outpoint,
            txid = %post_challenge_tx.compute_txid(),
            "built PostChallenge from watchtower proof payload"
        );
        dbtx.commit().await?;

        Ok(vec![DutyTx::new(
            TxMetadata::new(TransactionType::PostChallenge)
                .with_tag("operator", operator_xonly_pk)
                .with_tag("watchtower", self.signer.xonly_pk),
            post_challenge_tx,
        )])
    }
}

#[async_trait]
impl<C> DutyHandler for Watchtower<C>
where
    C: CitreaClientT,
{
    async fn handle_duty(&self, duty: Duty) -> Result<Vec<DutyTx>, BridgeError> {
        let watchtower_xonly_pk = &self.signer.xonly_pk;
        match duty {
            Duty::QueueUnspentKickoffs {
                round_idx,
                operator_xonly_pk,
                extended_round,
            } => {
                tracing::info!(
                    "Watchtower {:?} called queue unspent kickoffs with round_idx: {:?}, operator_xonly_pk: {}, extended_round: {}",
                    watchtower_xonly_pk,
                    round_idx,
                    operator_xonly_pk,
                    extended_round,
                );
                let mut dbtx = self.db.begin_transaction().await?;
                let txs = self
                    .build_unspent_kickoffs(&mut dbtx, round_idx, operator_xonly_pk, extended_round)
                    .await?;
                dbtx.commit().await?;
                Ok(txs)
            }
            Duty::QueueKickoffCheck {
                operator_xonly_pk,
                kickoff_tx,
                block_height,
            } => {
                let kickoff_txid = kickoff_tx.compute_txid();
                match classify_kickoff(
                    &self.rpc,
                    &self.citrea_client,
                    &self.config,
                    operator_xonly_pk,
                    &kickoff_tx,
                    block_height,
                )
                .await?
                {
                    KickoffVerdict::Valid => {
                        tracing::info!(%kickoff_txid, "Kickoff has valid payout evidence");
                        Ok(Vec::new())
                    }
                    KickoffVerdict::Invalid(reason) => {
                        tracing::info!(%kickoff_txid, reason, "Ignored invalid kickoff");
                        Ok(Vec::new())
                    }
                    // A light client short of the pre-kickoff height will retry.
                    KickoffVerdict::LightClientBehind(reason) => Err(challenge_path_err(reason)),
                    KickoffVerdict::Malicious(reason) => {
                        let mut dbtx = self.db.begin_transaction().await?;
                        let txs = self
                            .challenge_kickoff(
                                &mut dbtx,
                                operator_xonly_pk,
                                &kickoff_tx,
                                block_height,
                                &reason,
                            )
                            .await?;
                        dbtx.commit().await?;
                        Ok(txs)
                    }
                }
            }
            Duty::QueueBurnUnusedKickoffs { .. }
            | Duty::QueueExtendedRound { .. }
            | Duty::QueueEndRound { .. }
            | Duty::QueueReadyToReimburse { .. }
            | Duty::QueueRound { .. }
            | Duty::StartKickoff { .. } => {
                // Watchtowers do nothing with operator queueing duties.
                Ok(Vec::new())
            }
            Duty::QueueGarbledChallengePathTxs { source_outpoint } => {
                signed_challenge_txs(
                    &self.signer,
                    &self.db,
                    self.config.protocol_paramset(),
                    source_outpoint,
                    BatchName::Tx(TransactionType::AssertTimeout),
                )
                .await
            }
            Duty::QueueGarbledFreezeTxs {
                source_outpoint,
                round_idx,
            } => {
                signed_challenge_txs(
                    &self.signer,
                    &self.db,
                    self.config.protocol_paramset(),
                    source_outpoint,
                    BatchName::Txs(all_slashes(round_idx).collect()),
                )
                .await
            }
            Duty::GarbledChallengeSendPostChallenge {
                source_outpoint,
                min_hcp_height,
            } => {
                self.send_garbled_challenge_post_challenge(source_outpoint, min_hcp_height)
                    .await
            }
            Duty::GarbledChallengeSendAssert { .. } => Ok(Vec::new()),
            Duty::GarbledChallengeProcessAssert {
                source_outpoint,
                assert_witness,
            } => {
                self.process_garbled_challenge_assert(source_outpoint, assert_witness)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::op_return_txout;
    use crate::protocol::tx::kickoff::kickoff_move_txid_and_payout_op_return_data;
    use bitcoin::absolute::LockTime;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::{Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

    fn tx_with_shape(input_count: usize, output_count: usize, payload: &[u8]) -> Transaction {
        let inputs = (0..input_count)
            .map(|idx| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([idx as u8; 32]),
                    vout: idx as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect();
        let op_return = op_return_txout(PushBytesBuf::try_from(payload.to_vec()).unwrap());
        let mut outputs = vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        }];
        outputs.push(op_return);
        outputs.extend((2..output_count).map(|_| TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        }));

        Transaction {
            version: crate::constants::V3,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: outputs,
        }
    }

    #[test]
    fn kickoff_maliciousness_parser_accepts_expected_shape() {
        let move_txid = Txid::from_byte_array([3; 32]);
        let payout_op_return_data = vec![4; 32];
        let mut payload = move_txid.as_byte_array().to_vec();
        payload.extend(&payout_op_return_data);
        let tx = tx_with_shape(1, 3, &payload);

        assert_eq!(
            kickoff_move_txid_and_payout_op_return_data(&tx),
            Some((move_txid, payout_op_return_data))
        );
    }

    #[test]
    fn kickoff_maliciousness_parser_accepts_only_expected_shape() {
        let move_txid = Txid::from_byte_array([3; 32]);
        let payout_op_return_data = vec![4; 32];
        let mut payload = move_txid.as_byte_array().to_vec();
        payload.extend(&payout_op_return_data);

        let parsed = kickoff_move_txid_and_payout_op_return_data(&tx_with_shape(1, 3, &payload));
        assert_eq!(parsed, Some((move_txid, payout_op_return_data)));

        for tx in [
            tx_with_shape(2, 3, &payload),
            tx_with_shape(1, 2, &payload),
            tx_with_shape(1, 4, &payload),
            tx_with_shape(1, 3, &[1; 31]),
            tx_with_shape(1, 3, &[1; 63]),
            tx_with_shape(1, 3, &[1; 65]),
        ] {
            assert!(kickoff_move_txid_and_payout_op_return_data(&tx).is_none());
        }
    }

    #[tokio::test]
    async fn post_challenge_waits_for_hcp_to_reach_deadline_height() {
        use crate::garbled_setup::protocol::GarbledSetupParticipantRole;
        use crate::garbled_setup::test_helpers::{actor, source_bound_setup, test_setup_entropy};
        use crate::test::common::{
            citrea::MockCitreaClient, create_regtest_rpc, create_test_config_with_thread_name,
        };
        use bitcoincore_rpc::RpcApi as _;

        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        config.actor =
            crate::config::ActorSettings::Watchtower(crate::config::WatchtowerConfig::default());
        let watchtower = Watchtower::<MockCitreaClient>::new(config.clone())
            .await
            .unwrap();
        let operator = actor(41);
        let setup = source_bound_setup(&operator, &watchtower.signer);
        watchtower
            .db
            .upsert_garbled_setup_state_intro(
                None,
                &setup.identity,
                &setup.source_utxo(config.protocol_paramset()),
                GarbledSetupParticipantRole::Watchtower.as_str(),
                &test_setup_entropy(),
            )
            .await
            .unwrap();

        // Store headers up to height 1 so HCP tip is >= kickoff_block_height (1), but well below
        // the PostChallenge deadline height.
        let hash_1 = rpc.get_block_hash(1).await.unwrap();
        let header_1 = rpc.get_block_header(&hash_1).await.unwrap();
        watchtower
            .header_chain_prover
            .save_unproven_header(None, header_1, 1)
            .await
            .unwrap();

        let dummy_kickoff = tx_with_shape(1, 3, &[7u8; 64]);
        watchtower
            .db
            .insert_garbled_challenge_target(None, setup.source_outpoint, &dummy_kickoff, 1)
            .await
            .unwrap();

        let err = watchtower
            .send_garbled_challenge_post_challenge(setup.source_outpoint, 50)
            .await
            .expect_err("PostChallenge must wait until HCP reaches the deadline height");
        assert!(
            err.to_string().contains("is below required height 50"),
            "{err}"
        );
        let target = watchtower
            .db
            .get_garbled_challenge_target(None, setup.source_outpoint)
            .await
            .unwrap()
            .unwrap();
        assert!(
            target.post_challenge_payload.is_none(),
            "no PostChallenge payload may be persisted while HCP lags"
        );

        // A proved payload is stored even if the PostChallenge cannot be built, here because the
        // setup has no challenge path signatures, so a retry does not prove again.
        for height in 2..=50 {
            let hash = rpc.get_block_hash(height).await.unwrap();
            let header = rpc.get_block_header(&hash).await.unwrap();
            watchtower
                .header_chain_prover
                .save_unproven_header(None, header, u32::try_from(height).unwrap())
                .await
                .unwrap();
        }
        watchtower
            .send_garbled_challenge_post_challenge(setup.source_outpoint, 50)
            .await
            .expect_err("the setup has no challenge path signatures");
        let target = watchtower
            .db
            .get_garbled_challenge_target(None, setup.source_outpoint)
            .await
            .unwrap()
            .unwrap();
        assert!(target.post_challenge_payload.is_some());
    }
}
