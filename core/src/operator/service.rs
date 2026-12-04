use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::protocol::GarbledSetupParticipantRole;
use crate::garbled_setup::session::participant::SetupParticipant;
use crate::garbled_setup::session::setup_stream::spawn_participant_setup_stream;
use crate::node::server::{serve_grpc, ServerHandle};
use crate::operator::Operator;
use crate::proto::clementine_operator_server::ClementineOperator;
use crate::proto::{
    self, Empty, SignedTxWithType, SignedTxsWithType, WatchtowerSetupFrame, WithdrawParams,
};
use crate::proto::{RawSignedTx, WithdrawParamsWithSig};
use crate::protocol::ids::{KickoffId, TransactionType};
use crate::protocol::signed_kickoff_ids;
use crate::protocol::{BatchName, GarblingSetupBuildContext, KickoffSharedContext};
use crate::rpc::parser;
use crate::tx_signing::{create_and_sign_txs, TransactionRequestData};
use crate::withdrawal::{require_aggregator_verification, OperatorWithdrawalMessage};
use alloy::primitives::Signature as PrimitiveSignature;
use bitcoin::{OutPoint, XOnlyPublicKey};
use clementine_errors::ResultExt;
use std::convert::TryInto;
use std::str::FromStr;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{async_trait, Request, Response, Status, Streaming};

/// Rejects kickoff paths for which this deposit/operator pair has no signer signatures.
fn validate_kickoff_is_signed(
    paramset: &ProtocolParamset,
    deposit_outpoint: OutPoint,
    operator_xonly_pk: XOnlyPublicKey,
    kickoff_id: KickoffId,
) -> Result<(), Status> {
    if signed_kickoff_ids(paramset, deposit_outpoint, operator_xonly_pk).contains_key(&kickoff_id) {
        return Ok(());
    }

    Err(Status::invalid_argument(format!(
        "kickoff {kickoff_id} is not signed for deposit {deposit_outpoint} and operator {operator_xonly_pk}"
    )))
}

#[async_trait]
impl<C> ClementineOperator for Operator<C>
where
    C: CitreaClientT,
{
    type WatchtowerSetupStream = ReceiverStream<Result<WatchtowerSetupFrame, Status>>;

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn watchtower_setup(
        &self,
        request: Request<Streaming<WatchtowerSetupFrame>>,
    ) -> Result<Response<Self::WatchtowerSetupStream>, Status> {
        let participant = SetupParticipant::new(
            self.db.clone(),
            self.rpc.clone(),
            self.signer.clone(),
            self.config.clone(),
            self.citrea_client.clone(),
            self.tx_sender.clone(),
            &self.watchtower_setup_semaphore,
        )?;
        Ok(spawn_participant_setup_stream(
            request,
            participant,
            GarbledSetupParticipantRole::Operator,
        ))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_withdraw(
        &self,
        request: Request<WithdrawParams>,
    ) -> Result<Response<RawSignedTx>, Status> {
        let (withdrawal_id, input_signature, input_outpoint, output_script_pubkey, output_amount) =
            parser::operator::parse_withdrawal_sig_params(request.into_inner())?;

        let payout_tx = self
            .withdraw(
                withdrawal_id,
                input_signature,
                input_outpoint,
                output_script_pubkey,
                output_amount,
            )
            .await?;

        Ok(Response::new(RawSignedTx::from(&payout_tx)))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn withdraw(
        &self,
        request: Request<WithdrawParamsWithSig>,
    ) -> Result<Response<RawSignedTx>, Status> {
        let params = request.into_inner();
        let withdraw_params = params.withdrawal.ok_or(Status::invalid_argument(
            "Withdrawal params not found for withdrawal",
        ))?;
        let (withdrawal_id, input_signature, input_outpoint, output_script_pubkey, output_amount) =
            parser::operator::parse_withdrawal_sig_params(withdraw_params)?;

        let verification_signature = params
            .verification_signature
            .as_deref()
            .map(PrimitiveSignature::from_str)
            .transpose()
            .map_err(|e| {
                Status::invalid_argument(format!("Invalid verification signature: {e}"))
            })?;
        require_aggregator_verification::<OperatorWithdrawalMessage>(
            &self.config,
            withdrawal_id,
            input_signature,
            input_outpoint,
            &output_script_pubkey,
            output_amount,
            verification_signature,
        )?;

        let payout_tx = self
            .withdraw(
                withdrawal_id,
                input_signature,
                input_outpoint,
                output_script_pubkey,
                output_amount,
            )
            .await?;

        tracing::info!(
            "Withdraw rpc completed successfully for withdrawal id: {:?}",
            withdrawal_id
        );

        Ok(Response::new(RawSignedTx::from(&payout_tx)))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_create_signed_txs(
        &self,
        request: tonic::Request<crate::proto::TransactionRequest>,
    ) -> std::result::Result<tonic::Response<crate::proto::SignedTxsWithType>, tonic::Status> {
        let transaction_request = request.into_inner();
        let transaction_data: TransactionRequestData = transaction_request.try_into()?;
        let (_, deposit_data) = self
            .db
            .get_deposit_data(None, transaction_data.deposit_outpoint)
            .await?
            .ok_or(Status::invalid_argument("Deposit not found in database"))?;
        validate_kickoff_is_signed(
            self.config.protocol_paramset(),
            deposit_data.get_deposit_outpoint(),
            transaction_data.kickoff_data.operator_xonly_pk,
            transaction_data.kickoff_data.kickoff_id,
        )?;

        let mut ctx = KickoffSharedContext::for_deposit(
            self.config.protocol_paramset(),
            self.build_data(),
            deposit_data,
        )?
        .for_kickoff(transaction_data.kickoff_data)?;
        let mut raw_txs = create_and_sign_txs(
            &self.signer,
            BatchName::OperatorPostDepositSignable {
                kickoff: transaction_data.kickoff_data.kickoff_id,
            },
            self.db.clone(),
            &mut ctx,
        )
        .await?;
        let requested_round = transaction_data.kickoff_data.kickoff_id.round;
        // Each setup's post-setup batch below adds its BurnChallenges of the round.
        raw_txs.extend(
            create_and_sign_txs(
                &self.signer,
                BatchName::Tx(TransactionType::BurnConnectors(requested_round)),
                self.db.clone(),
                &mut ctx,
            )
            .await?,
        );
        let operator_xonly_pk = self.signer.xonly_pk;
        let signable_setups = self
            .db
            .get_signable_garbled_setup_states_for_operator(None, operator_xonly_pk)
            .await?;
        for setup_state in signable_setups {
            let mut setup_ctx = GarblingSetupBuildContext::new(
                self.config.protocol_paramset(),
                setup_state.to_challenge_path_build_data(),
            );
            raw_txs.extend(
                create_and_sign_txs(
                    &self.signer,
                    BatchName::PostSetupOperatorSignable {
                        round: requested_round,
                    },
                    self.db.clone(),
                    &mut setup_ctx,
                )
                .await?,
            );
        }
        // The post-deposit batch and every post-setup batch sign the same UnspentKickoffs.
        let mut seen = std::collections::HashSet::new();
        raw_txs.retain(|(tx_type, tx)| seen.insert((tx_type.clone(), tx.compute_txid())));

        Ok(Response::new(SignedTxsWithType {
            signed_txs: raw_txs
                .into_iter()
                .map(|(tx_type, signed_tx)| SignedTxWithType {
                    transaction_type: tx_type.to_string(),
                    raw_tx: bitcoin::consensus::serialize(&signed_tx),
                })
                .collect(),
        }))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR), ret(level = tracing::Level::TRACE))]
    async fn internal_end_round(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<Empty>, Status> {
        {
            use eyre::Context;

            let mut dbtx = self.db.begin_transaction().await?;

            crate::events::dispatch(
                &mut dbtx,
                crate::events::SystemEvent::EndRoundRequest {
                    operator_xonly_pk: self.signer.xonly_pk,
                },
            )
            .await
            .map_err(|err| Status::internal(err.to_string()))?;

            dbtx.commit()
                .await
                .wrap_err("Failed to commit transaction")
                .map_to_status()?;
            Ok(Response::new(Empty {}))
        }
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_transfer_to_btc_wallet(
        &self,
        request: Request<proto::Outpoints>,
    ) -> Result<Response<RawSignedTx>, Status> {
        let outpoints: Vec<OutPoint> = request
            .into_inner()
            .outpoints
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, Status>>()?;

        if outpoints.is_empty() {
            return Err(Status::invalid_argument("No outpoints provided"));
        }

        let mut inputs = Vec::with_capacity(outpoints.len());

        for outpoint in outpoints {
            let txout = self
                .rpc
                .get_txout_from_outpoint(&outpoint)
                .await
                .map_err(|e| Status::internal(format!("Failed to get txout: {e}")))?;

            let operator_script = self.signer.address.script_pubkey();
            let payout_wallet_script = self.reimburse_address().script_pubkey();
            if txout.script_pubkey != operator_script && txout.script_pubkey != payout_wallet_script
            {
                return Err(Status::invalid_argument(format!(
                    "Outpoint is not controlled by the operator or payout wallet. Got script_pubkey: {:?}",
                    txout.script_pubkey
                )));
            }

            inputs.push((outpoint, txout));
        }

        let signed_tx = self
            .transfer_outpoints_to_wallet(inputs)
            .await
            .map_err(|e| Status::internal(format!("Failed to send outpoints to wallet: {e}")))?;

        tracing::info!("Successfully created transaction sending outpoints to wallet");
        Ok(Response::new(RawSignedTx::from(&signed_tx)))
    }
}

/// Builds the operator, starts its background tasks and serves it on `listener`.
pub async fn serve<C: CitreaClientT>(
    config: crate::config::BridgeConfig,
    listener: tokio::net::TcpListener,
) -> Result<ServerHandle, clementine_errors::BridgeError> {
    let operator = Operator::<C>::new(config.clone()).await?;
    let tasks = operator.start_background_tasks().await?;
    let registered = operator.registered_keys.clone();
    let service =
        crate::proto::clementine_operator_server::ClementineOperatorServer::new(operator.clone())
            .max_encoding_message_size(config.grpc.max_message_size)
            .max_decoding_message_size(config.grpc.max_message_size);
    serve_grpc(
        listener, service, operator, tasks, "Operator", &config, registered,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ids::{KickoffSlot, RoundIdx};
    use crate::protocol::signed_extended_kickoff_indices;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use bitcoin::Txid;

    #[test]
    fn validates_extended_kickoff_signer_support() {
        let paramset = ProtocolParamset {
            num_round_txs: 1,
            num_kickoffs_per_round: 1,
            extended_round_num_kickoffs: 4,
            num_signed_extended_kickoffs_per_deposit: 1,
            ..ProtocolParamset::default()
        };
        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let secret_key = SecretKey::from_slice(&[2; 32]).expect("valid test secret key");
        let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret_key);
        let (operator_xonly_pk, _) = XOnlyPublicKey::from_keypair(&keypair);
        let round = RoundIdx::new(0);
        let selected =
            signed_extended_kickoff_indices(&paramset, deposit_outpoint, operator_xonly_pk, round)
                [0];
        let unsupported = (0..paramset.extended_round_num_kickoffs)
            .find(|index| *index != selected)
            .expect("test paramset has an unsigned extended slot");

        validate_kickoff_is_signed(
            &paramset,
            deposit_outpoint,
            operator_xonly_pk,
            KickoffId::new(round, KickoffSlot::Extended(selected)),
        )
        .expect("selected extended kickoff should be accepted");
        let error = validate_kickoff_is_signed(
            &paramset,
            deposit_outpoint,
            operator_xonly_pk,
            KickoffId::new(round, KickoffSlot::Extended(unsupported)),
        )
        .expect_err("unsigned extended kickoff must be rejected");

        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    /// After a security-council rotation leaves two completed setups for the same watchtower,
    /// `internal_create_signed_txs` must still export `BurnChallenge` transactions for the older
    /// council setup's `FreezeRound.Freeze` output as well as the newer one.
    #[tokio::test]
    async fn internal_create_signed_txs_exports_burn_challenges_for_superseded_council_setup() {
        use crate::config::SecurityCouncil;
        use crate::garbled_setup::circuit_generated::{complete_circuit_generated, sign_source};
        use crate::garbled_setup::protocol::{GarbledSetupIdentity, GarbledSetupParticipantRole};
        use crate::garbled_setup::setup_signatures::build_setup_signature_batch;
        use crate::garbled_setup::test_helpers::{
            actor, test_setup_entropy, watchtower_winternitz_pk,
        };
        use crate::protocol::deposit::{
            BaseDepositData, DepositData, DepositInfo, DepositType, KickoffData,
        };
        use crate::protocol::tx::freeze_round::FreezeRoundOutput;
        use crate::protocol::{build_tx, ChallengePathBuildContext};
        use crate::test::common::{
            citrea::MockCitreaClient, create_regtest_rpc, create_test_config_with_thread_name,
        };
        use bitcoin::{Address, Transaction};
        use clementine_primitives::{EVMAddress, SECP};

        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let watchtower = actor(51);
        let old_council = SecurityCouncil::new(vec![actor(52).xonly_pk], 1).unwrap();
        let new_council = SecurityCouncil::new(vec![actor(53).xonly_pk], 1).unwrap();
        config.security_council = new_council.clone();
        config.actor =
            crate::config::ActorSettings::Operator(crate::config::OperatorConfig::default());
        let operator = Operator::<MockCitreaClient>::new(config.clone())
            .await
            .unwrap();
        let paramset = config.protocol_paramset();

        let deposit_outpoint = OutPoint::new(Txid::from_byte_array([61; 32]), 0);
        let deposit_data = DepositData::new(
            paramset.bridge_version,
            DepositInfo {
                deposit_outpoint,
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([62; 20]),
                    recovery_taproot_address: Address::p2tr(
                        &SECP,
                        operator.signer.xonly_pk,
                        None,
                        paramset.network,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            vec![operator.signer.xonly_pk],
            new_council.clone(),
        )
        .unwrap();
        operator
            .db
            .insert_deposit_data_if_not_exists(None, &deposit_data, paramset)
            .await
            .unwrap();

        let mut freeze_outpoints = Vec::new();
        for (idx, council) in [old_council, new_council].into_iter().enumerate() {
            let identity = GarbledSetupIdentity::new(
                paramset.bridge_version,
                operator.signer.xonly_pk,
                watchtower.xonly_pk,
                operator.collateral_funding_outpoint,
                council,
            );
            let source_outpoint = OutPoint::new(Txid::from_byte_array([70 + idx as u8; 32]), 0);
            let setup = identity.with_source(source_outpoint);
            operator
                .db
                .upsert_garbled_setup_state_intro(
                    None,
                    &setup.identity,
                    &setup.source_utxo(paramset),
                    GarbledSetupParticipantRole::Operator.as_str(),
                    &test_setup_entropy(),
                )
                .await
                .unwrap();
            let winternitz_pk = watchtower_winternitz_pk(&watchtower, &setup);
            let disprove_hashes = vec![[1u8 + idx as u8; 20]];
            let burn_seed = [2u8 + idx as u8; 32];
            operator
                .db
                .update_garbled_setup_state_setup_keys(
                    None,
                    source_outpoint,
                    &winternitz_pk,
                    &watchtower.xonly_pk,
                )
                .await
                .unwrap();
            operator
                .db
                .update_garbled_setup_state_burn_seed(None, source_outpoint, burn_seed)
                .await
                .unwrap();
            operator
                .db
                .update_garbled_setup_state_disprove_hashes(None, source_outpoint, &disprove_hashes)
                .await
                .unwrap();

            let challenge_path = setup.identity.to_challenge_path_build_data(
                setup.source_utxo(paramset),
                winternitz_pk.clone(),
                Some(watchtower.xonly_pk),
                disprove_hashes,
                Some(burn_seed),
            );
            let watchtower_sigs = build_setup_signature_batch(
                GarbledSetupParticipantRole::Watchtower,
                &challenge_path,
                paramset,
                &watchtower,
            )
            .unwrap();
            operator
                .db
                .insert_garbled_setup_state_challenge_path_signatures(
                    None,
                    source_outpoint,
                    &watchtower_sigs.signatures,
                )
                .await
                .unwrap();
            let completed_tx = complete_circuit_generated(
                paramset,
                &setup,
                &winternitz_pk,
                sign_source(paramset, &setup, &winternitz_pk, &operator.signer).unwrap(),
                sign_source(paramset, &setup, &winternitz_pk, &watchtower).unwrap(),
            )
            .unwrap();
            operator
                .db
                .mark_garbled_setup_state_completed_tx(None, &setup, &completed_tx)
                .await
                .unwrap();

            let mut ctx = ChallengePathBuildContext::new(paramset, challenge_path);
            let freeze_round =
                build_tx(&mut ctx, TransactionType::FreezeRound(RoundIdx::new(0))).unwrap();
            freeze_outpoints.push(
                *freeze_round
                    .get_spendable_output(FreezeRoundOutput::Freeze)
                    .unwrap()
                    .get_prev_outpoint(),
            );
        }
        assert_ne!(freeze_outpoints[0], freeze_outpoints[1]);

        let kickoff = KickoffData::new(
            operator.signer.xonly_pk,
            KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0)),
        );
        let request = crate::proto::TransactionRequest {
            deposit_outpoint: Some(deposit_outpoint.into()),
            kickoff_id: Some(kickoff.into()),
        };
        let response = operator
            .internal_create_signed_txs(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        let burn_challenge_spends: std::collections::HashSet<OutPoint> = response
            .signed_txs
            .into_iter()
            .filter(|tx| tx.transaction_type.starts_with("BurnChallenge("))
            .flat_map(|tx| {
                let parsed: Transaction = bitcoin::consensus::deserialize(&tx.raw_tx).unwrap();
                parsed
                    .input
                    .into_iter()
                    .map(|input| input.previous_output)
                    .collect::<Vec<_>>()
            })
            .collect();

        assert!(
            burn_challenge_spends.contains(&freeze_outpoints[0]),
            "older superseded security-council setup's FreezeRound.Freeze must have exported BurnChallenges"
        );
        assert!(
            burn_challenge_spends.contains(&freeze_outpoints[1]),
            "current security-council setup's FreezeRound.Freeze must have exported BurnChallenges"
        );
    }
}
