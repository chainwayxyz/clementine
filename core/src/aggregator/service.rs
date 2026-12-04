use crate::actor::{verify_schnorr, TweakCache};
use crate::aggregator::db::{AggregatorDepositBackfillJob, DepositSignerOperation};
use crate::aggregator::{OperatorId, ParticipatingSigners, SignerId};
use crate::chain::collateral::collateral_check;
use crate::citrea::CitreaClientT;
use crate::constants::{
    DEPOSIT_ATTEMPT_TIMEOUT, DEPOSIT_RETRY_DELAY, DEPOSIT_SIGNER_REQUEST_TIMEOUT,
    OPTIMISTIC_PAYOUT_TIMEOUT, WITHDRAWAL_TIMEOUT,
};
use crate::node::compatibility::CompatibilityParams;
use crate::node::server::{serve_grpc, ServerHandle};
use crate::proto::clementine_signer_client::ClementineSignerClient;
use crate::proto::entity_addresses_with_id::AddressesResult;
use crate::proto::entity_status_with_id::StatusResult;
use crate::proto::setup_pair_result;
use crate::proto::{
    clementine_aggregator_server::ClementineAggregator, Empty, MissingDepositSigner,
    OperatorReimburseSignatureStatus, SendDepositSignaturesRequest, SendDepositSignaturesResponse,
    TrackDepositRequest, TrackDepositResponse,
};
use crate::proto::{
    operator_withrawal_response, AggregatorWithdrawalInput, EntitiesCompatibilityData,
    OperatorWithrawalResponse,
};
use crate::proto::{
    AggregatorWithdrawResponse, Deposit, EntitySetupError, EntityStatuses, EntityType,
    OptimisticPayoutParams, RawSignedTx, SetupPairResult, SetupResponse,
};
use crate::proto::{EntitiesAddresses, EntityAddressesWithId, EntityStatusWithId};
use crate::protocol::deposit::{DepositData, DepositFinalizationSighashes, DepositInfo};
use crate::protocol::ids::TransactionType;
use crate::protocol::{
    DepositBuildContext, OperatorBuildData, SigningSighash, TxCacheExt, TxHandler,
};
use crate::rpc::parser;
use crate::utils::FeePayingType;
use crate::utils::{spawn_cpu_bound, timed_request, ScriptBufExt};
use crate::withdrawal::{build_optimistic_payout, resolve_withdrawal};
use crate::{
    aggregator::Aggregator,
    proto,
    protocol::sighash::create_signed_kickoffs,
    protocol::tx::{
        emergency_stop::EmergencyStopInput, move_to_vault::MoveToVaultInput,
        optimistic_payout::OptimisticPayoutInput,
    },
};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr::Signature, Message};
use bitcoin::{TxOut, Txid, XOnlyPublicKey};
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_errors::{ErrorExt, ResultExt};
use clementine_primitives::TapTweakData;
use clementine_primitives::SECP;
use eyre::Context;
use futures::future::join_all;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tonic::transport::Channel;
use tonic::{async_trait, Code, Request, Response, Status};
use tx_builder::witness_material::WitnessMaterialExt;
use tx_sender_types::TxMetadata;

type DepositSignerErrors = HashMap<
    (
        Option<XOnlyPublicKey>,
        XOnlyPublicKey,
        DepositSignerOperation,
    ),
    String,
>;

fn missing_signer_error(
    errors: &DepositSignerErrors,
    operator: Option<XOnlyPublicKey>,
    signer: XOnlyPublicKey,
    operation: DepositSignerOperation,
) -> String {
    errors
        .get(&(operator, signer, operation))
        .or_else(|| errors.get(&(None, signer, DepositSignerOperation::Availability)))
        .cloned()
        .unwrap_or_default()
}

/// Runtime dependencies resolved for one persisted deposit attempt.
struct DepositAttemptContext {
    signers: ParticipatingSigners,
    active_operators: Vec<XOnlyPublicKey>,
}

impl<C> Aggregator<C>
where
    C: CitreaClientT,
{
    /// Validates the operator eligibility and collateral required by garbled setup.
    async fn validate_setup_operator(
        &self,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        self.citrea_client
            .validate_eligible_operator(operator_xonly_pk)
            .await?;
        let collateral_funding_outpoint = self
            .citrea_client
            .get_operator_collateral(operator_xonly_pk)
            .await?;
        if !collateral_check(
            &self.rpc,
            &OperatorBuildData::presigning(operator_xonly_pk, collateral_funding_outpoint),
            self.config.protocol_paramset(),
            self.config.finality_depth,
        )
        .await?
        {
            return Err(eyre::eyre!(
                "operator collateral {} is missing or unusable",
                collateral_funding_outpoint
            )
            .into());
        }
        Ok(())
    }

    /// Sends `SignDeposit` for `operator_xonly_pk` to `signers` and verifies each response.
    /// Returns each signer's verified signatures, or the reason it has none.
    async fn request_signer_deposit_signatures(
        &self,
        deposit_data: &DepositData,
        operator_xonly_pk: XOnlyPublicKey,
        signers: Vec<(SignerId, ClementineSignerClient<Channel>)>,
    ) -> Result<Vec<(XOnlyPublicKey, Result<proto::OrderedSignatures, String>)>, BridgeError> {
        let operator = OperatorBuildData::presigning(
            operator_xonly_pk,
            self.citrea_client
                .get_operator_collateral(operator_xonly_pk)
                .await?,
        );
        let config = self.config.clone();
        let sighash_deposit_data = deposit_data.clone();
        let sighashes = Arc::new(
            spawn_cpu_bound(move || {
                create_signed_kickoffs(&config, sighash_deposit_data, operator).map(|kickoffs| {
                    kickoffs
                        .into_iter()
                        .map(|kickoff| kickoff.reimburse_sighash)
                        .collect::<Vec<_>>()
                })
            })
            .await?,
        );

        Ok(join_all(signers.into_iter().map(|(id, mut client)| {
            let request = proto::OperatorDepositSignRequest {
                deposit_params: Some(deposit_data.clone().into()),
                operator_xonly_pk: Some(operator_xonly_pk.into()),
            };
            let sighashes = Arc::clone(&sighashes);
            async move {
                let signatures = match Self::call_signer(client.sign_deposit(request)).await {
                    Ok(signatures) => {
                        Self::verify_single_signer_deposit_signatures(sighashes, id.0, signatures)
                            .await
                            .map_err(|error| error.to_string())
                    }
                    Err(error) => Err(Self::signer_rpc_error(&error)),
                };
                (id.0, signatures)
            }
        }))
        .await)
    }

    /// Verifies one signer's deposit signatures over `sighashes` and returns them.
    async fn verify_single_signer_deposit_signatures(
        sighashes: Arc<Vec<SigningSighash>>,
        signer_xonly_pk: XOnlyPublicKey,
        signatures: proto::OrderedSignatures,
    ) -> Result<proto::OrderedSignatures, BridgeError> {
        if signatures.signatures.len() != sighashes.len() {
            return Err(eyre::eyre!(
                "signature count mismatch for signer {signer_xonly_pk}: expected {}, got {}",
                sighashes.len(),
                signatures.signatures.len()
            )
            .into());
        }

        spawn_cpu_bound(move || {
            let mut tweak_cache = TweakCache::default();
            for (signer_sighash, raw_sig) in sighashes.iter().zip(&signatures.signatures) {
                let signature = Signature::from_slice(raw_sig)
                    .wrap_err("failed to parse ordered deposit signature")?;
                verify_schnorr(
                    &signature,
                    &Message::from(signer_sighash.sighash),
                    signer_xonly_pk,
                    signer_sighash.tweak_data,
                    Some(&mut tweak_cache),
                )?;
            }
            Ok(signatures)
        })
        .await
    }

    fn verify_single_signer_finalization_signatures(
        &self,
        signer_order: &[XOnlyPublicKey],
        finalization_sighashes: &DepositFinalizationSighashes,
        signer_xonly_pk: XOnlyPublicKey,
        move_to_vault_signature: &[u8],
        emergency_stop_signature: &[u8],
    ) -> Result<(), BridgeError> {
        if !signer_order.contains(&signer_xonly_pk) {
            return Err(eyre::eyre!("unexpected finalization signer {signer_xonly_pk}").into());
        }

        let move_to_vault_signature = Signature::from_slice(move_to_vault_signature)
            .wrap_err("failed to parse move-to-vault finalization signature")?;
        let emergency_stop_signature = Signature::from_slice(emergency_stop_signature)
            .wrap_err("failed to parse emergency-stop finalization signature")?;

        verify_schnorr(
            &move_to_vault_signature,
            &Message::from(finalization_sighashes.move_to_vault),
            signer_xonly_pk,
            TapTweakData::ScriptPath,
            None,
        )
        .wrap_err_with(|| {
            format!("invalid move-to-vault finalization signature for signer {signer_xonly_pk}")
        })?;

        verify_schnorr(
            &emergency_stop_signature,
            &Message::from(finalization_sighashes.emergency_stop),
            signer_xonly_pk,
            TapTweakData::ScriptPath,
            None,
        )
        .wrap_err_with(|| {
            format!("invalid emergency-stop finalization signature for signer {signer_xonly_pk}")
        })?;

        Ok(())
    }

    async fn assemble_and_save_operator_bundle(
        &self,
        deposit_data: &DepositData,
        operator_xonly_pk: XOnlyPublicKey,
        signer_signatures: &HashMap<XOnlyPublicKey, proto::OrderedSignatures>,
    ) -> Result<(), BridgeError> {
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let expected_bundle_count = self
            .config
            .get_num_required_total_signer_sigs_for_operator(deposit_data);
        let signer_order = deposit_data.get_signer_xonly_pks();
        let expected_sighash_count = self.config.get_num_required_signer_sigs_for_operator();
        for signer in &signer_order {
            let signatures = signer_signatures
                .get(signer)
                .ok_or_else(|| eyre::eyre!("missing staged signatures for signer {signer}"))?;
            if signatures.signatures.len() != expected_sighash_count {
                return Err(eyre::eyre!(
                    "staged signature count mismatch for signer {signer}: expected {expected_sighash_count}, got {}",
                    signatures.signatures.len()
                )
                .into());
            }
        }

        let mut signatures = Vec::with_capacity(expected_bundle_count);
        #[allow(clippy::needless_range_loop)]
        for index in 0..expected_sighash_count {
            for signer in &signer_order {
                signatures.push(signer_signatures[signer].signatures[index].clone());
            }
        }
        self.db
            .insert_deposit_signature_bundle_if_not_exists(
                None,
                move_txid,
                operator_xonly_pk,
                proto::OrderedSignatures { signatures },
            )
            .await
    }

    async fn validate_deposit_data_for_new_deposit(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        self.citrea_client
            .validate_deposit_contract_state(deposit_data)
            .await?;
        crate::chain::deposit::check_deposit_output(
            &self.rpc,
            self.config.protocol_paramset(),
            deposit_data,
        )
        .await?;
        self.validate_deposit_outpoint_status(deposit_data).await
    }

    /// Requires an unspent deposit output unless its expected MoveToVault transaction exists.
    async fn validate_deposit_outpoint_status(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        let deposit_outpoint = deposit_data.get_deposit_outpoint();
        if self
            .rpc
            .get_tx_out(&deposit_outpoint.txid, deposit_outpoint.vout, Some(true))
            .await
            .wrap_err("Failed to query deposit outpoint status")?
            .is_some()
        {
            return Ok(());
        }

        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        self.rpc.get_tx_of_txid(&move_txid).await.map_err(|error| {
            BridgeError::InvalidDeposit(format!(
                "deposit outpoint {deposit_outpoint} is spent and expected move transaction {move_txid} was not found: {error}"
            ))
        })?;
        Ok(())
    }

    fn finalization_signatures_for_input(
        finalization_signatures: &[(XOnlyPublicKey, Vec<u8>, Vec<u8>)],
        expected_signers: &[XOnlyPublicKey],
        emergency_stop: bool,
    ) -> Result<Vec<(XOnlyPublicKey, Signature)>, BridgeError> {
        let mut by_signer = finalization_signatures
            .iter()
            .map(|(signer, move_sig, emergency_sig)| {
                let raw = if emergency_stop {
                    emergency_sig
                } else {
                    move_sig
                };
                Ok((
                    *signer,
                    Signature::from_slice(raw)
                        .wrap_err("failed to parse finalization Schnorr signature")?,
                ))
            })
            .collect::<Result<HashMap<_, _>, BridgeError>>()?;

        expected_signers
            .iter()
            .map(|signer| {
                let signature = by_signer.remove(signer).ok_or_else(|| {
                    eyre::eyre!("missing finalization signature for signer {signer}")
                })?;
                Ok((*signer, signature))
            })
            .collect()
    }

    /// Fills the signers' MoveToVault finalization signatures into `move_txhandler`.
    fn sign_move_tx(
        mut move_txhandler: TxHandler,
        finalization_signatures: &[(XOnlyPublicKey, Vec<u8>, Vec<u8>)],
        deposit_data: &DepositData,
    ) -> Result<TxHandler, BridgeError> {
        let signatures = Self::finalization_signatures_for_input(
            finalization_signatures,
            &deposit_data.get_signer_xonly_pks(),
            false,
        )?;
        move_txhandler
            .fill_witness_entry(MoveToVaultInput::DepositOutpoint.signatures(signatures))?;
        move_txhandler.ensure_fully_signed()
    }

    /// Builds the signed MoveToVault tx alone, for reporting it without storing anything.
    fn create_movetx(
        &self,
        finalization_signatures: &[(XOnlyPublicKey, Vec<u8>, Vec<u8>)],
        deposit_data: &DepositData,
    ) -> Result<TxHandler, BridgeError> {
        let mut move_ctx =
            DepositBuildContext::new(self.config.protocol_paramset(), deposit_data.clone());
        let move_txhandler =
            crate::protocol::build_tx(&mut move_ctx, TransactionType::MoveToVault)?;
        Self::sign_move_tx(move_txhandler, finalization_signatures, deposit_data)
    }

    /// Builds MoveToVault and EmergencyStop once and fills in the signers' finalization
    /// signatures. Stores the encrypted EmergencyStop and returns the signed MoveToVault.
    async fn sign_finalization_txs(
        &self,
        finalization_signatures: &[(XOnlyPublicKey, Vec<u8>, Vec<u8>)],
        deposit_data: &DepositData,
    ) -> Result<TxHandler, BridgeError> {
        let mut deposit_ctx =
            DepositBuildContext::new(self.config.protocol_paramset(), deposit_data.clone());
        let mut txhandlers = crate::protocol::build_batch(
            &mut deposit_ctx,
            &crate::protocol::BatchName::Txs(vec![
                TransactionType::MoveToVault,
                TransactionType::EmergencyStop,
            ]),
        )?;
        let move_txhandler = Self::sign_move_tx(
            txhandlers.take_required(TransactionType::MoveToVault)?,
            finalization_signatures,
            deposit_data,
        )?;
        let move_to_vault_txid = move_txhandler.txid();
        let mut emergency_stop_txhandler =
            txhandlers.take_required(TransactionType::EmergencyStop)?;

        let signatures = Self::finalization_signatures_for_input(
            finalization_signatures,
            &deposit_data.get_signer_xonly_pks(),
            true,
        )?;
        emergency_stop_txhandler
            .fill_witness_entry(EmergencyStopInput::DepositInMove.signatures(signatures))?;
        let emergency_stop_txhandler = emergency_stop_txhandler.ensure_fully_signed()?;

        tracing::debug!("Move to vault tx id: {}", move_to_vault_txid.to_string());

        let emergency_stop_pubkey = self
            .config
            .aggregator_config()?
            .emergency_stop_encryption_public_key;
        let encrypted_emergency_stop_tx = crate::aggregator::encryption::encrypt_bytes(
            emergency_stop_pubkey,
            &bitcoin::consensus::serialize(emergency_stop_txhandler.transaction()),
        )?;

        self.db
            .insert_signed_emergency_stop_tx_if_not_exists(
                None,
                &move_to_vault_txid,
                &encrypted_emergency_stop_tx,
            )
            .await?;

        Ok(move_txhandler)
    }

    /// Validates deposit data against configured and on-chain state.
    async fn validate_accepted_deposit_state(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        self.config
            .validate_security_council_matches_config(&deposit_data.security_council)?;
        self.validate_deposit_data_for_new_deposit(deposit_data)
            .await
    }

    async fn get_active_deposit_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let active_operators = self.citrea_client.get_active_operators().await?;
        if active_operators.is_empty() {
            return Err(
                Status::failed_precondition("no active operators available for deposit").into(),
            );
        }
        Ok(active_operators)
    }

    /// Keeps compatible signers available while returning per-signer compatibility errors.
    async fn partition_compatible_signers(
        &self,
        signers: ParticipatingSigners,
    ) -> (ParticipatingSigners, Vec<(SignerId, String)>) {
        let mut requests = signers
            .0
            .into_iter()
            .map(|(client, signer_id)| async move {
                let result = self
                    .entities
                    .signers
                    .compatibility_params_of(&signer_id.0, DEPOSIT_SIGNER_REQUEST_TIMEOUT)
                    .await;
                (client, signer_id, result)
            })
            .collect::<FuturesUnordered<_>>();
        let mut compatible = Vec::new();
        let mut incompatible = Vec::new();

        while let Some((client, signer_id, result)) = requests.next().await {
            match result.and_then(|params| {
                CompatibilityParams::from_config(&self.config)
                    .is_compatible_with_all(vec![(signer_id.to_string(), params)])
            }) {
                Ok(()) => compatible.push((client, signer_id)),
                Err(error) => incompatible.push((signer_id, error.to_string())),
            }
        }
        (ParticipatingSigners::new(compatible), incompatible)
    }

    /// Resolves signer availability and active operators for one worker attempt.
    async fn get_deposit_attempt_context(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
    ) -> Result<DepositAttemptContext, BridgeError> {
        self.validate_accepted_deposit_state(deposit_data).await?;
        let (signers, unavailable_signers) = self.get_available_participating_signers(deposit_data);
        let active_operators = self.get_active_deposit_operators().await?;
        let (signers, incompatible_signers) = self.partition_compatible_signers(signers).await;
        let mut availability_errors = unavailable_signers
            .into_iter()
            .map(|id| (id.0, "signer unavailable".to_string()))
            .collect::<HashMap<_, _>>();
        availability_errors.extend(
            incompatible_signers
                .into_iter()
                .map(|(id, error)| (id.0, format!("incompatible signer: {error}"))),
        );
        self.db
            .replace_aggregator_deposit_signer_errors(
                deposit_id,
                None,
                DepositSignerOperation::Availability,
                &availability_errors,
            )
            .await?;
        Ok(DepositAttemptContext {
            signers,
            active_operators,
        })
    }

    /// Persists a validated deposit so the worker can resume it after a restart.
    async fn accept_deposit(&self, deposit: Deposit) -> Result<Txid, BridgeError> {
        let deposit_info: DepositInfo = deposit.try_into()?;
        let signers = self.get_active_participating_signers().await?;
        let signer_xonly_pks = signers.ids().into_iter().map(|id| id.0).collect();
        let deposit_data = DepositData::new(
            self.config.protocol_paramset().bridge_version,
            deposit_info,
            signer_xonly_pks,
            self.config.security_council.clone(),
        )?;
        self.validate_accepted_deposit_state(&deposit_data).await?;
        self.get_active_deposit_operators().await?;

        let mut dbtx = self.db.begin_transaction().await?;
        let deposit_id = self
            .db
            .insert_deposit_data_if_not_exists(
                Some(&mut dbtx),
                &deposit_data,
                self.config.protocol_paramset(),
            )
            .await?;
        self.db
            .enqueue_aggregator_deposit_job(Some(&mut dbtx), deposit_id)
            .await?;
        dbtx.commit().await?;

        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        tracing::info!(
            %move_txid,
            deposit_outpoint = %deposit_data.get_deposit_outpoint(),
            "Accepted deposit for asynchronous signing"
        );
        Ok(move_txid)
    }

    /// Awaits one signer RPC for at most `DEPOSIT_SIGNER_REQUEST_TIMEOUT`.
    ///
    /// The timeout is local because tonic reports an expired `grpc-timeout` as `Cancelled`.
    async fn call_signer<T>(
        call: impl std::future::Future<Output = Result<Response<T>, Status>>,
    ) -> Result<T, Status> {
        tokio::time::timeout(DEPOSIT_SIGNER_REQUEST_TIMEOUT, call)
            .await
            .unwrap_or_else(|_| Err(Status::deadline_exceeded("signer request timed out")))
            .map(Response::into_inner)
    }

    fn signer_rpc_error(error: &Status) -> String {
        if error.code() == Code::DeadlineExceeded {
            "timed out".to_string()
        } else {
            error.to_string()
        }
    }

    /// Collects and persists missing reimbursement signatures for one operator.
    ///
    /// Returns the operator's complete signature bundle, or `None` while a signer is missing.
    async fn collect_operator_reimburse_signatures(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
        signers: &ParticipatingSigners,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Option<proto::OrderedSignatures>, BridgeError> {
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let expected_bundle_count = self
            .config
            .get_num_required_total_signer_sigs_for_operator(deposit_data);
        let bundle_complete = self
            .db
            .has_complete_deposit_signature_bundle(
                None,
                move_txid,
                operator_xonly_pk,
                expected_bundle_count,
            )
            .await?;

        let mut failures = HashMap::new();
        if !bundle_complete {
            let mut staged = self
                .db
                .get_aggregator_deposit_signer_sigs(None, move_txid, operator_xonly_pk)
                .await?
                .into_iter()
                .collect::<HashMap<_, _>>();
            let missing_signers = signers
                .iter()
                .filter(|(id, _)| !staged.contains_key(&id.0))
                .collect::<Vec<_>>();
            if !missing_signers.is_empty() {
                for (signer, signatures) in self
                    .request_signer_deposit_signatures(
                        deposit_data,
                        operator_xonly_pk,
                        missing_signers,
                    )
                    .await?
                {
                    let signatures = match signatures {
                        Ok(signatures) => signatures,
                        Err(error) => {
                            failures.insert(signer, error);
                            continue;
                        }
                    };
                    self.db
                        .insert_aggregator_deposit_signer_sigs_if_not_exists(
                            None,
                            move_txid,
                            operator_xonly_pk,
                            signer,
                            signatures.clone(),
                        )
                        .await?;
                    staged.insert(signer, signatures);
                }
            }

            self.db
                .replace_aggregator_deposit_signer_errors(
                    deposit_id,
                    Some(operator_xonly_pk),
                    DepositSignerOperation::SignReimburse,
                    &failures,
                )
                .await?;
            if deposit_data
                .get_signer_xonly_pks()
                .iter()
                .any(|signer| !staged.contains_key(signer))
            {
                return Ok(None);
            }
            self.assemble_and_save_operator_bundle(deposit_data, operator_xonly_pk, &staged)
                .await?;
        } else {
            self.db
                .replace_aggregator_deposit_signer_errors(
                    deposit_id,
                    Some(operator_xonly_pk),
                    DepositSignerOperation::SignReimburse,
                    &failures,
                )
                .await?;
        }

        let bundle = self
            .db
            .get_deposit_signature_bundle(None, move_txid, operator_xonly_pk)
            .await?
            .ok_or_else(|| {
                BridgeError::from(eyre::eyre!(
                    "missing operator bundle after signing for operator {operator_xonly_pk}"
                ))
            })?;
        Ok(Some(bundle))
    }

    /// Sends one operator's complete reimbursement bundle to all available signers.
    async fn save_operator_reimburse_bundle(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
        signers: &ParticipatingSigners,
        operator_xonly_pk: XOnlyPublicKey,
        bundle: proto::OrderedSignatures,
    ) -> Result<bool, BridgeError> {
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let mut saved_signers = self
            .db
            .get_aggregator_deposit_signer_saves(None, move_txid, operator_xonly_pk)
            .await?;
        let mut save_requests = signers
            .iter()
            .filter(|(signer_id, _)| !saved_signers.contains(&signer_id.0))
            .map(|(signer_id, mut signer_client)| {
                let deposit_params = proto::DepositParams::from(deposit_data.clone());
                let signatures = bundle.clone();
                async move {
                    let request = proto::SaveDepositSigsRequest {
                        deposit_params: Some(deposit_params),
                        operator_xonly_pk: Some(operator_xonly_pk.into()),
                        signatures: Some(signatures),
                    };
                    (
                        signer_id.0,
                        Self::call_signer(signer_client.save_deposit_sigs(request)).await,
                    )
                }
            })
            .collect::<FuturesUnordered<_>>();
        let mut failures = HashMap::new();
        while let Some((signer, result)) = save_requests.next().await {
            match result {
                Ok(_) => {
                    self.db
                        .insert_aggregator_deposit_signer_save_if_not_exists(
                            None,
                            move_txid,
                            operator_xonly_pk,
                            signer,
                        )
                        .await?;
                    saved_signers.insert(signer);
                }
                Err(error) => {
                    failures.insert(signer, Self::signer_rpc_error(&error));
                }
            }
        }
        self.db
            .replace_aggregator_deposit_signer_errors(
                deposit_id,
                Some(operator_xonly_pk),
                DepositSignerOperation::SaveReimburseBundle,
                &failures,
            )
            .await?;
        Ok(deposit_data
            .get_signer_xonly_pks()
            .iter()
            .all(|signer| saved_signers.contains(signer)))
    }

    /// Collects and distributes reimbursement signatures for every active operator.
    async fn collect_reimburse_signatures(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
        context: &DepositAttemptContext,
    ) -> Result<(), BridgeError> {
        let operator_concurrency = self
            .config
            .aggregator_config()?
            .deposit_operator_concurrency
            .get();
        let results = futures::stream::iter(context.active_operators.iter().copied())
            .map(|operator_xonly_pk| async move {
                let Some(bundle) = self
                    .collect_operator_reimburse_signatures(
                        deposit_id,
                        deposit_data,
                        &context.signers,
                        operator_xonly_pk,
                    )
                    .await?
                else {
                    return Ok(false);
                };
                self.save_operator_reimburse_bundle(
                    deposit_id,
                    deposit_data,
                    &context.signers,
                    operator_xonly_pk,
                    bundle,
                )
                .await
            })
            .buffer_unordered(operator_concurrency)
            .collect::<Vec<Result<bool, BridgeError>>>()
            .await;

        let mut complete = true;
        for result in results {
            complete &= result?;
        }
        if !complete {
            return Err(
                eyre::eyre!("one or more reimburse signing operations are incomplete").into(),
            );
        }
        Ok(())
    }

    /// Collects the final MoveToVault and EmergencyStop signatures from all deposit signers.
    async fn collect_finalization_signatures(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
        context: &DepositAttemptContext,
    ) -> Result<Vec<(XOnlyPublicKey, Vec<u8>, Vec<u8>)>, BridgeError> {
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let signer_order = deposit_data.get_signer_xonly_pks();
        // Derived from locally validated deposit data, so a signer's response is checked against
        // this aggregator's own construction rather than anything the signer supplied.
        let finalization_sighashes =
            deposit_data.finalization_sighashes(self.config.protocol_paramset())?;
        let mut finalization_signatures = self
            .db
            .get_deposit_finalization_signatures(None, move_txid)
            .await?
            .into_iter()
            .map(|(signer, move_sig, emergency_sig)| (signer, (move_sig, emergency_sig)))
            .collect::<HashMap<_, _>>();
        let mut failures = HashMap::new();
        let mut saves_invalidated = false;

        let deposit_params: proto::DepositParams = deposit_data.clone().into();
        let mut finalization_requests = context
            .signers
            .iter()
            .filter(|(signer_id, _)| !finalization_signatures.contains_key(&signer_id.0))
            .map(|(signer_id, mut signer_client)| {
                let deposit_params = deposit_params.clone();
                async move {
                    let request = proto::FinalizeDepositRequest {
                        deposit_params: Some(deposit_params),
                    };
                    (
                        signer_id.0,
                        Self::call_signer(signer_client.finalize_deposit(request)).await,
                    )
                }
            })
            .collect::<FuturesUnordered<_>>();

        while let Some((signer, result)) = finalization_requests.next().await {
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    if error.code() == Code::FailedPrecondition {
                        self.db
                            .delete_aggregator_deposit_signer_saves(None, move_txid, signer)
                            .await?;
                        saves_invalidated = true;
                    }
                    failures.insert(signer, Self::signer_rpc_error(&error));
                    continue;
                }
            };
            if let Err(error) = self.verify_single_signer_finalization_signatures(
                &signer_order,
                &finalization_sighashes,
                signer,
                &response.move_to_vault_signature,
                &response.emergency_stop_signature,
            ) {
                failures.insert(signer, error.to_string());
                continue;
            }
            self.db
                .insert_deposit_finalization_signatures_if_not_exists(
                    None,
                    move_txid,
                    signer,
                    response.move_to_vault_signature.clone(),
                    response.emergency_stop_signature.clone(),
                )
                .await?;
            failures.remove(&signer);
            finalization_signatures.insert(
                signer,
                (
                    response.move_to_vault_signature,
                    response.emergency_stop_signature,
                ),
            );
        }

        self.db
            .replace_aggregator_deposit_signer_errors(
                deposit_id,
                None,
                DepositSignerOperation::FinalizeMoveTx,
                &failures,
            )
            .await?;
        if saves_invalidated {
            return Err(
                eyre::eyre!("one or more signer reimbursement bundles must be resent").into(),
            );
        }
        signer_order
            .into_iter()
            .map(|signer| {
                let (move_sig, emergency_sig) =
                    finalization_signatures.remove(&signer).ok_or_else(|| {
                        BridgeError::from(eyre::eyre!(
                            "missing finalization signatures for signer {signer}"
                        ))
                    })?;
                Ok((signer, move_sig, emergency_sig))
            })
            .collect()
    }

    /// Adds a completed MoveToVault transaction to TxSender and atomically completes its job.
    async fn queue_signed_move_to_vault(
        &self,
        deposit_id: u32,
        deposit_outpoint: bitcoin::OutPoint,
        movetx: &bitcoin::Transaction,
    ) -> Result<(), BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;
        self.tx_sender
            .insert_try_to_send(
                &mut dbtx,
                Some(
                    TxMetadata::new(clementine_primitives::TransactionType::MoveToVault)
                        .with_tag("deposit", deposit_outpoint),
                ),
                movetx,
                FeePayingType::CPFP,
                None,
                &[],
            )
            .await?;
        self.db
            .complete_aggregator_deposit_job(Some(&mut dbtx), deposit_id)
            .await?;
        dbtx.commit().await?;
        Ok(())
    }

    async fn run_accepted_deposit(
        &self,
        deposit_id: u32,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        let context = self
            .get_deposit_attempt_context(deposit_id, deposit_data)
            .await?;
        self.collect_reimburse_signatures(deposit_id, deposit_data, &context)
            .await?;
        let finalization_signatures = self
            .collect_finalization_signatures(deposit_id, deposit_data, &context)
            .await?;
        let movetx = self
            .sign_finalization_txs(&finalization_signatures, deposit_data)
            .await?;
        self.queue_signed_move_to_vault(
            deposit_id,
            deposit_data.get_deposit_outpoint(),
            movetx.transaction(),
        )
        .await
    }

    /// Reprocesses one completed deposit missing signatures for any active operator.
    pub(crate) async fn process_old_deposit_for_active_operators(
        &self,
        deposit_backfill_queue: &mut Option<VecDeque<AggregatorDepositBackfillJob>>,
        operator_snapshot: &mut Vec<XOnlyPublicKey>,
        signer_snapshot: &mut Vec<XOnlyPublicKey>,
    ) -> Result<bool, BridgeError> {
        let signer_order = self
            .get_active_participating_signers()
            .await?
            .ids()
            .into_iter()
            .map(|signer| signer.0)
            .collect::<Vec<_>>();
        let mut active_operators = self.citrea_client.get_active_operators().await?;
        active_operators.sort_unstable();
        if *operator_snapshot != active_operators || *signer_snapshot != signer_order {
            *deposit_backfill_queue = None;
            operator_snapshot.clone_from(&active_operators);
            signer_snapshot.clone_from(&signer_order);
        }

        if deposit_backfill_queue.is_none() {
            *deposit_backfill_queue = Some(
                self.db
                    .get_completed_deposit_jobs_requiring_operator_backfill(
                        &active_operators,
                        &signer_order,
                    )
                    .await?
                    .into(),
            );
        }
        let jobs = deposit_backfill_queue.get_or_insert_default();
        if jobs
            .front()
            .is_some_and(|job| job.ready_at > std::time::Instant::now())
        {
            return Ok(false);
        }
        let Some(mut backfill) = jobs.pop_front() else {
            return Ok(false);
        };
        backfill.ready_at = std::time::Instant::now() + DEPOSIT_RETRY_DELAY;
        let queued_index = jobs.len();
        jobs.push_back(backfill);

        let succeeded = self
            .process_accepted_deposit(&jobs[queued_index].job)
            .await?;
        if succeeded {
            jobs.pop_back();
        } else {
            jobs[queued_index].ready_at = std::time::Instant::now() + DEPOSIT_RETRY_DELAY;
        }
        Ok(true)
    }

    /// Processes one accepted deposit with a bounded attempt time and reschedules failures.
    pub(crate) async fn process_accepted_deposit(
        &self,
        job: &crate::aggregator::db::AggregatorDepositJob,
    ) -> Result<bool, BridgeError> {
        let result = timed_request(
            DEPOSIT_ATTEMPT_TIMEOUT,
            "Aggregator deposit attempt",
            async {
                let deposit_data = self
                    .db
                    .get_deposit_data_with_move_tx(None, job.move_txid)
                    .await?
                    .ok_or_else(|| {
                        BridgeError::from(eyre::eyre!(
                            "accepted deposit data not found for move tx {}",
                            job.move_txid
                        ))
                    })?;
                if deposit_data.calc_move_txid(self.config.protocol_paramset())? != job.move_txid {
                    return Err(BridgeError::from(eyre::eyre!(
                        "accepted deposit move txid does not match stored deposit data"
                    )));
                }
                self.run_accepted_deposit(job.deposit_id, &deposit_data)
                    .await
            },
        )
        .await;

        if let Err(error) = result {
            tracing::warn!(
                deposit_id = job.deposit_id,
                move_txid = %job.move_txid,
                error = %error,
                "Asynchronous deposit attempt failed; it will be retried"
            );
            self.db
                .fail_aggregator_deposit_job(None, job.deposit_id, &error.to_string())
                .await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Builds signature-collection tracking for one operator.
    async fn build_operator_signature_collection_status(
        &self,
        deposit_data: &DepositData,
        move_txid: Txid,
        operator_xonly_pk: XOnlyPublicKey,
        signer_errors: &DepositSignerErrors,
    ) -> Result<OperatorReimburseSignatureStatus, BridgeError> {
        let signer_order = deposit_data.get_signer_xonly_pks();
        let bundle_complete = self
            .db
            .has_complete_deposit_signature_bundle(
                None,
                move_txid,
                operator_xonly_pk,
                self.config
                    .get_num_required_total_signer_sigs_for_operator(deposit_data),
            )
            .await?;
        let staged = self
            .db
            .get_aggregator_deposit_signer_sigs(None, move_txid, operator_xonly_pk)
            .await?
            .into_iter()
            .collect::<HashMap<_, _>>();
        let saved_signers = self
            .db
            .get_aggregator_deposit_signer_saves(None, move_txid, operator_xonly_pk)
            .await?;
        let expected_signature_count = self.config.get_num_required_signer_sigs_for_operator();
        let mut missing_signers = Vec::new();

        for signer in &signer_order {
            let signatures_missing = !bundle_complete
                && staged.get(signer).is_none_or(|signatures| {
                    signatures.signatures.len() != expected_signature_count
                });
            let save_missing = !saved_signers.contains(signer);
            if !signatures_missing && !save_missing {
                continue;
            }

            let mut errors = Vec::new();
            if signatures_missing {
                errors.push(missing_signer_error(
                    signer_errors,
                    Some(operator_xonly_pk),
                    *signer,
                    DepositSignerOperation::SignReimburse,
                ));
            }
            if save_missing {
                let error = missing_signer_error(
                    signer_errors,
                    Some(operator_xonly_pk),
                    *signer,
                    DepositSignerOperation::SaveReimburseBundle,
                );
                if !errors.contains(&error) {
                    errors.push(error);
                }
            }
            errors.retain(|error| !error.is_empty());
            missing_signers.push(MissingDepositSigner {
                signer: Some((*signer).into()),
                error: errors.join("; "),
            });
        }

        Ok(OperatorReimburseSignatureStatus {
            operator: Some(operator_xonly_pk.into()),
            complete: bundle_complete
                && signer_order
                    .iter()
                    .all(|signer| saved_signers.contains(signer)),
            missing_signers,
        })
    }

    /// Builds finalization tracking once every reimbursement bundle is stored by every signer.
    async fn build_finalization_tracking(
        &self,
        deposit_data: &DepositData,
        move_txid: Txid,
        signer_errors: &DepositSignerErrors,
    ) -> Result<(String, Vec<MissingDepositSigner>), BridgeError> {
        let signer_order = deposit_data.get_signer_xonly_pks();
        let finalization_signatures = self
            .db
            .get_deposit_finalization_signatures(None, move_txid)
            .await?
            .into_iter()
            .map(|(signer, move_sig, emergency_sig)| (signer, (move_sig, emergency_sig)))
            .collect::<HashMap<_, _>>();
        let missing_signers = signer_order
            .iter()
            .filter(|signer| !finalization_signatures.contains_key(signer))
            .map(|signer| MissingDepositSigner {
                signer: Some((*signer).into()),
                error: missing_signer_error(
                    signer_errors,
                    None,
                    *signer,
                    DepositSignerOperation::FinalizeMoveTx,
                ),
            })
            .collect::<Vec<_>>();
        if !missing_signers.is_empty() {
            return Ok((String::new(), missing_signers));
        }

        let signatures = signer_order
            .into_iter()
            .map(|signer| {
                let (move_signature, emergency_signature) = finalization_signatures
                    .get(&signer)
                    .expect("all signer signatures present above");
                (signer, move_signature.clone(), emergency_signature.clone())
            })
            .collect::<Vec<_>>();
        let move_tx = self.create_movetx(&signatures, deposit_data)?;
        Ok((
            bitcoin::consensus::encode::serialize_hex(move_tx.transaction()),
            Vec::new(),
        ))
    }

    /// Builds the current tracking response from persisted signature progress.
    pub(crate) async fn track_accepted_deposit(
        &self,
        deposit_outpoint: bitcoin::OutPoint,
    ) -> Result<Option<TrackDepositResponse>, BridgeError> {
        let Some((deposit_id, deposit_data)) =
            self.db.get_deposit_data(None, deposit_outpoint).await?
        else {
            return Ok(None);
        };
        let Some((_, job_error)) = self
            .db
            .get_aggregator_deposit_job_status(None, deposit_id)
            .await?
        else {
            return Ok(None);
        };
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let signer_errors = self
            .db
            .get_aggregator_deposit_signer_errors(None, deposit_id)
            .await?
            .into_iter()
            .map(|record| {
                (
                    (
                        record.operator_xonly_pk,
                        record.signer_xonly_pk,
                        record.operation,
                    ),
                    record.error,
                )
            })
            .collect();
        let mut tracking_errors = job_error.into_iter().collect::<Vec<_>>();
        let mut operator_reimburse_signatures = Vec::new();
        match self.citrea_client.get_active_operators().await {
            Ok(operators) => {
                operator_reimburse_signatures.reserve(operators.len());
                for operator in operators {
                    operator_reimburse_signatures.push(
                        self.build_operator_signature_collection_status(
                            &deposit_data,
                            move_txid,
                            operator,
                            &signer_errors,
                        )
                        .await?,
                    );
                }
            }
            Err(error) => {
                tracking_errors.push(format!("failed to retrieve active operators: {error}"));
            }
        }
        let reimburse_complete = !operator_reimburse_signatures.is_empty()
            && operator_reimburse_signatures
                .iter()
                .all(|status| status.complete);
        let (signed_move_tx_hex, missing_move_tx_signers) = if reimburse_complete {
            self.build_finalization_tracking(&deposit_data, move_txid, &signer_errors)
                .await?
        } else {
            (String::new(), Vec::new())
        };

        Ok(Some(TrackDepositResponse {
            move_txid: Some(move_txid.into()),
            signed_move_tx_hex,
            missing_move_tx_signers,
            operator_reimburse_signatures,
            error: tracking_errors.join("; "),
        }))
    }
}

#[async_trait]
impl<C> ClementineAggregator for Aggregator<C>
where
    C: CitreaClientT,
{
    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn send_deposit_signatures(
        &self,
        request: Request<SendDepositSignaturesRequest>,
    ) -> Result<Response<SendDepositSignaturesResponse>, Status> {
        crate::rpc::deposit_signatures::build_send_deposit_signatures_response(
            &self.db,
            &self.config,
            request.into_inner(),
        )
        .await
        .map(Response::new)
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_compatibility_data_from_entities(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<EntitiesCompatibilityData>, Status> {
        let data = self.get_compatibility_data_from_entities().await?;
        Ok(Response::new(EntitiesCompatibilityData {
            entities_compatibility_data: data,
        }))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_entity_statuses(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<EntityStatuses>, Status> {
        let entity_statuses = self
            .entity_statuses_including_self()
            .await
            .into_iter()
            .map(|(entity_id, result)| EntityStatusWithId {
                entity_id: Some(entity_id.into()),
                status_result: Some(match result {
                    Ok(status) => StatusResult::Status(status),
                    Err(error) => StatusResult::Err(proto::EntityError { error }),
                }),
            })
            .collect();
        Ok(Response::new(EntityStatuses { entity_statuses }))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_entity_addresses(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<EntitiesAddresses>, Status> {
        let entity_addresses = self
            .entity_addresses_including_self()
            .await
            .into_iter()
            .map(|(entity_id, result)| EntityAddressesWithId {
                entity_id: Some(entity_id.into()),
                addresses_result: Some(match result {
                    Ok(addresses) => AddressesResult::Addresses(addresses),
                    Err(error) => AddressesResult::Err(proto::EntityError { error }),
                }),
            })
            .collect();
        Ok(Response::new(EntitiesAddresses { entity_addresses }))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn optimistic_payout(
        &self,
        request: tonic::Request<crate::proto::OptimisticWithdrawParams>,
    ) -> std::result::Result<tonic::Response<crate::proto::RawSignedTx>, tonic::Status> {
        let opt_withdraw_params = request.into_inner();

        let withdraw_params =
            opt_withdraw_params
                .withdrawal
                .clone()
                .ok_or(Status::invalid_argument(
                    "Withdrawal params not found for optimistic payout",
                ))?;
        let (deposit_id, input_signature, input_outpoint, output_script_pubkey, output_amount) =
            parser::operator::parse_withdrawal_sig_params(withdraw_params)?;

        // check for some standard script pubkeys
        crate::protocol::tx::payout::validate_user_withdrawal_output(
            &output_script_pubkey,
            output_amount,
        )
        .map_err(|error| Status::invalid_argument(error.to_string()))?;

        let paramset = self.config.protocol_paramset();
        let (bridge_state, withdrawal) = resolve_withdrawal(
            &self.citrea_client,
            &self.rpc,
            &self.db,
            &self.config,
            deposit_id,
            input_outpoint,
            TxOut {
                value: output_amount,
                script_pubkey: output_script_pubkey,
            },
        )
        .await?;
        let user_xonly_pk = withdrawal
            .input_utxo
            .txout
            .script_pubkey
            .try_get_taproot_pk()
            .map_err(|_| {
                Status::invalid_argument(format!(
                    "Withdrawal prevout script_pubkey is not a Taproot output: {:?}",
                    withdrawal.input_utxo.txout.script_pubkey
                ))
            })?;
        let (deposit_data, mut opt_payout_txhandler) = build_optimistic_payout(
            &self.db,
            paramset,
            bridge_state.move_txid,
            withdrawal,
            input_signature,
        )
        .await?;

        let expected_sighash_type =
            opt_payout_txhandler.sighash_type_for_input(OptimisticPayoutInput::WithdrawalUtxo)?;
        if input_signature.sighash_type != expected_sighash_type {
            return Err(Status::invalid_argument(format!(
                "Invalid optimistic payout sighash type: expected {expected_sighash_type:?}, got {:?}",
                input_signature.sighash_type
            )));
        }
        let sighash =
            opt_payout_txhandler.tap_sighash_for_input(OptimisticPayoutInput::WithdrawalUtxo)?;

        let message = Message::from_digest(sighash.to_byte_array());

        SECP.verify_schnorr(&input_signature.signature, &message, &user_xonly_pk)
                .map_err(|_| Status::invalid_argument("Invalid signature for optimistic payout tx. Ensure the signature uses SinglePlusAnyoneCanPay sighash type."))?;

        // get which signers participated in the deposit to collect the optimistic payout tx signature
        let participating_signers = self.get_participating_signers(&deposit_data)?;
        let opt_payout_sign_futures = participating_signers
            .clients()
            .iter()
            .map(|client| {
                let mut client = client.clone();
                let opt_withdraw_params = opt_withdraw_params.clone();
                async move {
                    timed_request(
                        OPTIMISTIC_PAYOUT_TIMEOUT,
                        "Optimistic payout sign request",
                        async {
                            Ok(client
                                .optimistic_payout_sign(OptimisticPayoutParams {
                                    opt_withdrawal: Some(opt_withdraw_params),
                                })
                                .await?
                                .into_inner())
                        },
                    )
                    .await
                }
            })
            .collect::<Vec<_>>();

        // get signatures and check for any errors
        let opt_payout_resps = join_all(opt_payout_sign_futures).await;
        let signer_sighash = Message::from(
            opt_payout_txhandler.tap_sighash_for_input(OptimisticPayoutInput::DepositInMove)?,
        );
        let mut signatures = Vec::new();
        let mut errors = Vec::new();
        for (resp, signer_id) in opt_payout_resps
            .into_iter()
            .zip(participating_signers.ids())
        {
            let signer_xonly_pk = signer_id.0;
            match resp {
                Ok(res) => {
                    let signature = Signature::from_slice(&res.schnorr_sig)
                        .wrap_err("failed to parse optimistic payout signer signature")
                        .map_err(BridgeError::from)
                        .and_then(|signature| {
                            verify_schnorr(
                                &signature,
                                &signer_sighash,
                                signer_xonly_pk,
                                TapTweakData::ScriptPath,
                                None,
                            )
                            .map(|()| signature)
                        });
                    match signature {
                        Ok(signature) => signatures.push((signer_xonly_pk, signature)),
                        Err(error) => errors.push(format!(
                            "{signer_id} optimistic payout signature invalid: {error}"
                        )),
                    }
                }
                Err(error) => {
                    errors.push(format!(
                        "{signer_id} optimistic payout sign failed: {error}"
                    ));
                }
            }
        }
        if !errors.is_empty() {
            return Err(eyre::eyre!("{errors:?}").into_status());
        }

        // set witness and send tx
        opt_payout_txhandler
            .fill_witness_entry(OptimisticPayoutInput::DepositInMove.signatures(signatures))?;
        let opt_payout_txhandler = opt_payout_txhandler.ensure_fully_signed()?;
        let opt_payout_tx = opt_payout_txhandler.transaction();
        tracing::info!(
            "Optimistic payout transaction created successfully for deposit id: {:?}",
            deposit_id
        );

        tracing::info!("Sending optimistic payout tx via tx_sender");

        let mut dbtx = self.db.begin_transaction().await?;
        self.tx_sender
            .insert_try_to_send(
                &mut dbtx,
                Some(
                    TxMetadata::new(TransactionType::OptimisticPayout)
                        .with_tag("deposit", deposit_data.get_deposit_outpoint()),
                ),
                opt_payout_tx,
                FeePayingType::CPFP,
                None,
                &[],
            )
            .await
            .map_to_status()?;
        dbtx.commit().await.map_err(|e| {
            Status::internal(format!(
                "Failed to commit db transaction to send optimistic payout tx: {e}",
            ))
        })?;

        Ok(Response::new(RawSignedTx::from(opt_payout_tx)))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_send_tx(
        &self,
        request: Request<proto::SendTxRequest>,
    ) -> Result<Response<Empty>, Status> {
        let send_tx_req = request.into_inner();
        let fee_type = send_tx_req.fee_type();
        let signed_tx: bitcoin::Transaction = send_tx_req
            .raw_tx
            .ok_or(Status::invalid_argument("Missing raw_tx"))?
            .try_into()?;

        let mut dbtx = self.db.begin_transaction().await?;
        self.tx_sender
            .insert_try_to_send(&mut dbtx, None, &signed_tx, fee_type.try_into()?, None, &[])
            .await
            .map_to_status()?;
        dbtx.commit()
            .await
            .map_err(|e| Status::internal(format!("Failed to commit db transaction: {e}")))?;
        Ok(Response::new(Empty {}))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn setup(&self, _request: Request<Empty>) -> Result<Response<SetupResponse>, Status> {
        let _setup_guard = self
            .try_claim_setup()
            .ok_or_else(|| Status::resource_exhausted("a setup is already running"))?;

        let mut operator_readiness = self
            .entities
            .operators
            .setup_readiness(&CompatibilityParams::from_config(&self.config))
            .await;
        let mut active_operators = Vec::new();
        for readiness in &mut operator_readiness {
            if readiness.error.is_some() {
                continue;
            }
            match self.validate_setup_operator(readiness.xonly_pk).await {
                Ok(()) => active_operators.push((readiness.index, readiness.xonly_pk)),
                Err(error) => Aggregator::<C>::append_setup_readiness_error(
                    readiness,
                    format!("operator is not eligible for setup: {error}"),
                ),
            }
        }

        let signer_readiness = self
            .entities
            .signers
            .setup_readiness(&CompatibilityParams::from_config(&self.config))
            .await;
        let signer_xonly_pks = signer_readiness
            .iter()
            .filter(|readiness| readiness.error.is_none())
            .map(|readiness| readiness.xonly_pk)
            .collect::<Vec<_>>();

        let mut watchtower_readiness = self
            .entities
            .watchtowers
            .setup_readiness(&CompatibilityParams::from_config(&self.config))
            .await;
        let mut active_watchtowers = Vec::new();
        for readiness in &mut watchtower_readiness {
            if readiness.error.is_some() {
                continue;
            }
            match self
                .citrea_client
                .validate_eligible_watchtower(readiness.xonly_pk)
                .await
            {
                Ok(()) => active_watchtowers.push((readiness.index, readiness.xonly_pk)),
                Err(error) => Aggregator::<C>::append_setup_readiness_error(
                    readiness,
                    format!("watchtower is not eligible for setup: {error}"),
                ),
            }
        }

        let mut entity_errors = Vec::new();
        for (kind, name, readiness) in [
            (EntityType::Operator, "operator", &operator_readiness),
            (EntityType::Signer, "signer", &signer_readiness),
            (EntityType::Watchtower, "watchtower", &watchtower_readiness),
        ] {
            for entity in readiness {
                if let Some(error) = &entity.error {
                    entity_errors.push(EntitySetupError {
                        entity_id: Some(proto::EntityId {
                            kind: kind as i32,
                            id: entity.xonly_pk.to_string(),
                        }),
                        error: format!("{name} index {} unavailable: {error}", entity.index),
                    });
                }
            }
        }

        let pair_results = self
            .run_garbled_setup_for_all_pairs(&active_operators, &active_watchtowers)
            .await
            .map_to_status()?
            .into_iter()
            .map(|pair| SetupPairResult {
                operator_xonly_pk: pair.operator_xonly_pk.serialize().to_vec(),
                watchtower_xonly_pk: pair.watchtower_xonly_pk.serialize().to_vec(),
                success_warning: pair
                    .result
                    .as_ref()
                    .ok()
                    .and_then(|success| success.warning.clone())
                    .unwrap_or_default(),
                result: Some(match pair.result {
                    Ok(success) => setup_pair_result::Result::CircuitGeneratedTxHex(
                        success.completed_circuit_generated_tx_hex,
                    ),
                    Err(error) => setup_pair_result::Result::Error(error),
                }),
            })
            .collect();

        Ok(Response::new(SetupResponse {
            signer_xonly_pks: signer_xonly_pks
                .iter()
                .map(|key| key.serialize().to_vec())
                .collect(),
            operator_xonly_pks: active_operators
                .into_iter()
                .map(|(_, key)| key.serialize().to_vec())
                .collect(),
            pair_results,
            watchtower_xonly_pks: active_watchtowers
                .into_iter()
                .map(|(_, key)| key.serialize().to_vec())
                .collect(),
            entity_errors,
        }))
    }

    /// Validates and accepts a deposit, leaving long-running signer work to the
    /// persistent background worker.
    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn new_deposit(
        &self,
        request: Request<Deposit>,
    ) -> Result<Response<proto::Txid>, Status> {
        let move_txid = self
            .accept_deposit(request.into_inner())
            .await
            .map_to_status()?;
        Ok(Response::new(move_txid.into()))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn track_deposit(
        &self,
        request: Request<TrackDepositRequest>,
    ) -> Result<Response<TrackDepositResponse>, Status> {
        let deposit_outpoint = request
            .into_inner()
            .deposit_outpoint
            .ok_or(Status::invalid_argument("deposit_outpoint is required"))?
            .try_into()?;
        let response = self
            .track_accepted_deposit(deposit_outpoint)
            .await
            .map_to_status()?
            .ok_or_else(|| Status::not_found("accepted deposit not found"))?;
        Ok(Response::new(response))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn withdraw(
        &self,
        request: Request<AggregatorWithdrawalInput>,
    ) -> Result<Response<AggregatorWithdrawResponse>, Status> {
        let request = request.into_inner();
        let (withdraw_params_with_sig, operator_xonly_pks) = (
            request.withdrawal.ok_or(Status::invalid_argument(
                "withdrawalParamsWithSig is missing",
            ))?,
            request.operator_xonly_pks,
        );
        let withdraw_params = withdraw_params_with_sig
            .clone()
            .withdrawal
            .ok_or(Status::invalid_argument("withdrawalParams is missing"))?;

        // convert rpc xonly pks to bitcoin xonly pks
        let mut operator_xonly_pks_from_rpc: Vec<XOnlyPublicKey> =
            Vec::with_capacity(operator_xonly_pks.len());
        for xonly_pk in operator_xonly_pks {
            operator_xonly_pks_from_rpc.push(xonly_pk.try_into()?);
        }

        // parse_withdrawal_sig_params is called to check if the inputs can be parsed correctly
        // and check if input sighash type is SinglePlusAnyoneCanPay
        let (withdrawal_id, _, _, _, _) =
            parser::operator::parse_withdrawal_sig_params(withdraw_params)?;

        let active_operator_xonly_pks = self.citrea_client.get_active_operators().await?;
        if active_operator_xonly_pks.is_empty() {
            return Err(Status::failed_precondition(
                "no active operators available for withdraw",
            ));
        }

        let target_operator_xonly_pks = if operator_xonly_pks_from_rpc.is_empty() {
            active_operator_xonly_pks.clone()
        } else {
            let mut seen_operator_keys = HashSet::new();
            let duplicate_operator_xonly_pks = operator_xonly_pks_from_rpc
                .iter()
                .copied()
                .filter(|xonly_pk| !seen_operator_keys.insert(*xonly_pk))
                .collect::<Vec<_>>();
            if !duplicate_operator_xonly_pks.is_empty() {
                return Err(Status::invalid_argument(format!(
                    "Duplicate operator xonly public keys in withdraw request: {duplicate_operator_xonly_pks:?}"
                )));
            }

            let invalid_operator_xonly_pks = operator_xonly_pks_from_rpc
                .iter()
                .filter(|xonly_pk| !active_operator_xonly_pks.contains(xonly_pk))
                .collect::<Vec<_>>();
            if !invalid_operator_xonly_pks.is_empty() {
                return Err(Status::invalid_argument(format!(
                    "Given xonly public key is not an active operator: invalid keys: {invalid_operator_xonly_pks:?}, active operators: {active_operator_xonly_pks:?}"
                )));
            }
            operator_xonly_pks_from_rpc.clone()
        };

        let (participating_operators, missing_operators) =
            self.get_available_participating_operators(&target_operator_xonly_pks);

        let withdraw_futures = participating_operators
            .0
            .iter()
            .map(|(operator, operator_id)| {
                let mut operator = operator.clone();
                let params = withdraw_params_with_sig.clone();
                let operator_xonly_pk = operator_id.0;
                async move {
                    let response = timed_request(WITHDRAWAL_TIMEOUT, "Withdraw request", async {
                        self.check_compatibility_with_participating_operator(OperatorId(
                            operator_xonly_pk,
                        ))
                        .await
                        .map_err(|err| Status::failed_precondition(err.to_string()))?;
                        Ok(operator.withdraw(params).await?.into_inner())
                    })
                    .await;
                    (response, operator_xonly_pk)
                }
            });

        // collect responses from operators and return them as a vector of strings
        let mut responses = futures::future::join_all(withdraw_futures).await;
        responses.extend(missing_operators.into_iter().map(|operator_xonly_pk| {
            (
                Err(BridgeError::from(Status::unavailable(
                    "active operator has no configured endpoint",
                ))),
                operator_xonly_pk,
            )
        }));
        tracing::info!(
            "Withdraw rpc completed successfully for withdrawal id: {}, operator xonly pks: {:?}, responses: {:?}",
            withdrawal_id,
            target_operator_xonly_pks
                .iter()
                .map(|pk| pk.to_string())
                .collect::<Vec<_>>(),
            responses,
        );
        Ok(Response::new(AggregatorWithdrawResponse {
            withdraw_responses: responses
                .into_iter()
                .map(|(res, xonly_pk)| match res {
                    Ok(withdraw_response) => OperatorWithrawalResponse {
                        operator_xonly_pk: Some(xonly_pk.into()),
                        response: Some(operator_withrawal_response::Response::RawTx(
                            withdraw_response,
                        )),
                    },
                    Err(e) => OperatorWithrawalResponse {
                        operator_xonly_pk: Some(xonly_pk.into()),
                        response: Some(operator_withrawal_response::Response::Error(e.to_string())),
                    },
                })
                .collect(),
        }))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    async fn internal_get_emergency_stop_tx(
        &self,
        request: Request<proto::GetEmergencyStopTxRequest>,
    ) -> Result<Response<proto::GetEmergencyStopTxResponse>, Status> {
        let inner_request = request.into_inner();
        let mut txids = Vec::with_capacity(inner_request.txids.len());
        for txid in inner_request.txids {
            txids.push(Txid::from_slice(&txid.txid).map_err(|e| {
                tonic::Status::invalid_argument(format!("Failed to parse txid: {e}"))
            })?);
        }

        let emergency_stop_txs = self.db.get_emergency_stop_txs(None, txids).await?;

        Ok(Response::new(proto::GetEmergencyStopTxResponse {
            emergency_stop_txs: emergency_stop_txs
                .into_iter()
                .map(
                    |(move_txid, encrypted_tx)| proto::EncryptedEmergencyStopTx {
                        move_txid: Some(move_txid.into()),
                        encrypted_tx,
                    },
                )
                .collect(),
        }))
    }
}

/// Builds the aggregator, starts its background tasks and serves it on `listener`.
pub async fn serve<C: CitreaClientT>(
    config: crate::config::BridgeConfig,
    listener: tokio::net::TcpListener,
) -> Result<ServerHandle, clementine_errors::BridgeError> {
    let aggregator = Aggregator::<C>::new(config.clone()).await?;
    let tasks = aggregator.start_background_tasks().await?;
    let registered = aggregator.registered_keys.clone();
    let service = crate::proto::clementine_aggregator_server::ClementineAggregatorServer::new(
        aggregator.clone(),
    )
    .max_encoding_message_size(config.grpc.max_message_size)
    .max_decoding_message_size(config.grpc.max_message_size);
    serve_grpc(
        listener,
        service,
        aggregator,
        tasks,
        "Aggregator",
        &config,
        registered,
    )
    .await
}

#[cfg(test)]
mod tests {
    use crate::actor::Actor;
    use crate::config::{ActorSettings, AggregatorConfig, EntityEndpoint};
    use crate::database::Database;
    use crate::proto;
    use crate::protocol::create::all_slashes;
    use crate::protocol::deposit::{BaseDepositData, DepositInfo, DepositType, KickoffData};
    use crate::protocol::ids::{
        KickoffConnector, KickoffId, KickoffSlot, RoundIdx, TransactionType,
    };
    use crate::protocol::signed_kickoff_ids;
    use crate::rpc::{get_client, TrustedServer};
    use crate::test::common::citrea::{MockCitreaClient, MockCitreaContractState};
    use crate::test::common::test_actors::TestActors;
    use crate::test::common::tx_utils::ensure_tx_onchain;
    use crate::test::common::*;
    use bitcoin::hashes::Hash;
    use clementine_primitives::EVMAddress;
    use eyre::Context;
    use futures::stream::{self, StreamExt};
    use std::time::Duration;
    use tokio::time::sleep;
    use tonic::Request;

    fn assert_has_fully_witnessed(
        signed_txs: &proto::SignedTxsWithType,
        tx_type: TransactionType,
        label: &str,
    ) {
        let expected = tx_type.to_string();
        let matched = signed_txs
            .signed_txs
            .iter()
            .filter(|tx| tx.transaction_type == expected)
            .any(|signed_tx| {
                let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&signed_tx.raw_tx)
                    .expect("signed tx should deserialize");
                tx.input.iter().all(|input| !input.witness.is_empty())
            });
        assert!(
            matched,
            "{label} should return a fully witnessed {tx_type:?}"
        );
    }

    type TxidsByType = Vec<(String, Vec<bitcoin::Txid>)>;

    fn txids_by_type(signed_txs: &proto::SignedTxsWithType) -> TxidsByType {
        let mut grouped = Vec::<(String, Vec<bitcoin::Txid>)>::new();
        for signed_tx in &signed_txs.signed_txs {
            let tx_type = signed_tx.transaction_type.clone();
            if tx_type.is_empty() {
                continue;
            }
            let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&signed_tx.raw_tx)
                .expect("signed tx should deserialize");
            if let Some((_, txids)) = grouped
                .iter_mut()
                .find(|(existing, _)| *existing == tx_type)
            {
                txids.push(tx.compute_txid());
            } else {
                grouped.push((tx_type, vec![tx.compute_txid()]));
            }
        }
        for (_, txids) in &mut grouped {
            txids.sort_by_key(|txid| txid.to_string());
            txids.dedup();
        }
        grouped
    }

    fn assert_equal_txids_for_shared_types(left: &TxidsByType, right: &TxidsByType, label: &str) {
        for (tx_type, left_txids) in left {
            let Some((_, right_txids)) = right
                .iter()
                .find(|(right_tx_type, _)| right_tx_type == tx_type)
            else {
                continue;
            };
            let (smaller, larger) = if left_txids.len() <= right_txids.len() {
                (left_txids, right_txids)
            } else {
                (right_txids, left_txids)
            };
            assert!(
                smaller.iter().any(|txid| larger.contains(txid)),
                "{label} should produce at least one matching {tx_type:?} txid"
            );
        }
    }

    const SIGNED_TX_RPC_CONCURRENCY: usize = 4;

    fn signed_txs_request(
        deposit_outpoint: bitcoin::OutPoint,
        operator_xonly_pk: bitcoin::XOnlyPublicKey,
        kickoff: KickoffId,
    ) -> proto::TransactionRequest {
        proto::TransactionRequest {
            deposit_outpoint: Some(deposit_outpoint.into()),
            kickoff_id: Some(KickoffData::new(operator_xonly_pk, kickoff).into()),
        }
    }

    fn expected_unspent_kickoffs(
        round: RoundIdx,
        paramset: &crate::config::protocol::ProtocolParamset,
    ) -> Vec<TransactionType> {
        let mut txs = Vec::with_capacity(
            2 * (paramset.num_kickoffs_per_round + paramset.extended_round_num_kickoffs) + 1,
        );
        for connector_idx in 0..paramset.num_kickoffs_per_round {
            txs.push(TransactionType::UnspentKickoff(
                round,
                KickoffConnector::Regular(connector_idx),
            ));
            txs.push(TransactionType::UnspentKickoff(
                round,
                KickoffConnector::Reimburse(connector_idx),
            ));
        }
        txs.push(TransactionType::UnspentKickoff(
            round,
            KickoffConnector::ExtendedRoundGenerator,
        ));
        for connector_idx in 0..paramset.extended_round_num_kickoffs {
            txs.push(TransactionType::UnspentKickoff(
                round,
                KickoffConnector::Extended(connector_idx),
            ));
            txs.push(TransactionType::UnspentKickoff(
                round,
                KickoffConnector::ExtendedReimburse(connector_idx),
            ));
        }
        txs
    }

    async fn assert_deposit_signed_txs_are_signable(
        config: &crate::config::BridgeConfig,
        rpc: &clementine_extended_rpc::ExtendedBitcoinRpc,
        actors: &TestActors<MockCitreaClient>,
        deposit_info: &DepositInfo,
        move_txid: bitcoin::Txid,
    ) {
        assert!(rpc.is_tx_on_chain(&move_txid).await.unwrap());
        register_mock_citrea_deposit_move_txid(config, rpc, actors, move_txid)
            .await
            .unwrap();
        futures::future::try_join_all((0..actors.get_num_operators()).map(|operator_index| {
            actors.ensure_operator_deposit_signatures(operator_index, move_txid)
        }))
        .await
        .unwrap();

        let paramset = config.protocol_paramset();
        assert!(
            paramset.num_signed_extended_kickoffs_per_deposit > 0,
            "this test must cover signed extended kickoff paths"
        );
        let operator_xonly_pks = actors.get_operators_xonly_pks();

        // Watchtower output is specific to an operator/setup and round, but not to the
        // requested kickoff slot. Fetch it once per combination instead of once per kickoff.
        let mut watchtower_queries = Vec::new();
        for (operator_idx, operator_xonly_pk) in operator_xonly_pks.iter().copied().enumerate() {
            for round in RoundIdx::iter(paramset.num_round_txs) {
                let request = signed_txs_request(
                    deposit_info.deposit_outpoint,
                    operator_xonly_pk,
                    KickoffId::new(round, KickoffSlot::Regular(0)),
                );
                for watchtower_idx in 0..actors.get_num_watchtowers() {
                    watchtower_queries.push((operator_idx, watchtower_idx, round, request.clone()));
                }
            }
        }
        let watchtower_signed_txs = stream::iter(watchtower_queries)
            .map(|(operator_idx, watchtower_idx, round, request)| {
                let mut watchtower = actors.get_watchtower_client_by_index(watchtower_idx);
                async move {
                    let signed_txs = watchtower
                        .internal_create_signed_txs(request)
                        .await
                        .unwrap()
                        .into_inner();
                    (operator_idx, watchtower_idx, round, signed_txs)
                }
            })
            .buffer_unordered(SIGNED_TX_RPC_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        // Disprove needs the Argo key of an invalid operator proof, so setup alone cannot
        // produce a broadcastable transaction for it here.
        for (operator_idx, watchtower_idx, round, signed_txs) in &watchtower_signed_txs {
            let label =
                format!("operator {operator_idx} watchtower {watchtower_idx} round {round}");
            let mut expected = vec![
                TransactionType::FreezeRound(*round),
                TransactionType::AssertTimeout,
            ];
            expected.extend(expected_unspent_kickoffs(*round, paramset));
            expected.extend(all_slashes(*round));
            for tx_type in expected {
                assert_has_fully_witnessed(signed_txs, tx_type, &label);
            }
        }

        let watchtower_txids = watchtower_signed_txs
            .into_iter()
            .map(|(operator_idx, watchtower_idx, round, signed_txs)| {
                (
                    operator_idx,
                    watchtower_idx,
                    round,
                    txids_by_type(&signed_txs),
                )
            })
            .collect::<Vec<_>>();

        let mut operator_queries = Vec::new();
        for (operator_idx, operator_xonly_pk) in operator_xonly_pks.iter().copied().enumerate() {
            let kickoffs =
                signed_kickoff_ids(paramset, deposit_info.deposit_outpoint, operator_xonly_pk)
                    .into_keys()
                    .collect::<Vec<_>>();
            assert!(
                kickoffs.iter().any(|kickoff| kickoff.slot.is_extended()),
                "operator {operator_idx} must cover at least one extended kickoff"
            );
            for kickoff in kickoffs {
                operator_queries.push((
                    operator_idx,
                    kickoff,
                    signed_txs_request(deposit_info.deposit_outpoint, operator_xonly_pk, kickoff),
                ));
            }
        }

        // Bound concurrency to avoid retaining every large signed transaction response at once.
        let operator_signed_txs = stream::iter(operator_queries)
            .map(|(operator_idx, kickoff, request)| {
                let mut operator = actors.get_operator_client_by_index(operator_idx);
                async move {
                    let signed_txs = operator
                        .internal_create_signed_txs(request)
                        .await
                        .unwrap()
                        .into_inner();
                    (operator_idx, kickoff, signed_txs)
                }
            })
            .buffer_unordered(SIGNED_TX_RPC_CONCURRENCY);
        tokio::pin!(operator_signed_txs);

        while let Some((operator_idx, kickoff, signed_txs)) = operator_signed_txs.next().await {
            let label = format!("operator {operator_idx} kickoff {kickoff}");
            let mut expected = vec![TransactionType::Round(kickoff.round)];
            if kickoff.slot.is_extended() {
                expected.push(TransactionType::ExtendedRound(kickoff.round));
            }
            expected.extend([
                TransactionType::ReadyToReimburse(kickoff.round),
                TransactionType::Kickoff(kickoff),
                TransactionType::EndRound(kickoff.round),
                TransactionType::Reimburse(kickoff),
                TransactionType::ChallengeTimeout(kickoff.round),
                TransactionType::DisproveTimeout(kickoff.round),
            ]);
            expected.extend(expected_unspent_kickoffs(kickoff.round, paramset));
            for tx_type in expected {
                assert_has_fully_witnessed(&signed_txs, tx_type, &label);
            }

            let signed_txids = txids_by_type(&signed_txs);
            for (_, watchtower_idx, _, watchtower_txids) in
                watchtower_txids
                    .iter()
                    .filter(|(watchtower_operator_idx, _, round, _)| {
                        *watchtower_operator_idx == operator_idx && *round == kickoff.round
                    })
            {
                let label = format!(
                    "operator {operator_idx} watchtower {watchtower_idx} kickoff {kickoff}"
                );
                assert_equal_txids_for_shared_types(&signed_txids, watchtower_txids, &label);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aggregator_deposit_txs_are_signable_and_emergency_stop_works() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();
        let actors = create_actors::<MockCitreaClient>(&config).await;
        let mut aggregator = actors.get_aggregator();

        let evm_address = EVMAddress([1u8; 20]);
        let signer = Actor::new(config.secret_key, config.protocol_paramset().network);

        let signer_xonly_pks =
            setup_aggregator_with_source_confirmation_retry(&config, rpc, &actors)
                .await
                .unwrap();
        sleep(Duration::from_secs(3)).await;

        let operator_xonly_pks = actors.get_operators_xonly_pks();
        let watchtower_xonly_pks = actors.get_watchtower_xonly_pks();
        let mut contract_state = MockCitreaContractState::new(
            config.protocol_paramset().bridge_version,
            config.security_council.clone(),
            signer_xonly_pks.clone(),
            operator_xonly_pks.clone(),
            watchtower_xonly_pks.clone(),
        );
        contract_state.active_operators = vec![operator_xonly_pks[0]];
        contract_state.active_watchtowers = watchtower_xonly_pks.clone();
        contract_state.operator_collaterals = actors
            .get_operator_collaterals()
            .await
            .unwrap()
            .into_iter()
            .collect();
        actors
            .citrea_client()
            .clone()
            .set_contract_state(contract_state)
            .await
            .unwrap();

        let deposit_address_0 = crate::protocol::deposit::DepositSpendTree::from_base_deposit(
            signer_xonly_pks.clone(),
            signer.address.as_unchecked(),
            evm_address,
            config.protocol_paramset().user_takes_after,
        )
        .and_then(|tree| tree.taproot_address(config.protocol_paramset().network))
        .unwrap()
        .0;

        let deposit_address_1 = crate::protocol::deposit::DepositSpendTree::from_base_deposit(
            signer_xonly_pks.clone(),
            signer.address.as_unchecked(),
            evm_address,
            config.protocol_paramset().user_takes_after,
        )
        .and_then(|tree| tree.taproot_address(config.protocol_paramset().network))
        .unwrap()
        .0;

        let deposit_outpoint_0 = rpc
            .send_to_address(&deposit_address_0, config.protocol_paramset().bridge_amount)
            .await
            .unwrap();
        rpc.mine_blocks(18).await.unwrap();

        let deposit_outpoint_1 = rpc
            .send_to_address(&deposit_address_1, config.protocol_paramset().bridge_amount)
            .await
            .unwrap();
        rpc.mine_blocks(18).await.unwrap();

        let deposit_info_0 = DepositInfo {
            deposit_outpoint: deposit_outpoint_0,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: signer.address.as_unchecked().clone(),
            }),
        };

        let deposit_info_1 = DepositInfo {
            deposit_outpoint: deposit_outpoint_1,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: signer.address.as_unchecked().clone(),
            }),
        };

        // The worker signs and broadcasts the first move-to-vault transaction.
        let move_txid_0 = aggregator
            .new_deposit(proto::Deposit::from(deposit_info_0.clone()))
            .await
            .unwrap()
            .into_inner()
            .try_into()
            .unwrap();
        let tracking = aggregator
            .track_deposit(proto::TrackDepositRequest {
                deposit_outpoint: Some(deposit_outpoint_0.into()),
            })
            .await
            .unwrap()
            .into_inner();
        let tracked_move_txid: bitcoin::Txid = tracking.move_txid.unwrap().try_into().unwrap();
        assert_eq!(tracked_move_txid, move_txid_0);

        rpc.mine_blocks(1).await.unwrap();
        sleep(Duration::from_secs(3)).await;
        ensure_tx_onchain(rpc, move_txid_0)
            .await
            .expect("failed to get movetx_0 on chain");
        let mut contract_state = MockCitreaContractState::new(
            config.protocol_paramset().bridge_version,
            config.security_council.clone(),
            signer_xonly_pks.clone(),
            operator_xonly_pks.clone(),
            watchtower_xonly_pks.clone(),
        );
        contract_state.active_operators = operator_xonly_pks.clone();
        contract_state.active_watchtowers = watchtower_xonly_pks;
        contract_state.operator_collaterals = actors
            .get_operator_collaterals()
            .await
            .unwrap()
            .into_iter()
            .collect();
        actors
            .citrea_client()
            .clone()
            .set_contract_state(contract_state)
            .await
            .unwrap();

        let aggregator_db = Database::new(&actors.aggregator.config).await.unwrap();
        let new_operator = operator_xonly_pks[1];
        poll_until_condition(
            async || {
                let saved_signers = aggregator_db
                    .get_aggregator_deposit_signer_saves(None, move_txid_0, new_operator)
                    .await?;
                Ok(saved_signers.len() == signer_xonly_pks.len())
            },
            None,
            None,
        )
        .await
        .wrap_err("new operator did not receive past deposit signatures")
        .unwrap();

        assert_deposit_signed_txs_are_signable(&config, rpc, &actors, &deposit_info_0, move_txid_0)
            .await;
        for operator_xonly_pk in actors.get_operators_xonly_pks() {
            let saved_signers = aggregator_db
                .get_aggregator_deposit_signer_saves(None, move_txid_0, operator_xonly_pk)
                .await
                .unwrap();
            assert_eq!(saved_signers.len(), signer_xonly_pks.len());
            assert!(signer_xonly_pks
                .iter()
                .all(|signer| saved_signers.contains(signer)));
        }
        let tracking = aggregator
            .track_deposit(proto::TrackDepositRequest {
                deposit_outpoint: Some(deposit_outpoint_0.into()),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(tracking
            .operator_reimburse_signatures
            .iter()
            .all(|status| status.complete));
        assert!(tracking.missing_move_tx_signers.is_empty());
        assert!(!tracking.signed_move_tx_hex.is_empty());

        // The worker signs and broadcasts the second move-to-vault transaction.
        let move_txid_1 = aggregator
            .new_deposit(proto::Deposit::from(deposit_info_1.clone()))
            .await
            .unwrap()
            .into_inner()
            .try_into()
            .unwrap();

        // Repeating an identical request must preserve the completed job and its move txid.
        let duplicate_move_txid: bitcoin::Txid = aggregator
            .new_deposit(proto::Deposit::from(deposit_info_1))
            .await
            .unwrap()
            .into_inner()
            .try_into()
            .unwrap();
        assert_eq!(duplicate_move_txid, move_txid_1);

        rpc.mine_blocks(1).await.unwrap();
        ensure_tx_onchain(rpc, move_txid_1)
            .await
            .expect("failed to get movetx_1 on chain");
        sleep(Duration::from_secs(3)).await;

        let move_txids = vec![move_txid_0, move_txid_1];

        tracing::debug!("Move txids: {:?}", move_txids);

        let emergency_txid = aggregator
            .internal_get_emergency_stop_tx(tonic::Request::new(proto::GetEmergencyStopTxRequest {
                txids: move_txids
                    .iter()
                    .map(|txid| proto::Txid {
                        txid: txid.to_byte_array().to_vec(),
                    })
                    .collect(),
            }))
            .await
            .unwrap()
            .into_inner();

        let decryption_priv_key =
            hex::decode("a80bc8cf095c2b37d4c6233114e0dd91f43d75de5602466232dbfcc1fc66c542")
                .expect("Failed to parse emergency stop encryption public key");
        let emergency_stop_tx: bitcoin::Transaction = bitcoin::consensus::deserialize(
            &crate::aggregator::encryption::decrypt_bytes(
                &decryption_priv_key,
                &emergency_txid.emergency_stop_txs[0].encrypted_tx,
            )
            .expect("Failed to decrypt emergency stop tx"),
        )
        .expect("Failed to deserialize");

        rpc.send_raw_transaction(&emergency_stop_tx)
            .await
            .expect("Failed to send emergency stop tx");

        let emergency_stop_txid = emergency_stop_tx.compute_txid();
        rpc.mine_blocks(1).await.unwrap();

        poll_until_condition(
            async || {
                rpc.mine_blocks(1).await.unwrap();
                Ok(rpc
                    .is_tx_on_chain(&emergency_stop_txid)
                    .await
                    .unwrap_or_default())
            },
            None,
            None,
        )
        .await
        .wrap_err_with(|| eyre::eyre!("Emergency stop tx did not land onchain"))
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aggregator_setup_records_offline_watchtower_error() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let mut actors = create_actors::<MockCitreaClient>(&config).await;

        actors
            .stop_watchtower(1)
            .await
            .expect("watchtower should stop");

        let mut response = None;
        for _ in 0..3 {
            let current_response = actors
                .get_aggregator()
                .setup(Request::new(proto::Empty {}))
                .await
                .expect("setup should keep going when one watchtower is offline")
                .into_inner();
            let has_success = current_response.pair_results.iter().any(|pair| {
                matches!(
                    &pair.result,
                    Some(proto::setup_pair_result::Result::CircuitGeneratedTxHex(_))
                )
            });
            let has_pending_source = current_response.pair_results.iter().any(|pair| {
                matches!(
                    &pair.result,
                    Some(proto::setup_pair_result::Result::Error(error))
                        if error.contains("is not finalized")
                )
            });
            response = Some(current_response);
            if has_success || !has_pending_source {
                break;
            }
            regtest
                .rpc()
                .mine_blocks(config.finality_depth.get().into())
                .await
                .expect("source finality blocks should mine");
        }
        let response = response.expect("setup response should be recorded");

        assert_eq!(
            response
                .entity_errors
                .iter()
                .filter(|entity| entity.error.contains("watchtower index 1"))
                .count(),
            1,
            "offline watchtower error was not recorded once: {:?}",
            response.entity_errors
        );
        assert!(
            response.pair_results.iter().any(|pair| matches!(
                &pair.result,
                Some(proto::setup_pair_result::Result::CircuitGeneratedTxHex(_))
            )),
            "setup did not continue with reachable watchtowers: {:?}",
            response.pair_results
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aggregator_setup_skips_disabled_watchtowers() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let actors = create_actors::<MockCitreaClient>(&config).await;

        let watchtower_xonly_pks = actors.get_watchtower_xonly_pks();
        for watchtower in &watchtower_xonly_pks {
            actors
                .citrea_client()
                .disable_watchtower(*watchtower)
                .await
                .expect("watchtower should be disabled");
        }

        let response = actors
            .get_aggregator()
            .setup(Request::new(proto::Empty {}))
            .await
            .expect("setup should report disabled watchtowers")
            .into_inner();

        assert!(response.watchtower_xonly_pks.is_empty());
        assert!(response.pair_results.is_empty());
        assert_eq!(
            response
                .entity_errors
                .iter()
                .filter(|entity| entity
                    .error
                    .contains("watchtower is not eligible for setup"))
                .count(),
            watchtower_xonly_pks.len(),
            "disabled watchtower errors were not recorded: {:?}",
            response.entity_errors
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn aggregator_start_with_offline_signer() {
        let mut config = create_test_config_with_thread_name().await;
        // Create regtest rpc
        let _regtest = create_regtest_rpc(&mut config).await;
        // A closed local port fails immediately instead of waiting for an unroutable IP timeout.
        let offline_endpoint = |byte| EntityEndpoint {
            xonly_pk: test_xonly_pk(byte),
            url: "https://127.0.0.1:1".to_string(),
        };
        config.actor = ActorSettings::Aggregator(AggregatorConfig {
            citrea_secret_key: test_citrea_secret_key(),
            signer_endpoints: vec![offline_endpoint(1)],
            watchtower_endpoints: vec![offline_endpoint(2)],
            operator_endpoints: vec![offline_endpoint(3)],
            emergency_stop_encryption_public_key: test_emergency_stop_encryption_public_key(),
            deposit_concurrency: AggregatorConfig::DEFAULT_DEPOSIT_CONCURRENCY,
            deposit_operator_concurrency: AggregatorConfig::DEFAULT_DEPOSIT_OPERATOR_CONCURRENCY,
        });
        let listener = bind_test_listener().await.unwrap();
        config.secret_key = test_aggregator_secret_key();

        let (addr, _shutdown_tx) =
            crate::aggregator::serve::<MockCitreaClient>(config.clone(), listener)
                .await
                .unwrap();

        tracing::info!("Created aggregator server on {addr}");

        let mut aggregator_client = get_client(
            &format!("https://{addr}"),
            crate::rpc::aggregator_client,
            &config.secret_key,
            &config.grpc,
            TrustedServer::Key(config.aggregator_xonly_pk),
        )
        .unwrap();

        tracing::info!("Got aggregator client");

        // vergen should work
        assert!(get_client(
            &format!("https://{addr}"),
            crate::rpc::entity_client,
            &config.secret_key,
            &config.grpc,
            TrustedServer::Key(config.aggregator_xonly_pk),
        )
        .unwrap()
        .vergen(Request::new(proto::Empty {}))
        .await
        .is_ok());

        tracing::info!("After vergen");

        // setup should keep responding and record signer failures in the setup response.
        let setup_response = aggregator_client
            .setup(Request::new(proto::Empty {}))
            .await
            .expect("setup should report signer failures without failing the RPC")
            .into_inner();
        assert!(
            setup_response
                .entity_errors
                .iter()
                .any(|entity| entity.error.contains("signer index 0")),
            "offline signer error was not recorded: {:?}",
            setup_response.entity_errors
        );

        tracing::info!("After setup");

        // aggregator should still be up even after not connecting to the signer
        // and should be able to get metrics
        tracing::info!(
            "Entity statuses: {:?}",
            aggregator_client
                .get_entity_statuses(Request::new(proto::Empty {}))
                .await
                .unwrap()
        );
    }
}
