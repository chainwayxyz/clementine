mod service;

pub use service::serve;

use crate::actor::{Actor, TweakCache};
use crate::chain::operator_history::{check_operator_history, OperatorHistory, ValidKickoffs};
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::constants::NON_EPHEMERAL_ANCHOR_AMOUNT;
use crate::database::Database;
use crate::identity::registered_keys::RegisteredKeys;
use crate::node::entity_service::EntityNode;
use crate::node::metrics::get_sync_status;
use crate::node::services::NodeServices;
use crate::node::tasks::{
    start_citrea_checkpoint_refresh, start_metric_publisher, start_registered_keys_refresh,
};
use crate::proto::{EntityStatus, OrderedSignatures};
use crate::protocol::deposit::DepositData;
use crate::protocol::sighash::{create_signed_kickoffs, SignedKickoff};
use crate::protocol::tx::optimistic_payout::OptimisticPayoutInput;
use crate::protocol::OperatorBuildData;
use crate::task::errors::RecentTaskErrors;
use crate::task::BackgroundTasks;
use crate::tx_signing::{check_deposit_signature_bundle_shape, verify_deposit_signature_bundle};
use crate::utils::spawn_cpu_bound;
use crate::withdrawal::{
    build_optimistic_payout, require_aggregator_verification, resolve_withdrawal,
    OptimisticPayoutMessage,
};
use clementine_extended_rpc::ExtendedBitcoinRpc;

use alloy::primitives::Signature as PrimitiveSignature;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::taproot::{self};
use bitcoin::{Amount, ScriptBuf, XOnlyPublicKey};
use bitcoin::{OutPoint, TxOut};
use clementine_errors::BridgeError;
use eyre::Result;
use tonic::{async_trait, Status};

#[derive(Debug, Clone)]
pub struct Signer<C: CitreaClientT> {
    pub(crate) rpc: ExtendedBitcoinRpc,

    pub(crate) actor: Actor,
    pub(crate) db: Database,
    pub(crate) config: BridgeConfig,
    pub citrea_client: C,
    pub(crate) registered_keys: RegisteredKeys,
    pub(crate) task_errors: RecentTaskErrors,
    valid_kickoffs: ValidKickoffs,
}

impl<C> Signer<C>
where
    C: CitreaClientT,
{
    pub async fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        config.signer_config()?;
        let actor = Actor::new(config.secret_key, config.protocol_paramset().network);
        let NodeServices {
            config,
            rpc,
            db,
            citrea_client,
            registered_keys,
        } = NodeServices::<C>::connect(config).await?;

        Ok(Signer {
            rpc,
            actor,
            db,
            config,
            citrea_client,
            registered_keys,
            task_errors: RecentTaskErrors::default(),
            valid_kickoffs: ValidKickoffs::default(),
        })
    }

    /// Starts the signer's background tasks, which run until the returned set is dropped.
    pub(crate) async fn start_background_tasks(&self) -> Result<BackgroundTasks, BridgeError> {
        let mut tasks = BackgroundTasks::new(self.task_errors.clone());
        start_registered_keys_refresh(&mut tasks, &self.registered_keys, &self.citrea_client)
            .await?;
        start_citrea_checkpoint_refresh(
            &mut tasks,
            &self.citrea_client,
            &self.rpc,
            &self.config,
            &self.db,
        )
        .await?;
        start_metric_publisher(&mut tasks, self.clone()).await?;
        Ok(tasks)
    }

    /// Checks if the deposit data and deposit outpoint are valid for the signer set.
    ///
    /// # Arguments
    /// * `deposit_data` - The deposit data to check.
    ///
    /// # Returns
    /// * `()` if the deposit is valid, `BridgeError::InvalidDeposit` if the deposit is invalid.
    async fn is_deposit_valid(&self, deposit_data: &DepositData) -> Result<(), BridgeError> {
        if deposit_data.bridge_version != self.config.protocol_paramset().bridge_version {
            let reason = format!(
                "Deposit bridge version mismatch: expected {}, got {}",
                self.config.protocol_paramset().bridge_version,
                deposit_data.bridge_version
            );
            tracing::error!("{reason}");
            return Err(BridgeError::InvalidDeposit(reason));
        }

        crate::chain::deposit::check_deposit_output(
            &self.rpc,
            self.config.protocol_paramset(),
            deposit_data,
        )
        .await
    }

    /// Returns the active operators from ClementineActors, rejecting a set that differs from
    /// [`SignerConfig::expected_active_operators`](crate::config::SignerConfig::expected_active_operators).
    async fn get_active_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let active_operators = self.citrea_client.get_active_operators().await?;
        self.config
            .signer_config()?
            .validate_active_operators(&active_operators)?;
        Ok(active_operators)
    }

    /// Checks that the operator is active in ClementineActors and has a clean history, with the
    /// same [`check_operator_history`] a watchtower runs before its setup with the operator.
    async fn validate_operator_for_deposit(
        &self,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<OperatorBuildData, BridgeError> {
        let active_operators = self.get_active_operators().await?;
        if !active_operators.contains(&operator_xonly_pk) {
            return Err(Status::failed_precondition(format!(
                "operator {operator_xonly_pk} is not active in ClementineActors"
            ))
            .into());
        }
        let collateral_funding_outpoint = self
            .citrea_client
            .get_operator_collateral(operator_xonly_pk)
            .await?;
        let operator =
            OperatorBuildData::presigning(operator_xonly_pk, collateral_funding_outpoint);
        match check_operator_history(
            &self.rpc,
            &self.citrea_client,
            &self.config,
            &operator,
            &self.valid_kickoffs,
        )
        .await?
        {
            OperatorHistory::Clean => Ok(operator),
            OperatorHistory::Rejected(reason) => Err(Status::failed_precondition(reason).into()),
            // Signing waits for no light client. Watchtowers judge these kickoffs once they can,
            // and the bridge does not rely on this check.
            OperatorHistory::Undecided(reason) => {
                tracing::warn!(%operator_xonly_pk, reason, "signing with an operator history that is not fully checked");
                Ok(operator)
            }
        }
    }

    /// Refuses the deposit when one of its canonical kickoffs is already on chain or in the
    /// mempool.
    ///
    /// Releasing the signature would pay the vault immediately. Only the operator can sign its own
    /// canonical kickoff, so checking the mempool cannot be griefed by another party. One
    /// `gettxspendingprevout` covers every signed connector. This also covers an unfinalized
    /// kickoff in the current open round, where [`Self::validate_operator_for_deposit`] proceeds
    /// on [`OperatorHistory::Clean`].
    async fn reject_existing_canonical_kickoff(
        &self,
        operator_xonly_pk: XOnlyPublicKey,
        kickoffs: &[SignedKickoff],
    ) -> Result<(), BridgeError> {
        let outpoints = kickoffs
            .iter()
            .map(|kickoff| kickoff.connector)
            .collect::<Vec<_>>();
        let spenders = self.rpc.spenders_including_mempool(&outpoints).await?;
        if let Some(kickoff) = kickoffs.iter().find(|kickoff| kickoff.is_seen(&spenders)) {
            return Err(Status::failed_precondition(format!(
                "operator {operator_xonly_pk} canonical kickoff {} for this deposit is already on chain or in the mempool ({})",
                kickoff.kickoff_id, kickoff.txid
            ))
            .into());
        }
        Ok(())
    }

    async fn validate_and_store_deposit_data(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        self.config
            .validate_security_council_matches_config(&deposit_data.security_council)?;
        self.citrea_client
            .validate_deposit_contract_state(deposit_data)
            .await?;
        self.is_deposit_valid(deposit_data).await?;
        self.db
            .insert_deposit_data_if_not_exists(None, deposit_data, self.config.protocol_paramset())
            .await?;
        Ok(())
    }

    pub async fn sign_deposit(
        &self,
        deposit_data: DepositData,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<OrderedSignatures, BridgeError> {
        self.validate_and_store_deposit_data(&deposit_data).await?;
        let operator = self
            .validate_operator_for_deposit(operator_xonly_pk)
            .await?;

        let config = self.config.clone();
        let kickoffs =
            spawn_cpu_bound(move || create_signed_kickoffs(&config, deposit_data, operator))
                .await?;
        self.reject_existing_canonical_kickoff(operator_xonly_pk, &kickoffs)
            .await?;

        let actor = self.actor.clone();
        let signatures = spawn_cpu_bound(move || {
            let mut tweak_cache = TweakCache::default();
            kickoffs
                .into_iter()
                .map(|kickoff| {
                    actor
                        .sign_with_tweak_data(
                            kickoff.reimburse_sighash.sighash,
                            kickoff.reimburse_sighash.tweak_data,
                            Some(&mut tweak_cache),
                        )
                        .map(|signature| signature.serialize().to_vec())
                })
                .collect()
        })
        .await?;
        Ok(OrderedSignatures { signatures })
    }

    /// Verifies and stores one operator's deposit signature bundle.
    ///
    /// `bundle` holds every signer's signature per sighash, in deposit signer order.
    pub async fn save_deposit_sigs(
        &self,
        deposit_data: DepositData,
        operator_xonly_pk: XOnlyPublicKey,
        bundle: OrderedSignatures,
    ) -> Result<(), BridgeError> {
        // The bundle stays in memory across the awaits below, and a request of empty signatures
        // decodes to 12 times its size, so reject a bundle of the wrong shape first.
        check_deposit_signature_bundle_shape(&self.config, &deposit_data, &bundle)?;
        self.validate_and_store_deposit_data(&deposit_data).await?;

        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let expected_bundle_count = self
            .config
            .get_num_required_total_signer_sigs_for_operator(&deposit_data);
        if let Some(existing) = self
            .db
            .get_deposit_signature_bundle(None, move_txid, operator_xonly_pk)
            .await?
        {
            if existing.signatures.len() == expected_bundle_count {
                return Ok(());
            }
            return Err(eyre::eyre!(
                "stored deposit signature bundle for move tx {move_txid} and operator {operator_xonly_pk} is incomplete: expected {expected_bundle_count}, got {}",
                existing.signatures.len()
            )
            .into());
        }

        let collateral_funding_outpoint = self
            .citrea_client
            .get_operator_collateral(operator_xonly_pk)
            .await?;
        let config = self.config.clone();
        let operator =
            OperatorBuildData::presigning(operator_xonly_pk, collateral_funding_outpoint);
        let bundle = spawn_cpu_bound(move || {
            verify_deposit_signature_bundle(&config, deposit_data, operator, &bundle)
                .map(|()| bundle)
        })
        .await?;

        self.db
            .insert_deposit_signature_bundle_if_not_exists(
                None,
                move_txid,
                operator_xonly_pk,
                bundle,
            )
            .await?;
        Ok(())
    }

    pub async fn finalize_deposit(
        &self,
        deposit_data: DepositData,
    ) -> Result<(Vec<u8>, Vec<u8>), BridgeError> {
        self.validate_and_store_deposit_data(&deposit_data).await?;
        let move_txid = deposit_data.calc_move_txid(self.config.protocol_paramset())?;
        let active_operators = self.get_active_operators().await?;
        if active_operators.is_empty() {
            return Err(eyre::eyre!(
                "cannot finalize deposit {move_txid}: no active operators in ClementineActors"
            )
            .into());
        }
        let expected_bundle_count = self
            .config
            .get_num_required_total_signer_sigs_for_operator(&deposit_data);
        for operator_xonly_pk in active_operators {
            if !self
                .db
                .has_complete_deposit_signature_bundle(
                    None,
                    move_txid,
                    operator_xonly_pk,
                    expected_bundle_count,
                )
                .await?
            {
                return Err(BridgeError::MissingDepositSignatures {
                    move_txid,
                    operator_xonly_pk,
                });
            }
        }

        // Derived from the deposit data this signer validated above, not from anything the
        // requester sent, so the barrier checks before this point still govern what gets signed.
        let sighashes = deposit_data.finalization_sighashes(self.config.protocol_paramset())?;

        Ok((
            self.actor
                .sign_script_path(sighashes.move_to_vault)
                .serialize()
                .to_vec(),
            self.actor
                .sign_script_path(sighashes.emergency_stop)
                .serialize()
                .to_vec(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn sign_optimistic_payout(
        &self,
        deposit_id: u32,
        input_signature: taproot::Signature,
        input_outpoint: OutPoint,
        output_script_pubkey: ScriptBuf,
        output_amount: Amount,
        verification_signature: Option<PrimitiveSignature>,
    ) -> Result<Signature, BridgeError> {
        // check for some standard script pubkeys
        crate::protocol::tx::payout::validate_user_withdrawal_output(
            &output_script_pubkey,
            output_amount,
        )?;

        require_aggregator_verification::<OptimisticPayoutMessage>(
            &self.config,
            deposit_id,
            input_signature,
            input_outpoint,
            &output_script_pubkey,
            output_amount,
            verification_signature,
        )?;

        // amount in move_tx is exactly the bridge amount
        let paramset = self.config.protocol_paramset();
        if output_amount > paramset.bridge_amount - NON_EPHEMERAL_ANCHOR_AMOUNT {
            return Err(Status::invalid_argument(format!(
                "Output amount is greater than the bridge amount: {} > {}",
                output_amount,
                paramset.bridge_amount - NON_EPHEMERAL_ANCHOR_AMOUNT
            ))
            .into());
        }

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
        let (_, opt_payout_txhandler) = build_optimistic_payout(
            &self.db,
            paramset,
            bridge_state.move_txid,
            withdrawal,
            input_signature,
        )
        .await?;
        // txin at index 1 is deposited utxo in movetx
        let sighash =
            opt_payout_txhandler.tap_sighash_for_input(OptimisticPayoutInput::DepositInMove)?;

        Ok(self.actor.sign_script_path(sighash))
    }
}

#[async_trait]
impl<C> EntityNode for Signer<C>
where
    C: CitreaClientT,
{
    fn config(&self) -> &BridgeConfig {
        &self.config
    }

    fn bitcoin_rpc(&self) -> &ExtendedBitcoinRpc {
        &self.rpc
    }

    fn tx_sender(&self) -> Option<&crate::tx_sender::TxSenderClient> {
        None
    }

    async fn current_status(&self) -> EntityStatus {
        get_sync_status(&self.db, &self.rpc, &self.config, &self.citrea_client)
            .await
            .into_entity_status(self.task_errors.snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_chain::HeaderChainProver;
    use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};
    use crate::withdrawal::{recover_address_from_ecdsa_signature, OperatorWithdrawalMessage};
    use bitcoin::hashes::Hash;
    use bitcoin::Block;

    use std::str::FromStr;

    #[tokio::test]
    async fn test_database_operations_idempotency() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();

        let db = Database::new(&config).await.unwrap();
        let prover = HeaderChainProver::new(&config, rpc, db.clone())
            .await
            .unwrap();

        // Test header chain prover save operation idempotency
        let test_block = Block {
            header: bitcoin::block::Header {
                version: bitcoin::block::Version::ONE,
                prev_blockhash: bitcoin::BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1234567890,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: 12345,
            },
            txdata: vec![], // empty transactions
        };

        // First save
        let mut dbtx1 = db.begin_transaction().await.unwrap();
        let result1 = prover
            .save_unproven_header(Some(&mut dbtx1), test_block.header, 100u32)
            .await;
        assert!(result1.is_ok(), "First save should succeed");
        dbtx1.commit().await.unwrap();

        // Second save with same data should be idempotent
        let mut dbtx2 = db.begin_transaction().await.unwrap();
        let result2 = prover
            .save_unproven_header(Some(&mut dbtx2), test_block.header, 100u32)
            .await;
        assert!(result2.is_ok(), "Second save should succeed (idempotent)");
        dbtx2.commit().await.unwrap();
    }

    #[tokio::test]
    async fn test_recover_address_from_signature() {
        let input_signature = taproot::Signature::from_slice(&hex::decode("e8b82defd5e7745731737d210ad3f649541fd1e3173424fe6f9152b11cf8a1f9e24a176690c2ab243fb80ccc43369b2aba095b011d7a3a7c2a6953ef6b10264300").unwrap())
		.unwrap();
        let input_outpoint = OutPoint::from_str(
            "0000000000000000000000000000000000000000000000000000000000000000:0",
        )
        .unwrap();
        let output_script_pubkey =
            ScriptBuf::from_hex("0000000000000000000000000000000000000000000000000000000000000000")
                .unwrap();
        let output_amount = Amount::from_sat(1000000000000000000);
        let deposit_id = 1;

        let opt_payout_sig = PrimitiveSignature::from_str("0x165b7303ffe40149e297be9f1112c1484fcbd464bec26036e5a6142da92249ed7de398295ecac9e41943e326d44037073643a89049177b43c4a09f98787eafa91b")
		.unwrap();
        let address = recover_address_from_ecdsa_signature::<OptimisticPayoutMessage>(
            deposit_id,
            input_signature,
            input_outpoint,
            output_script_pubkey.clone(),
            output_amount,
            opt_payout_sig,
        )
        .unwrap();
        assert_eq!(
            address,
            alloy::primitives::Address::from_str("0x281df03154e98484B786EDEf7EfF592a270F1Fb1")
                .unwrap()
        );

        let op_withdrawal_sig = PrimitiveSignature::from_str("0xe540662d2ea0aeb29adeeb81a824bcb00e3d2a51d2c28e3eab6305168904e4cb7549e5abe78a91e58238a3986a5faf2ca9bbaaa79e0d0489a96ee275f7db9b111c")
				.unwrap();
        let address = recover_address_from_ecdsa_signature::<OperatorWithdrawalMessage>(
            deposit_id,
            input_signature,
            input_outpoint,
            output_script_pubkey.clone(),
            output_amount,
            op_withdrawal_sig,
        )
        .unwrap();
        assert_eq!(
            address,
            alloy::primitives::Address::from_str("0x281df03154e98484B786EDEf7EfF592a270F1Fb1")
                .unwrap()
        );

        // using OperatorWithdrawalMessage signature for OptimisticPayoutMessage should fail
        let address = recover_address_from_ecdsa_signature::<OptimisticPayoutMessage>(
            deposit_id,
            input_signature,
            input_outpoint,
            output_script_pubkey,
            output_amount,
            op_withdrawal_sig,
        )
        .unwrap();
        assert_ne!(
            address,
            alloy::primitives::Address::from_str("0x281df03154e98484B786EDEf7EfF592a270F1Fb1")
                .unwrap()
        );
    }
}
