use crate::actor::Actor;
use crate::actor::TweakCache;
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::constants::NON_EPHEMERAL_ANCHOR_AMOUNT;
use crate::database::{Database, DatabaseTransaction};
use crate::node::services::NodeServices;
use crate::node::tasks::{
    start_chain_tasks, start_citrea_checkpoint_refresh, start_metric_publisher,
    start_registered_keys_refresh, start_tx_sender,
};
use crate::operator::db::TrackedWithdrawal;
use crate::protocol::deposit::OperatorData;
use crate::protocol::deposit::{DepositData, KickoffData};
use crate::protocol::ids::{KickoffConnector, KickoffId, RoundIdx, TransactionType};
use crate::protocol::round_chain::round_chain_layout;
use crate::protocol::tx::{
    move_to_vault::{self, MoveToVaultOutput},
    payout::PayoutInput,
};
use crate::protocol::BatchName;
use crate::protocol::{KickoffSharedContext, OperatorBuildData, RoundBuildContext};
use crate::tx_signing::create_and_sign_txs;
use crate::withdrawal::resolve_withdrawal;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::SECP;

use crate::identity::registered_keys::RegisteredKeys;
use crate::node::entity_service::EntityNode;
use crate::node::metrics::{get_sync_status, timed_optional};
use crate::operator::payout_checker::{PayoutCheckerTask, PAYOUT_CHECKER_POLL_DELAY};
use crate::proto::EntityStatus;
use crate::protocol;
use crate::states::DutyTx;
use crate::task::errors::RecentTaskErrors;
use crate::task::BackgroundTasks;
use crate::utils::ScriptBufExt;
use crate::utils::TxMetadata;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Message;
use bitcoin::{taproot, Address, Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use bitcoincore_rpc::json::AddressType;
use bitcoincore_rpc::RpcApi;
use tx_builder::witness::WitnessInput;
use tx_builder::witness_material::WitnessMaterialExt;

use eyre::{eyre, Context, OptionExt};
use std::{collections::HashSet, sync::Arc};
use tonic::{async_trait, Status};

use crate::{header_chain::HeaderChainProver, tx_sender::TxSenderClient, utils::FeePayingType};

#[derive(Debug, Clone)]
pub struct Operator<C: CitreaClientT> {
    pub rpc: ExtendedBitcoinRpc,
    pub db: Database,
    pub signer: Actor,
    payout_wallet: super::OperatorPayoutWallet,
    fee_collector_address: Address,
    pub config: BridgeConfig,
    pub collateral_funding_outpoint: OutPoint,
    pub(crate) watchtower_setup_semaphore: Arc<tokio::sync::Semaphore>,
    pub tx_sender: TxSenderClient,
    pub header_chain_prover: HeaderChainProver,
    pub citrea_client: C,
    pub(crate) registered_keys: RegisteredKeys,
    pub(crate) task_errors: RecentTaskErrors,
}

impl<C> Operator<C>
where
    C: CitreaClientT,
{
    /// Starts the operator's background tasks, which run until the returned set is dropped.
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
        start_tx_sender(&mut tasks, &self.config, &self.rpc).await?;
        start_chain_tasks(
            &mut tasks,
            self.clone(),
            &self.config,
            &self.db,
            &self.rpc,
            &self.tx_sender,
            &self.header_chain_prover,
        )
        .await?;
        // Will not start a new round state machine if one for the operator already exists.
        self.track_rounds().await?;
        let payout_checker = PayoutCheckerTask::new(self.clone());
        tasks
            .spawn(PAYOUT_CHECKER_POLL_DELAY, move || {
                std::future::ready(Ok(payout_checker.clone()))
            })
            .await?;
        start_metric_publisher(&mut tasks, self.clone()).await?;
        Ok(tasks)
    }

    /// Creates a new `Operator`.
    pub async fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let operator_config = config.operator_config()?;
        let signer = Actor::new(config.secret_key, config.protocol_paramset().network);
        let fee_collector_address = operator_config
            .operator_fee_collector_address
            .clone()
            .require_network(config.protocol_paramset().network)
            .wrap_err("Operator fee collector address has the wrong Bitcoin network")?;
        let configured_collateral_outpoint = operator_config.operator_collateral_funding_outpoint;
        let NodeServices {
            config,
            rpc,
            db,
            citrea_client,
            registered_keys,
        } = NodeServices::<C>::connect(config).await?;

        let payout_wallet = super::OperatorPayoutWallet::new(&config, db.clone()).await?;
        payout_wallet
            .log_startup_status(config.protocol_paramset().bridge_amount)
            .await?;
        let tx_sender =
            TxSenderClient::new(clementine_tx_sender::TxSenderDb::from_pool(db.get_pool()));

        // Round state machines of earlier runs follow the pinned collateral.
        let pinned_collateral_outpoint = db
            .get_pinned_operator_collateral(None, signer.xonly_pk)
            .await?;
        let collateral_funding_outpoint = match (
            pinned_collateral_outpoint,
            configured_collateral_outpoint,
        ) {
            (Some(pinned), Some(configured)) if pinned != configured => {
                return Err(eyre::eyre!(
                    "This operator started on collateral {pinned}, so it cannot start on the configured collateral {configured}. Configure {pinned}, or start from a fresh operator database to move to another collateral."
                )
                .into());
            }
            (Some(pinned), _) => pinned,
            (None, Some(configured)) => configured,
            (None, None) if config.protocol_paramset().network == bitcoin::Network::Bitcoin => {
                return Err(eyre::eyre!(
                    "Operator collateral funding outpoint is not set in the configuration. \
                     To initialize the operator, send {} BTC collateral to {} and one or more exact {} BTC payout UTXOs to the derived payout address {}. \
                     After funding collateral, set OPERATOR_COLLATERAL_FUNDING_OUTPOINT to that outpoint.",
                    config.protocol_paramset().collateral_funding_amount.to_btc(),
                    signer.address,
                    config.protocol_paramset().bridge_amount.to_btc(),
                    payout_wallet.address(),
                )
                .into());
            }
            (None, None) => {
                rpc.send_to_address(
                    &signer.address,
                    config.protocol_paramset().collateral_funding_amount,
                )
                .await?
            }
        };

        let collateral_tx = rpc
            .get_tx_of_txid(&collateral_funding_outpoint.txid)
            .await
            .wrap_err("Failed to get collateral funding tx")?;
        let collateral_txout = collateral_tx
            .output
            .get(collateral_funding_outpoint.vout as usize)
            .ok_or_eyre("Invalid vout index for collateral funding tx")?;
        if collateral_txout.script_pubkey != signer.address.script_pubkey() {
            return Err(eyre::eyre!("Operator collateral funding outpoint {} has a different script pubkey than the pubkey matching to the operator's secret key. Script pubkey should correspond to taproot address with no scripts and internal key equal to the operator's xonly public key. Script pubkey in given outpoint: {:?}, Script pubkey should be: {:?}", collateral_funding_outpoint, collateral_txout.script_pubkey, signer.address.script_pubkey()).into());
        }
        if collateral_txout.value != config.protocol_paramset().collateral_funding_amount {
            return Err(eyre::eyre!("Operator collateral funding outpoint {} has a different amount than the one specified in config. Bridge collateral funding amount: {:?}, amount in given outpoint: {:?}", collateral_funding_outpoint, config.protocol_paramset().collateral_funding_amount, collateral_txout.value).into());
        }

        // Collateral is usually registered after the first start, so only a different one fails.
        match citrea_client
            .find_operator_collateral(signer.xonly_pk)
            .await
        {
            Ok(Some(registered)) if registered != collateral_funding_outpoint => {
                let mut fix = if pinned_collateral_outpoint.is_some() {
                    format!("Reset the operator database and start on the registered collateral ({registered}).")
                } else {
                    format!("Configure the registered collateral ({registered}) as OPERATOR_COLLATERAL_FUNDING_OUTPOINT.")
                };
                fix += " Verify onchain collateral data on ClementineActors first.";
                return Err(eyre::eyre!(
                    "This operator runs on collateral {collateral_funding_outpoint}, but ClementineActors registered {registered}. {fix}"
                )
                .into());
            }
            Ok(_) => {}
            // The garbled setup also rejects a mismatch, so a failed lookup does not stop startup.
            Err(err) => {
                tracing::warn!(error = %err, "Could not read the registered operator collateral");
            }
        }
        db.pin_operator_collateral(None, signer.xonly_pk, collateral_funding_outpoint)
            .await?;

        tracing::info!(
            "Operator xonly pk: {:?}, db created with name: {:?}",
            signer.xonly_pk,
            config.postgres.dbname
        );

        let header_chain_prover = HeaderChainProver::new(&config, rpc.clone(), db.clone()).await?;

        Ok(Operator {
            rpc,
            db: db.clone(),
            signer,
            payout_wallet,
            fee_collector_address,
            config,
            collateral_funding_outpoint,
            tx_sender,
            citrea_client,
            registered_keys,
            header_chain_prover,
            watchtower_setup_semaphore: Arc::new(tokio::sync::Semaphore::new(
                crate::garbled_setup::params::garbled_setup_concurrency_limit(),
            )),
            task_errors: RecentTaskErrors::default(),
        })
    }

    pub(crate) fn reimburse_address(&self) -> &Address {
        self.payout_wallet.address()
    }

    /// Creates the round state machine by adding a system event to the database
    pub async fn track_rounds(&self) -> Result<(), BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;

        crate::events::dispatch(
            &mut dbtx,
            crate::events::SystemEvent::NewOperator {
                operator_data: self.data(),
            },
        )
        .await?;
        dbtx.commit().await?;
        Ok(())
    }

    /// Checks if the withdrawal amount is within the acceptable range.
    fn is_profitable(
        input_amount: Amount,
        withdrawal_amount: Amount,
        bridge_amount_sats: Amount,
        operator_withdrawal_fee_sats: Amount,
    ) -> bool {
        // Use checked_sub to safely handle potential underflow
        let withdrawal_diff = match withdrawal_amount
            .to_sat()
            .checked_sub(input_amount.to_sat())
        {
            Some(diff) => Amount::from_sat(diff),
            None => {
                // input amount is greater than withdrawal amount, so it's profitable but doesn't make sense
                tracing::warn!(
                    "Some user gave more amount than the withdrawal amount as input for withdrawal"
                );
                return true;
            }
        };

        if withdrawal_diff > bridge_amount_sats {
            return false;
        }

        // Calculate net profit after the withdrawal using checked_sub to prevent panic
        let net_profit = match bridge_amount_sats.checked_sub(withdrawal_diff) {
            Some(profit) => profit,
            None => return false, // If underflow occurs, it's not profitable
        };

        // The anchor is paid from the gross operator return, so only the remainder
        // is available as the configured operator fee.
        // The payout CPFP fee, which the operator pays, is not subtracted. By design,
        // operator_withdrawal_fee_sats is substantially higher than any realistic payout fee.
        net_profit
            .checked_sub(NON_EPHEMERAL_ANCHOR_AMOUNT)
            .is_some_and(|collector_amount| collector_amount >= operator_withdrawal_fee_sats)
    }

    async fn queued_payout(
        &self,
        mut dbtx: Option<DatabaseTransaction<'_>>,
        withdrawal_index: u32,
    ) -> Result<Option<Transaction>, BridgeError> {
        let Some(txid) = self
            .db
            .get_operator_payout_txid(dbtx.as_deref_mut(), withdrawal_index)
            .await?
        else {
            return Ok(None);
        };
        let id = self
            .tx_sender
            .db
            .check_if_tx_exists_on_txsender(dbtx.as_deref_mut(), txid)
            .await?
            .ok_or_else(|| eyre!("queued payout {txid} is missing from TxSender"))?;
        let queued_tx = self.tx_sender.db.get_try_to_send_tx(dbtx, id).await?;
        Ok(Some(queued_tx.tx))
    }

    /// Prepares a withdrawal by:
    ///
    /// 1. Checking if the withdrawal has been made on Citrea
    /// 2. Verifying the given signature
    /// 3. Checking if the withdrawal is profitable or not
    /// 4. Reserving an exact-`bridge_amount` UTXO from the derived-key payout
    ///    wallet and queueing a fully signed zero-fee V3 parent as CPFP
    ///
    /// # Parameters
    ///
    /// - `withdrawal_idx`: Citrea withdrawal UTXO index
    /// - `in_signature`: User's signature that is going to be used for signing
    ///   withdrawal transaction input
    /// - `in_outpoint`: User's input for the payout transaction
    /// - `out_script_pubkey`: User's script pubkey which will be used
    ///   in the payout transaction's output
    /// - `out_amount`: Payout transaction output's value
    ///
    /// # Returns
    ///
    /// - Ok(Transaction) if the withdrawal checks succeed and a payout parent is queued
    /// - Err(BridgeError) if the withdrawal checks fail
    pub async fn withdraw(
        &self,
        withdrawal_index: u32,
        in_signature: taproot::Signature,
        in_outpoint: OutPoint,
        out_script_pubkey: ScriptBuf,
        out_amount: Amount,
    ) -> Result<Transaction, BridgeError> {
        tracing::info!(
            "Withdrawing with index: {}, in_signature: {:?}, in_outpoint: {:?}, out_script_pubkey: {}, out_amount: {}",
            withdrawal_index,
            in_signature,
            in_outpoint,
            out_script_pubkey,
            out_amount
        );

        if let Some(tx) = self.queued_payout(None, withdrawal_index).await? {
            return Ok(tx);
        }

        let (bridge_state, withdrawal) = resolve_withdrawal(
            &self.citrea_client,
            &self.rpc,
            &self.db,
            &self.config,
            withdrawal_index,
            in_outpoint,
            TxOut {
                value: out_amount,
                script_pubkey: out_script_pubkey,
            },
        )
        .await?;
        let move_to_vault_txid = bridge_state.move_txid;
        let vault_vout = move_to_vault::spec()
            .output_index(&MoveToVaultOutput::DepositInMove)
            .ok_or_else(|| eyre!("move-to-vault spec has no vault output"))?;
        let vault_vout =
            u32::try_from(vault_vout).wrap_err("move-to-vault output index does not fit u32")?;
        if self
            .rpc
            .get_tx_out(&move_to_vault_txid, vault_vout, Some(true))
            .await
            .wrap_err_with(|| {
                format!("Failed to query move-to-vault output {move_to_vault_txid}:{vault_vout}")
            })?
            .is_none()
        {
            return Err(Status::failed_precondition(format!(
                "Move-to-vault output {move_to_vault_txid}:{vault_vout} is missing or already spent"
            ))
            .into());
        }

        let tracked_withdrawal = TrackedWithdrawal {
            deposit_index: withdrawal_index,
            tracked_move_txid: move_to_vault_txid,
            tracked_move_l1_height: bridge_state.l1_height,
            outpoint: in_outpoint,
        };
        super::deposit_signatures::ensure_operator_deposit_signatures(
            &self.db,
            &self.config,
            move_to_vault_txid,
            &self.build_data(),
        )
        .await?;

        let operator_withdrawal_fee_sats =
            self.config.operator_config()?.operator_withdrawal_fee_sats;
        if !Self::is_profitable(
            withdrawal.input_utxo.txout.value,
            withdrawal.output_txout.value,
            self.config.protocol_paramset().bridge_amount,
            operator_withdrawal_fee_sats,
        ) {
            return Err(Status::invalid_argument("Not enough fee for operator").into());
        }
        crate::protocol::tx::payout::validate_user_withdrawal_output(
            &withdrawal.output_txout.script_pubkey,
            withdrawal.output_txout.value,
        )?;

        let user_xonly_pk = &withdrawal
            .input_utxo
            .txout
            .script_pubkey
            .try_get_taproot_pk()
            .map_err(|_| {
                Status::invalid_argument("Input utxo script pubkey is not a valid taproot script")
            })?;

        let mut dbtx = self.db.begin_transaction().await?;
        self.db.lock_operator_payout_wallet(&mut dbtx).await?;
        if let Some(tx) = self
            .queued_payout(Some(&mut dbtx), withdrawal_index)
            .await?
        {
            dbtx.commit().await?;
            return Ok(tx);
        }

        let payout_wallet_utxo = self
            .payout_wallet
            .select_utxo(&mut dbtx, self.config.protocol_paramset().bridge_amount)
            .await?;

        let mut payout_ctx = protocol::PayoutBuildContext::new(
            self.config.protocol_paramset(),
            protocol::PayoutData {
                withdrawal,
                operator_xonly_pk: self.signer.xonly_pk,
                liquidity_utxo: payout_wallet_utxo.clone(),
                payout_wallet_xonly_pk: self.payout_wallet.xonly_pk(),
                fee_collector_address: self.fee_collector_address.clone(),
            },
        );
        let mut payout_txhandler =
            crate::protocol::build_tx(&mut payout_ctx, TransactionType::Payout)?;
        payout_txhandler.fill_witness_entry(
            PayoutInput::WithdrawalUtxo.witness_input(WitnessInput::KeySpend(in_signature)),
        )?;

        let expected_sighash_type =
            payout_txhandler.sighash_type_for_input(PayoutInput::WithdrawalUtxo)?;
        if in_signature.sighash_type != expected_sighash_type {
            return Err(Status::invalid_argument(format!(
                "Invalid payout sighash type: expected {expected_sighash_type:?}, got {:?}",
                in_signature.sighash_type
            ))
            .into());
        }
        let sighash = payout_txhandler.tap_sighash_for_input(PayoutInput::WithdrawalUtxo)?;

        SECP.verify_schnorr(
            &in_signature.signature,
            &Message::from_digest(*sighash.as_byte_array()),
            user_xonly_pk,
        )
        .map_err(|_| Status::invalid_argument("Failed to verify signature received from user for payout txin. Ensure the signature uses SinglePlusAnyoneCanPay sighash type."))?;

        self.payout_wallet.sign_payout(&mut payout_txhandler)?;
        let payout_txhandler = payout_txhandler
            .ensure_fully_signed()
            .wrap_err("Payout parent is not fully signed")?;
        let signed_tx = payout_txhandler.transaction().clone();

        self.tx_sender
            .insert_try_to_send(
                &mut dbtx,
                Some(
                    TxMetadata::new(TransactionType::Payout)
                        .with_tag("operator", self.signer.xonly_pk),
                ),
                &signed_tx,
                FeePayingType::CPFP,
                None,
                &[],
            )
            .await?;

        self.db
            .insert_operator_payout(
                Some(&mut dbtx),
                tracked_withdrawal,
                payout_wallet_utxo.outpoint,
                signed_tx.compute_txid(),
            )
            .await?;
        dbtx.commit().await?;
        Ok(signed_tx)
    }

    /// Builds this kickoff's signable transactions. The caller queues them.
    pub async fn start_kickoff(
        &self,
        kickoff_id: KickoffId,
        deposit_data: DepositData,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let kickoff_data = KickoffData::new(self.signer.xonly_pk, kickoff_id);
        let deposit_outpoint = deposit_data.get_deposit_outpoint();

        let mut ctx = KickoffSharedContext::for_deposit(
            self.config.protocol_paramset(),
            self.build_data(),
            deposit_data,
        )?
        .for_kickoff(kickoff_data)?;
        let signed_txs = create_and_sign_txs(
            &self.signer,
            BatchName::OperatorPostDepositSignable {
                kickoff: kickoff_id,
            },
            self.db.clone(),
            &mut ctx,
        )
        .await?;

        Ok(signed_txs
            .into_iter()
            .filter(|(tx_type, _)| {
                matches!(
                    tx_type,
                    TransactionType::Kickoff(_) | TransactionType::Reimburse(_)
                )
            })
            .map(|(tx_type, signed_tx)| {
                DutyTx::new(
                    TxMetadata::new(tx_type)
                        .with_tag("operator", self.signer.xonly_pk)
                        .with_tag("deposit", deposit_outpoint),
                    signed_tx,
                )
            })
            .collect())
    }

    /// Builds the burn transaction for unused kickoff connectors. The caller queues it.
    pub async fn build_burn_unused_kickoff_connectors(
        &self,
        round_idx: RoundIdx,
        connectors: Vec<KickoffConnector>,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        if connectors.is_empty() {
            return Ok(Vec::new());
        }

        let burn_request = TransactionType::BurnUnusedKickoffConnectors(round_idx, connectors);
        let mut round_ctx =
            RoundBuildContext::new(self.config.protocol_paramset(), self.build_data());
        let mut txhandler = crate::protocol::build_tx(&mut round_ctx, burn_request.clone())?;

        let mut tweak_cache = TweakCache::default();
        self.signer
            .sign_schnorr(&mut txhandler, Some(&mut tweak_cache))
            .wrap_err("Failed to collect burn unused kickoff connectors tx witness materials")?;
        let txhandler = txhandler
            .ensure_fully_signed()
            .wrap_err("Failed to sign burn unused kickoff connectors tx")?;

        Ok(vec![DutyTx::new(
            TxMetadata::new(burn_request).with_tag("operator", self.signer.xonly_pk),
            txhandler.transaction().clone(),
        )])
    }

    /// Builds one collateral-round transaction. The caller queues it.
    pub(super) fn build_round_tx(
        &self,
        tx_type: TransactionType,
    ) -> Result<Vec<DutyTx>, BridgeError> {
        let mut round_ctx =
            RoundBuildContext::new(self.config.protocol_paramset(), self.build_data());
        let mut txhandler = crate::protocol::build_tx(&mut round_ctx, tx_type.clone())
            .wrap_err_with(|| format!("Failed to create {tx_type:?}"))?;

        let mut tweak_cache = TweakCache::default();
        self.signer
            .sign_schnorr(&mut txhandler, Some(&mut tweak_cache))
            .wrap_err_with(|| format!("Failed to collect {tx_type:?} witness materials"))?;
        let txhandler = txhandler
            .ensure_fully_signed()
            .wrap_err_with(|| format!("Failed to sign {tx_type:?}"))?;

        Ok(vec![DutyTx::new(
            TxMetadata::new(tx_type).with_tag("operator", self.signer.xonly_pk),
            txhandler.transaction().clone(),
        )])
    }

    fn data(&self) -> OperatorData {
        OperatorData {
            xonly_pk: self.signer.xonly_pk,
            collateral_funding_outpoint: self.collateral_funding_outpoint,
        }
    }

    /// The operator's own build identity, the only one that can pay its reimbursement outputs.
    pub(crate) fn build_data(&self) -> OperatorBuildData {
        OperatorBuildData::owning(
            self.signer.xonly_pk,
            self.collateral_funding_outpoint,
            self.reimburse_address().script_pubkey(),
        )
    }

    /// Transfers operator or payout-wallet outpoints to the Bitcoin Core wallet.
    /// Collateral and payout-wallet outpoints reserved by queued withdrawals are rejected.
    /// # Arguments
    /// - inputs: A vector of tuples, each containing an outpoint and the corresponding txout.
    /// # Returns
    /// - The signed transaction that sends the given outpoints to the operator's btc wallet address.
    pub async fn transfer_outpoints_to_wallet(
        &self,
        inputs: Vec<(OutPoint, TxOut)>,
    ) -> Result<Transaction, BridgeError> {
        if inputs.is_empty() {
            return Err(eyre!("No outpoints provided for transfer").into());
        }

        let operator_script = self.signer.address.script_pubkey();
        let payout_wallet_script = self.payout_wallet.address().script_pubkey();
        let contains_payout_wallet_input = inputs
            .iter()
            .any(|(_, txout)| txout.script_pubkey == payout_wallet_script);
        for (outpoint, txout) in &inputs {
            if txout.script_pubkey != operator_script && txout.script_pubkey != payout_wallet_script
            {
                return Err(eyre!(
                    "Outpoint {outpoint} is not controlled by the operator or payout wallet"
                )
                .into());
            }
        }

        let mut payout_wallet_dbtx = if contains_payout_wallet_input {
            let mut dbtx = self.db.begin_transaction().await?;
            self.db.lock_operator_payout_wallet(&mut dbtx).await?;
            let reserved: HashSet<OutPoint> = self
                .db
                .get_reserved_payout_wallet_outpoints(Some(&mut dbtx))
                .await?
                .into_iter()
                .collect();
            if let Some((outpoint, _)) = inputs.iter().find(|(outpoint, txout)| {
                txout.script_pubkey == payout_wallet_script && reserved.contains(outpoint)
            }) {
                return Err(
                    eyre!("Cannot transfer reserved payout-wallet outpoint {outpoint}").into(),
                );
            }
            Some(dbtx)
        } else {
            None
        };

        // check if any outpoint is a collateral outpoint
        let collateral_outpoints: HashSet<OutPoint> =
            round_chain_layout(&self.build_data(), self.config.protocol_paramset())
                .wrap_err("Failed to get all collateral outpoints")?
                .collateral_outpoints()
                .collect();
        for (outpoint, _) in inputs.iter() {
            if collateral_outpoints.contains(outpoint) {
                return Err(
                    eyre!("Cannot transfer collateral outpoint {outpoint} to wallet").into(),
                );
            }
        }

        let destination_script = self
            .rpc
            .get_new_address(None, Some(AddressType::Bech32m))
            .await
            .wrap_err("Failed to get new wallet address for transfer")?
            .require_network(self.config.protocol_paramset().network)
            .wrap_err("Failed to get new address, bitcoin rpc might not match the network")?
            .script_pubkey();

        let total_input_value = inputs.iter().try_fold(Amount::ZERO, |acc, (_, txout)| {
            acc.checked_add(txout.value)
                .ok_or_else(|| eyre!("Input values overflowed while summing"))
        })?;

        let mut output_txout = TxOut {
            value: total_input_value,
            script_pubkey: destination_script,
        };
        let transfer_signers = [&self.signer, self.payout_wallet.signer()];
        let (_, tx_weight) = crate::operator::wallet_transfer::build_signed_wallet_transfer_tx(
            &transfer_signers,
            &inputs,
            output_txout.clone(),
            self.config.protocol_paramset().network,
        )?;

        let fee_rate = self
            .rpc
            .get_fee_rate_kvb(
                self.config.protocol_paramset().network,
                self.config.tx_sender_limits.mempool_fee_rate_multiplier,
                self.config.tx_sender_limits.mempool_fee_rate_offset_sat_kvb,
                self.config.tx_sender_limits.fee_rate_hard_cap,
            )
            .await
            .wrap_err("Failed to get fee rate for transfer to wallet tx")?;

        let fee = fee_rate.fee_wu(tx_weight).ok_or_eyre(format!(
            "Fee calculation overflow in transfer to wallet, current feerate: {fee_rate}"
        ))?;

        output_txout.value = output_txout
            .value
            .checked_sub(fee)
            .ok_or_else(|| eyre!("Calculated fee exceeds total input value"))?;
        let (signed_tx, _) = crate::operator::wallet_transfer::build_signed_wallet_transfer_tx(
            &transfer_signers,
            &inputs,
            output_txout,
            self.config.protocol_paramset().network,
        )?;

        self.rpc
            .send_raw_transaction(&signed_tx)
            .await
            .wrap_err("Failed to send operator-controlled outpoints to the Bitcoin wallet")?;
        if let Some(dbtx) = payout_wallet_dbtx.take() {
            // Broadcasting is irreversible; failure to release this read-only lock must not
            // turn a successful transfer into an RPC error.
            let _ = dbtx.commit().await;
        }

        Ok(signed_tx)
    }
}

#[async_trait]
impl<C> EntityNode for Operator<C>
where
    C: CitreaClientT,
{
    fn config(&self) -> &BridgeConfig {
        &self.config
    }

    fn bitcoin_rpc(&self) -> &ExtendedBitcoinRpc {
        &self.rpc
    }

    fn tx_sender(&self) -> Option<&TxSenderClient> {
        Some(&self.tx_sender)
    }

    /// The parts run concurrently, and a part that fails or times out leaves only its own fields
    /// `None`.
    async fn current_status(&self) -> EntityStatus {
        let (sync_status, payout_wallet_status) = tokio::join!(
            get_sync_status(&self.db, &self.rpc, &self.config, &self.citrea_client),
            timed_optional(
                "payout_wallet_status",
                self.payout_wallet
                    .status(self.config.protocol_paramset().bridge_amount),
            ),
        );

        let mut status = sync_status.into_entity_status(self.task_errors.snapshot());
        if let Some(payout_wallet_status) = payout_wallet_status {
            status.payout_wallet_available_utxos =
                u64::try_from(payout_wallet_status.available_utxos).ok();
            status.payout_wallet_reserved_utxos =
                u64::try_from(payout_wallet_status.reserved_utxos).ok();
        }
        status
    }
}
