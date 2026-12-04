use crate::actor::Actor;
use crate::citrea::{CitreaClient, CitreaClientT};
use crate::proto::Deposit;
use crate::protocol::deposit::{BaseDepositData, DepositInfo, DepositType};
use crate::test::common::citrea::{
    create_citrea_e2e_bitcoin_rpcs, get_bridge_params,
    get_new_withdrawal_utxo_and_register_to_citrea, register_replacement_deposits_to_citrea,
    start_citrea, update_config_with_citrea_e2e_values, CitreaE2EData, WithdrawalPayouts,
    CITREA_E2E_LCP_START_HEIGHT, SECRET_KEYS,
};
use crate::test::common::clementine_utils::{
    end_round_after_kickoffs_are_finalized, payout_and_start_kickoff,
    reimburse_with_optimistic_payout, start_round_and_burn_regular_kickoffs,
};
use crate::test::common::mining::TestRpcExtensions;
use crate::test::common::tx_utils::ensure_outpoint_spent_while_synced;
use crate::test::common::{
    create_actors, create_test_config_with_thread_name, get_deposit_address,
    run_citrea_e2e_deposits, run_single_deposit, run_single_replacement_deposit,
};
use crate::utils::initialize_logger;
use async_trait::async_trait;
use bitcoin::secp256k1::SecretKey;
use bitcoincore_rpc::RpcApi;
use citrea_e2e::config::LightClientProverConfig;
use citrea_e2e::node::NodeKind;
use citrea_e2e::{
    config::{BitcoinConfig, SequencerConfig, TestCaseConfig},
    framework::TestFramework,
    test_case::{TestCase, TestCaseRunner},
};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::{EVMAddress, RoundIdx, SECP};
use std::collections::HashMap;
use std::marker::PhantomData;

struct IndexedWithdrawal {
    index: u32,
    payouts: WithdrawalPayouts,
}

trait DepositAndWithdrawCase: Send + Sync + 'static {
    const EXTENDED_ROUND_REIMBURSEMENT: bool;
    const ACCEPT_NON_STANDARD_TXS: bool;
}

struct FullDepositAndWithdraw;

impl DepositAndWithdrawCase for FullDepositAndWithdraw {
    const EXTENDED_ROUND_REIMBURSEMENT: bool = false;
    const ACCEPT_NON_STANDARD_TXS: bool = false;
}

struct ExtendedRoundReimbursement;

impl DepositAndWithdrawCase for ExtendedRoundReimbursement {
    const EXTENDED_ROUND_REIMBURSEMENT: bool = true;
    const ACCEPT_NON_STANDARD_TXS: bool = true;
}

struct CitreaDepositAndWithdrawE2E<C>(PhantomData<C>);

impl<C> CitreaDepositAndWithdrawE2E<C> {
    fn new() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<C: DepositAndWithdrawCase> TestCase for CitreaDepositAndWithdrawE2E<C> {
    fn bitcoin_config() -> BitcoinConfig {
        let extra_args = if C::ACCEPT_NON_STANDARD_TXS {
            vec!["-acceptnonstdtxn=1"]
        } else {
            vec![]
        };
        crate::test::e2e_bitcoin_config(extra_args)
    }

    fn test_config() -> TestCaseConfig {
        crate::test::e2e_citrea_config(TestCaseConfig {
            with_sequencer: true,
            with_batch_prover: true,
            with_light_client_prover: true,
            with_full_node: true,
            n_nodes: HashMap::from([(NodeKind::Bitcoin, 2)]),
            ..Default::default()
        })
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            bridge_initialize_params: get_bridge_params(),
            ..Default::default()
        }
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: CITREA_E2E_LCP_START_HEIGHT,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(CITREA_E2E_LCP_START_HEIGHT)
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> citrea_e2e::Result<()> {
        tracing::info!("Starting Citrea");

        let (sequencer, full_node, lc_prover, batch_prover, bitcoin_nodes) =
            start_citrea(Self::sequencer_config(), f).await?;
        crate::test::common::mark_citrea_e2e_test_started();

        let mut config = create_test_config_with_thread_name().await;

        let lc_prover = lc_prover.unwrap();
        let batch_prover = batch_prover.unwrap();

        update_config_with_citrea_e2e_values(
            &mut config,
            bitcoin_nodes.get(0).expect("There is a bitcoin node"),
            sequencer,
            Some((
                lc_prover.config.rollup.rpc.bind_host.as_str(),
                lc_prover.config.rollup.rpc.bind_port,
            )),
        )
        .await?;

        tracing::info!(
            "config bitcoin rpc data: url: {}, user: {:?},
            citrea rpc url: {},",
            config.bitcoin_rpc.url,
            config.bitcoin_rpc.user,
            config.citrea_rpc_url,
        );

        let rpc =
            ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None).await?;

        let citrea_client = CitreaClient::new(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            Some(SECRET_KEYS[0].to_string().parse().unwrap()),
            config.citrea_request_timeout,
            config.citrea_max_fee_per_gas,
        )
        .await
        .unwrap();

        if C::EXTENDED_ROUND_REIMBURSEMENT {
            // More than the regular kickoffs, so the operator opens the extended round once a
            // kickoff request finds the regular kickoffs taken.
            let paramset = config.protocol_paramset();
            config.operator_config_mut().end_round_after_num_kickoffs =
                paramset.num_kickoffs_per_round + paramset.extended_round_num_kickoffs;
        }
        let mut actors = create_actors::<CitreaClient>(&config).await;
        let bitcoin_rpcs = create_citrea_e2e_bitcoin_rpcs(&rpc, bitcoin_nodes).await?;

        let citrea_e2e_data = CitreaE2EData {
            sequencer,
            full_node,
            lc_prover,
            batch_prover,
            bitcoin_nodes,
            bitcoin_rpcs,
            config: config.clone(),
            citrea_client: &citrea_client,
            rpc: &rpc,
        };

        if C::EXTENDED_ROUND_REIMBURSEMENT {
            run_extended_round_reimbursement(&mut config, &actors, &citrea_e2e_data).await?;
            return Ok(());
        }

        // do 2 deposits
        let (_deposit_infos, move_txids, _deposit_blockhashs, _) =
            run_citrea_e2e_deposits(&mut config, 2, &actors, &citrea_e2e_data).await?;

        let mut withdrawal_index: u32 = 0;

        tracing::info!(
            "Deposit ending block_height: {:?}",
            rpc.get_block_count().await?
        );

        let mut withdrawal_infos = Vec::new();

        tracing::info!("Mining withdrawal utxos");
        for payouts in
            get_new_withdrawal_utxo_and_register_to_citrea(&move_txids, &citrea_e2e_data, &actors)
                .await
        {
            withdrawal_infos.push(IndexedWithdrawal {
                index: withdrawal_index,
                payouts,
            });
            withdrawal_index += 1;
        }

        tracing::info!("Mining withdrawal utxos done");

        let mut reimburse_connectors = Vec::new();

        // withdraw one with a kickoff with operator 0
        let (op0_db, op0_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;

        tracing::info!("Paying and challenging withdrawal 0");
        reimburse_connectors.push(
            payout_and_start_kickoff(
                actors.get_operator_client_by_index(0),
                op0_xonly_pk,
                &op0_db,
                withdrawal_infos[0].index,
                &withdrawal_infos[0].payouts.withdrawal_outpoint,
                &withdrawal_infos[0].payouts.operator.output,
                &withdrawal_infos[0].payouts.operator.signature,
                &citrea_e2e_data,
                &actors,
            )
            .await,
        );

        tracing::info!("Disabling and stopping watchtower 1 before replacing it");
        let removed_watchtower_xonly_pk = actors
            .get_watchtower_by_index(1)
            .expect("watchtower 1 must exist")
            .secret_key
            .public_key(&SECP)
            .x_only_public_key()
            .0;
        actors
            .disable_clementine_watchtower(&citrea_client, sequencer, removed_watchtower_xonly_pk)
            .await
            .unwrap();
        actors.remove_watchtower(1).await.unwrap();

        tracing::info!("Adding a signer, operator, and replacement watchtower independently");
        let new_signer_key = SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng());
        let new_operator_key = SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng());
        let new_watchtower_key = SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng());
        actors.add_signer(new_signer_key).await.unwrap();
        actors.add_operator(new_operator_key, None).await.unwrap();
        actors.add_watchtower(new_watchtower_key).await.unwrap();

        actors
            .sync_bridge_signers(&citrea_client, config.protocol_paramset(), sequencer)
            .await
            .unwrap();
        citrea_client
            .sync_clementine_actor_candidates_with_e2e_commit(
                actors.get_operator_collaterals().await.unwrap(),
                actors.get_watchtower_xonly_pks(),
                sequencer,
            )
            .await
            .unwrap();
        citrea_client
            .set_clementine_signing_pause_with_e2e_commit(true, sequencer)
            .await
            .unwrap();

        let (deposit_address, _) =
            get_deposit_address(&config, EVMAddress([1; 20]), actors.get_signer_xonly_pks())
                .unwrap();
        let pending_setup_outpoint = rpc
            .send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
            .await
            .unwrap();
        rpc.mine_blocks_while_synced(1, &actors, Some(&citrea_e2e_data))
            .await
            .unwrap();
        let deposit_before_setup = DepositInfo {
            deposit_outpoint: pending_setup_outpoint,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address: EVMAddress([1; 20]),
                recovery_taproot_address: Actor::new(
                    config.secret_key,
                    config.protocol_paramset().network,
                )
                .address
                .as_unchecked()
                .clone(),
            }),
        };
        let deposit_error = actors
            .get_aggregator()
            .new_deposit(Deposit::from(deposit_before_setup))
            .await
            .expect_err("deposit unexpectedly succeeded while actor signing was paused");
        assert!(
            deposit_error
                .message()
                .contains("ClementineActors signing is paused"),
            "deposit failed for an unexpected reason: {deposit_error}"
        );

        // do 3 more deposits; this runs setup with source-confirmation retries.
        tracing::info!("Running 3 more deposits");
        let (_new_deposit_infos, new_move_txids, _deposit_blockhashs, _signer_xonly_pks) =
            run_citrea_e2e_deposits(&mut config, 3, &actors, &citrea_e2e_data).await?;

        tracing::info!("3 more deposits done, doing 3 more withdrawals");
        // do 3 more withdrawals
        let new_operator_index = actors.operator_next_index - 1;
        for payouts in get_new_withdrawal_utxo_and_register_to_citrea(
            &new_move_txids,
            &citrea_e2e_data,
            &actors,
        )
        .await
        {
            withdrawal_infos.push(IndexedWithdrawal {
                index: withdrawal_index,
                payouts,
            });
            withdrawal_index += 1;
        }

        // do 1 kickoff with one of the new deposits using the new operator
        let (new_operator_db, new_operator_xonly_pk) = actors
            .get_operator_db_and_xonly_pk_by_index(new_operator_index)
            .await;

        reimburse_connectors.push(
            payout_and_start_kickoff(
                actors.get_operator_client_by_index(new_operator_index),
                new_operator_xonly_pk,
                &new_operator_db,
                withdrawal_infos[2].index,
                &withdrawal_infos[2].payouts.withdrawal_outpoint,
                &withdrawal_infos[2].payouts.operator.output,
                &withdrawal_infos[2].payouts.operator.signature,
                &citrea_e2e_data,
                &actors,
            )
            .await,
        );

        // do 2 optimistic payouts, 1 with old 1 with new deposit, they should both work as all signers that
        // signed them still exist
        tracing::info!("Doing optimistic payout with old deposit");
        reimburse_with_optimistic_payout(
            &actors,
            withdrawal_infos[1].index,
            &withdrawal_infos[1].payouts.withdrawal_outpoint,
            &withdrawal_infos[1].payouts.optimistic.output,
            &withdrawal_infos[1].payouts.optimistic.signature,
            &citrea_e2e_data,
            move_txids[1],
        )
        .await
        .unwrap();

        tracing::info!("Doing optimistic payout with new deposit");
        reimburse_with_optimistic_payout(
            &actors,
            withdrawal_infos[3].index,
            &withdrawal_infos[3].payouts.withdrawal_outpoint,
            &withdrawal_infos[3].payouts.optimistic.output,
            &withdrawal_infos[3].payouts.optimistic.signature,
            &citrea_e2e_data,
            new_move_txids[1],
        )
        .await
        .unwrap();

        // save the old signer set, then remove signer 2
        let old_signer_xonly_pks = actors.get_signer_xonly_pks();
        tracing::info!("Removing signer 2");
        actors.remove_signer(2).await.unwrap();

        actors
            .sync_bridge_signers(&citrea_client, config.protocol_paramset(), sequencer)
            .await
            .unwrap();

        // try an optimistic payout, should fail because a signer that signed the withdrawal was removed
        tracing::info!("Trying optimistic payout with removed signer, should fail");
        let _ = reimburse_with_optimistic_payout(
            &actors,
            withdrawal_infos[4].index,
            &withdrawal_infos[4].payouts.withdrawal_outpoint,
            &withdrawal_infos[4].payouts.optimistic.output,
            &withdrawal_infos[4].payouts.optimistic.signature,
            &citrea_e2e_data,
            new_move_txids[2],
        )
        .await
        .unwrap_err();

        // replace the deposit
        tracing::info!("Replacing deposit");
        let (_replacement_deposit_info, replacement_move_txid, _replacement_deposit_blockhash) =
            run_single_replacement_deposit(
                &mut config,
                &rpc,
                new_move_txids[2],
                &actors,
                old_signer_xonly_pks,
            )
            .await
            .unwrap();

        tracing::info!("Registering replacement deposit to Citrea");
        register_replacement_deposits_to_citrea(
            &citrea_e2e_data,
            &[(replacement_move_txid, withdrawal_infos[4].index)],
            &actors,
        )
        .await
        .unwrap();

        // The replacement is finalized through the LCP before this returns.
        tracing::info!("Reimbursing with optimistic payout for the replacement deposit");
        reimburse_with_optimistic_payout(
            &actors,
            withdrawal_infos[4].index,
            &withdrawal_infos[4].payouts.withdrawal_outpoint,
            &withdrawal_infos[4].payouts.optimistic.output,
            &withdrawal_infos[4].payouts.optimistic.signature,
            &citrea_e2e_data,
            replacement_move_txid,
        )
        .await
        .unwrap();

        // wait for all past kickoff reimburse connectors to be spent
        tracing::info!("Waiting for all past kickoff reimburse connectors to be spent");
        for reimburse_connector in reimburse_connectors.iter() {
            ensure_outpoint_spent_while_synced(
                &rpc,
                *reimburse_connector,
                &actors,
                Some(&citrea_e2e_data),
            )
            .await
            .unwrap();
        }

        // Disable the operator on-chain before stopping its local actor. Historical operator
        // records remain available for old deposits, but the key can never become active again.
        tracing::info!("Disabling and stopping operator 1");
        let op1_xonly_pk = actors
            .get_operator_by_index(1)
            .expect("operator 1 must exist")
            .secret_key
            .public_key(&SECP)
            .x_only_public_key()
            .0;
        actors
            .disable_clementine_operator(&citrea_client, citrea_e2e_data.sequencer, op1_xonly_pk)
            .await
            .unwrap();
        actors.remove_operator(1).await.unwrap();
        actors
            .sync_clementine_active_actors(&citrea_client, citrea_e2e_data.sequencer)
            .await
            .unwrap();

        // Deposits continue with the remaining active operators.
        assert!(
            run_single_deposit::<CitreaClient>(&mut config, rpc.clone(), None, &actors, None)
                .await
                .is_ok()
        );

        Ok(())
    }
}

/// Runs one payout and reimbursement after externally forcing the kickoff into an extended slot.
async fn run_extended_round_reimbursement(
    config: &mut crate::config::BridgeConfig,
    actors: &crate::test::common::test_actors::TestActors<CitreaClient>,
    e2e: &CitreaE2EData<'_>,
) -> citrea_e2e::Result<()> {
    let (deposit_infos, move_txids, _, _) = run_citrea_e2e_deposits(config, 1, actors, e2e).await?;
    let deposit_info = deposit_infos.first().expect("one deposit must be created");
    let move_txid = *move_txids.first().expect("one move txid must be created");
    actors
        .ensure_operator_deposit_signatures(0, move_txid)
        .await?;

    let withdrawal = get_new_withdrawal_utxo_and_register_to_citrea(&move_txids, e2e, actors)
        .await
        .into_iter()
        .next()
        .expect("one withdrawal must be created");

    let round = RoundIdx::new(0);
    let extended_round_txid = start_round_and_burn_regular_kickoffs(
        config,
        e2e.rpc,
        actors,
        Some(e2e),
        deposit_info.deposit_outpoint,
        round,
    )
    .await
    .unwrap();

    let (operator_db, operator_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let reimburse_connector = payout_and_start_kickoff(
        actors.get_operator_client_by_index(0),
        operator_xonly_pk,
        &operator_db,
        0,
        &withdrawal.withdrawal_outpoint,
        &withdrawal.operator.output,
        &withdrawal.operator.signature,
        e2e,
        actors,
    )
    .await;

    let kickoff_tx = e2e
        .rpc
        .get_raw_transaction(&reimburse_connector.txid, None)
        .await?;
    assert_eq!(
        kickoff_tx.input[0].previous_output.txid, extended_round_txid,
        "kickoff must spend a connector from the forced extended round"
    );

    // The operator waits for more kickoffs than this round gets, so explicitly finish it.
    // The helper first waits for the kickoff spend to be finalized and reflected in the round
    // state, otherwise ending the round can try to burn the connector this kickoff consumed.
    end_round_after_kickoffs_are_finalized(
        actors.get_operator_client_by_index(0),
        e2e.rpc,
        actors,
        Some(e2e),
    )
    .await?;

    // The previous extended kickoff automatically opens the next extended round.
    ensure_outpoint_spent_while_synced(e2e.rpc, reimburse_connector, actors, Some(e2e))
        .await
        .unwrap();

    Ok(())
}

/// Tests the complete deposit and withdrawal flow between Bitcoin and Citrea networks.
///
/// # Arrange
/// * Sets up Citrea infrastructure (sequencer, prover, DA layer)
/// * Configures bridge parameters and connects to Bitcoin regtest
/// * At first there are 2 operators; 0 and 1, and 4 signers; 0, 1, 2, 3
///
/// # Act
/// * Executes 2 deposits 0 and 1 from Bitcoin to Citrea
/// * Creates 2 withdrawal utxos and registers them to Citrea, no payout performed yet
/// * Operator 0 pays and starts the kickoff for deposit 0
/// * An old watchtower is disabled and stopped.
/// * A signer, operator, and replacement watchtower are added independently
/// * 3 new deposits are performed; 2, 3, 4
/// * Operator 2 pays and starts the kickoff for deposit 2
/// * Optimistic payout for deposit 1 is performed
/// * Optimistic payout for deposit 3 is performed
/// * Signer 2 leaves the signer set
/// * Optimistic payout for deposit 4 is attempted but fails because signer 2 is not in signer set anymore,
/// but it signed deposit 4
/// * A replacement deposit is performed for deposit 4
/// * Optimistic payout for deposit 4 is performed with the new replacement deposit
/// * Disable and stop operator 1, then verify deposits continue with the remaining active operators.
/// * A check to see if reimburse connectors for the kickoffs created previously (for deposit 0 and 2) are spent,
///     meaning operators 0 and 2 got their funds back (the kickoff process is independent of actor set changes, they should
///     always work if the collected signatures are correct from start)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Run in standalone VM in CI"]
async fn citrea_deposit_and_withdraw_e2e() -> citrea_e2e::Result<()> {
    initialize_logger(None).expect("Failed to initialize logger");
    crate::test::common::run_citrea_e2e_with_retry(|| {
        TestCaseRunner::new(CitreaDepositAndWithdrawE2E::<FullDepositAndWithdraw>::new()).run()
    })
    .await
}

/// Verifies a single Citrea-backed reimbursement through a forced extended kickoff.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Run in standalone VM in CI"]
async fn citrea_extended_round_reimbursement_e2e() -> citrea_e2e::Result<()> {
    initialize_logger(None).expect("Failed to initialize logger");
    crate::test::common::run_citrea_e2e_with_retry(|| {
        let test_case = CitreaDepositAndWithdrawE2E::<ExtendedRoundReimbursement>::new();
        TestCaseRunner::new(test_case).run()
    })
    .await
}
