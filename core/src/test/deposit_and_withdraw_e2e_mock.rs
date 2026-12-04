use crate::citrea::CitreaClientT;
use crate::config::{BridgeConfig, SecurityCouncil};
use crate::constants::NON_EPHEMERAL_ANCHOR_AMOUNT;
use crate::database::Database;
use crate::proto::{
    FeeType, OperatorDepositSignRequest, OptimisticWithdrawParams, RawSignedTx, SendTxRequest,
    TransactionRequest, WithdrawParams, WithdrawParamsWithSig,
};
use crate::protocol::deposit::{
    BaseDepositData, DepositData, DepositInfo, DepositType, KickoffData,
};
use crate::protocol::ids::{KickoffConnector, KickoffId, KickoffSlot, RoundIdx, TransactionType};
use crate::protocol::signed_extended_kickoff_indices;
use crate::protocol::tx::{
    assert_tx::{self, AssertOutput},
    circuit_generated::{self, CircuitGeneratedOutput},
    extended_round::ExtendedRoundOutput,
    freeze_round,
    kickoff::{kickoff_move_txid_and_payout_op_return_data, KickoffOutput},
    move_to_vault::{self, MoveToVaultOutput},
    post_challenge::{self, PostChallengeOutput},
    round::RoundOutput,
};
use crate::protocol::{build_tx, ChallengePathBuildContext, KickoffSharedContext};
use crate::test::common::citrea::MockCitreaClient;
use crate::test::common::clementine_utils::{
    create_signed_kickoff_connector_burn, create_signed_operator_round_tx,
    inject_operator_kickoff_request, rush_to_next_round, send_transactions_while_synced,
    wait_for_kickoff_txid_onchain_for_deposit_outpoint,
    wait_for_kickoff_txid_onchain_for_payout_txid,
};
use crate::test::common::create_test_config_with_thread_name;
use crate::test::common::mining::TestRpcExtensions;
use crate::test::common::test_actors::TestActors;
use crate::test::common::tx_utils::{
    ensure_outpoint_spent, ensure_tx_onchain_while_synced, get_tx_from_signed_txs_with_type,
    get_txid_where_utxo_is_spent, get_txid_where_utxo_is_spent_while_synced,
};
use crate::test::common::{
    create_actors, create_regtest_rpc, generate_withdrawal_transaction_and_signature,
    mine_once_after_in_mempool, poll_get, run_multiple_deposits, run_single_deposit,
    run_single_deposit_with_signers, run_single_replacement_deposit,
    setup_aggregator_with_source_confirmation_retry,
};
use crate::test::sign::sign_withdrawal_verification_signature;
use crate::withdrawal::{OperatorWithdrawalMessage, OptimisticPayoutMessage};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Address, OutPoint, Transaction, Txid};
use bitcoincore_rpc::RpcApi;
use bridge_circuit_host::sp1::verify_receipt;
use circuits_lib::common::light_client::REGTEST_LIGHT_CLIENT_PROGRAM_KEY;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::{EVMAddress, SECP, UTXO};
use eyre::Context;
use std::time::Duration;

/// Rebuilds the FreezeRound of `freeze_round` from the garbled state each watchtower challenges
/// with, and returns their txids.
async fn recreate_freeze_round_txids<C: CitreaClientT>(
    actors: &TestActors<C>,
    operator_index: usize,
    freeze_round: RoundIdx,
) -> eyre::Result<Vec<Txid>> {
    let operator = actors
        .get_operator_by_index(operator_index)
        .ok_or_else(|| eyre::eyre!("operator {operator_index} is not configured"))?;
    let operator_xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
    let paramset = operator.config.protocol_paramset();
    let mut freezes = Vec::new();

    for watchtower_index in 0..actors.watchtower_next_index {
        let Some(watchtower) = actors.get_watchtower_by_index(watchtower_index) else {
            continue;
        };
        let watchtower_xonly_pk = watchtower.secret_key.x_only_public_key(&SECP).0;
        let watchtower_db = Database::new(&watchtower.config).await?;
        let Some(garbled_state) = watchtower_db
            .get_garbled_setup_state_for_challenge(
                None,
                paramset.bridge_version,
                &watchtower.config.security_council,
                operator_xonly_pk,
                watchtower_xonly_pk,
            )
            .await?
        else {
            continue;
        };
        let mut context =
            ChallengePathBuildContext::new(paramset, garbled_state.to_challenge_path_build_data());
        freezes.push(build_tx(&mut context, TransactionType::FreezeRound(freeze_round))?.txid());
    }

    eyre::ensure!(
        !freezes.is_empty(),
        "no generated garbled setup found for operator {operator_index}"
    );
    Ok(freezes)
}

async fn wait_for_recreated_freeze_round<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<C>,
    freezes: &[Txid],
) -> eyre::Result<()> {
    for _ in 0..1000 {
        for freeze in freezes {
            if rpc
                .get_raw_transaction_info(freeze, None)
                .await
                .ok()
                .and_then(|tx| tx.blockhash)
                .is_some()
            {
                return Ok(());
            }
        }
        rpc.mine_blocks_while_synced(1, actors, None).await?;
    }
    Err(eyre::eyre!(
        "none of the recreated FreezeRound transactions was sent"
    ))
}

/// Tests the deposit and withdrawal flow using a mocked Citrea client in a truthful scenario.
///
/// # Arrange
/// * Sets up mock Citrea client
/// * Configures bridge parameters
///
/// # Act
/// * Executes a deposit from Bitcoin to mock Citrea
/// * Registers the deposit in the mock client
/// * Executes a withdrawal from mock Citrea back to Bitcoin
/// * Processes the payout transaction
///
/// # Assert
/// * Verifies payout transaction is successfully created and mined
/// * Confirms database handling and retains verifiable LCP/storage evidence
/// * Verifies kickoff transaction is created and mined
/// * A signer refuses to sign this deposit again once that canonical kickoff is confirmed
/// * Verifies the kickoff reimburse connector is spent
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_run_truthful() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();

    tracing::info!("Running deposit");

    tracing::info!(
        "Deposit starting block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );
    let actors = create_actors::<MockCitreaClient>(&config).await;
    let (deposit_info, move_txid, _deposit_blockhash, signer_xonly_pks) =
        run_single_deposit(&mut config, rpc.clone(), None, &actors, None)
            .await
            .unwrap();

    // sleep for 1 second
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    tracing::info!(
        "Deposit ending block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );

    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .insert_deposit_move_txid(current_block_height + 1, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    let fronted =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 0).await;
    let withdrawal_utxo = fronted.withdrawal_outpoint;
    let kickoff_txid = fronted.kickoff_tx.compute_txid();
    let (db, operator_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let deposit_data = DepositData::new(
        config.protocol_paramset().bridge_version,
        deposit_info,
        signer_xonly_pks,
        crate::test::common::test_security_council(&config),
    )
    .expect("deposit data should rebuild");
    let mut signer = actors
        .get_signer_by_index(0)
        .expect("signer 0 is running")
        .signer
        .clone();
    let refusal = signer
        .sign_deposit(OperatorDepositSignRequest {
            deposit_params: Some(deposit_data.into()),
            operator_xonly_pk: Some(operator_xonly_pk.into()),
        })
        .await
        .expect_err("signer must refuse a deposit whose canonical kickoff is confirmed");
    assert_eq!(refusal.code(), tonic::Code::FailedPrecondition);
    assert!(
        refusal.message().contains(&operator_xonly_pk.to_string())
            && refusal.message().contains(&kickoff_txid.to_string()),
        "refusal should name operator {operator_xonly_pk} and kickoff {kickoff_txid}, got {}",
        refusal.message()
    );

    let retained_withdrawal = db
        .get_retained_operator_withdrawal(None, 0)
        .await
        .unwrap()
        .expect("truthful payout must be retained");
    assert_eq!(retained_withdrawal.outpoint, withdrawal_utxo);
    let move_evidence = db
        .get_operator_kickoff_move_evidence(None, move_txid)
        .await
        .unwrap()
        .expect("truthful kickoff LCP evidence must be retained");
    verify_receipt(
        &move_evidence.lcp_receipt,
        REGTEST_LIGHT_CLIENT_PROGRAM_KEY,
        bitcoin::Network::Regtest,
    )
    .await
    .unwrap();
    assert_ne!(move_evidence.storage_proof, Default::default());

    let reimburse_connector = OutPoint {
        txid: kickoff_txid,
        vout: crate::protocol::tx::kickoff::spec()
            .output_index(&KickoffOutput::Reimburse)
            .expect("kickoff reimburse output must exist") as u32,
    };

    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    tracing::warn!("Ensuring reimburse connector is spent");
    // Ensure the reimburse connector is spent
    ensure_outpoint_spent(&rpc, reimburse_connector)
        .await
        .unwrap();
    tracing::warn!("Reimburse connector spent");
}

/// Verifies that a truthful kickoff remains defensible when the LCP becomes unavailable.
///
/// The test disables every mock LCP RPC after kickoff confirmation, externally broadcasts a
/// `FreezeRound`, and expects the watchtower and operator to complete the challenge from their
/// persisted data. The operator is stopped after the garbled setup and starts again on the same
/// database only after the deposit. It is stopped again while the challenge starts and starts
/// again after `PostChallenge`. The operator's `DisproveTimeout` must then unblock reimbursement.
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_truthful_challenge_survives_lcp_outage() {
    run_challenge_through_lcp_outage(false).await;
}

/// Verifies that an invalid operator proof is disproved.
///
/// The same challenge as [`mock_citrea_truthful_challenge_survives_lcp_outage`], but the operator
/// reveals a disrupted proof in Assert. The watchtower gets an Argo key from a hidden instance and
/// sends `Disprove`, and the operator is not reimbursed.
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_disrupted_proof_is_disproved() {
    run_challenge_through_lcp_outage(true).await;
}

async fn run_challenge_through_lcp_outage(disrupt_proof: bool) {
    let mut config = create_test_config_with_thread_name().await;
    config.test_params.disrupt_proof = disrupt_proof;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();
    let mut actors = create_actors::<MockCitreaClient>(&config).await;

    let signer_xonly_pks = setup_aggregator_with_source_confirmation_retry(&config, &rpc, &actors)
        .await
        .unwrap();
    actors.stop_operator(0).await.unwrap();
    let (deposit_info, move_txid, _, _) = run_single_deposit_with_signers::<MockCitreaClient>(
        &mut config,
        rpc.clone(),
        None,
        &actors,
        None,
        signer_xonly_pks,
    )
    .await
    .unwrap();
    let deposit_height = rpc.get_block_count().await.unwrap() + 1;
    citrea_client
        .insert_deposit_move_txid(deposit_height, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    let operator = actors
        .get_operator_by_index(0)
        .expect("operator 0 must exist");
    let watchtower = actors
        .get_watchtower_by_index(0)
        .expect("watchtower 0 must exist");
    let operator_xonly_pk = operator.secret_key.x_only_public_key(&SECP).0;
    let watchtower_xonly_pk = watchtower.secret_key.x_only_public_key(&SECP).0;
    let watchtower_db = Database::new(&watchtower.config).await.unwrap();
    let setup_pair = watchtower_db
        .get_garbled_setup_state_for_identity(
            None,
            config.protocol_paramset().bridge_version,
            &watchtower.config.security_council,
            operator_xonly_pk,
            watchtower_xonly_pk,
        )
        .await
        .unwrap()
        .expect("generated garbled setup pair must exist");
    let source_outpoint = *setup_pair.source_outpoint();

    // The operator has not seen the deposit, and must still front the withdrawal.
    actors.start_operator(0).await.unwrap();
    let fronted =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 0).await;
    let kickoff_tx = fronted.kickoff_tx;
    let kickoff_txid = kickoff_tx.compute_txid();
    let kickoff_info = rpc
        .get_raw_transaction_info(&kickoff_txid, None)
        .await
        .unwrap();
    let kickoff_blockhash = kickoff_info.blockhash.expect("kickoff must be mined");
    let kickoff_height = rpc.get_block_info(&kickoff_blockhash).await.unwrap().height as u32;

    citrea_client.set_lcp_available(false).await;
    assert!(citrea_client.get_last_scanned_l1_height().await.is_err());
    assert!(citrea_client
        .get_light_client_receipt(u64::from(kickoff_height), kickoff_blockhash)
        .await
        .is_err());

    watchtower_db
        .insert_garbled_challenge_target(None, source_outpoint, &kickoff_tx, kickoff_height)
        .await
        .unwrap();

    let freeze_round_tx =
        watchtower_freeze_round_tx(&actors, deposit_info.deposit_outpoint, &kickoff_tx).await;
    let freeze_round_txid = freeze_round_tx.compute_txid();

    actors.stop_operator(0).await.unwrap();
    send_external_freeze_round(&rpc, &actors, &freeze_round_tx).await;

    let challenge_connector = OutPoint {
        txid: setup_pair
            .circuit_generated_txid(config.protocol_paramset())
            .unwrap(),
        vout: circuit_generated::spec()
            .output_index(&CircuitGeneratedOutput::ChallengeConnector)
            .expect("challenge connector output must exist") as u32,
    };
    let post_challenge_txid =
        get_txid_where_utxo_is_spent_while_synced(&rpc, challenge_connector, &actors, None)
            .await
            .expect("watchtower did not continue with PostChallenge during the LCP outage");
    let post_challenge_tx = rpc
        .get_raw_transaction(&post_challenge_txid, None)
        .await
        .unwrap();
    assert_eq!(
        post_challenge_tx.input[0].previous_output, challenge_connector,
        "PostChallenge must spend the CircuitGenerated challenge connector"
    );
    // The operator has seen neither FreezeRound nor PostChallenge, and must still send Assert.
    actors.start_operator(0).await.unwrap();

    let freeze = freeze_round::freeze_outpoint(freeze_round_txid);
    let kickoff_reimburse = OutPoint {
        txid: kickoff_txid,
        vout: crate::protocol::tx::kickoff::spec()
            .output_index(&KickoffOutput::Reimburse)
            .expect("kickoff reimburse output must exist") as u32,
    };

    if disrupt_proof {
        let assert_connector = OutPoint {
            txid: post_challenge_txid,
            vout: post_challenge::spec()
                .output_index(&PostChallengeOutput::AssertConnector)
                .expect("assert connector output must exist") as u32,
        };
        let assert_txid =
            get_txid_where_utxo_is_spent_while_synced(&rpc, assert_connector, &actors, None)
                .await
                .expect("operator did not send Assert");
        let disprove_connector = OutPoint {
            txid: assert_txid,
            vout: assert_tx::spec()
                .output_index(&AssertOutput::DisproveConnector)
                .expect("disprove connector output must exist") as u32,
        };
        let disprove_txid =
            get_txid_where_utxo_is_spent_while_synced(&rpc, disprove_connector, &actors, None)
                .await
                .expect("watchtower did not spend the disprove connector");
        let disprove_tx = rpc.get_raw_transaction(&disprove_txid, None).await.unwrap();
        assert_eq!(
            disprove_tx.input.len(),
            1,
            "expected Disprove, which spends only the disprove connector, not DisproveTimeout"
        );
        assert!(
            rpc.get_tx_out(&kickoff_reimburse.txid, kickoff_reimburse.vout, Some(false))
                .await
                .unwrap()
                .is_some(),
            "a disproved operator must not be reimbursed"
        );
        return;
    }

    let disprove_timeout_txid =
        get_txid_where_utxo_is_spent_while_synced(&rpc, freeze, &actors, None)
            .await
            .expect("truthful operator did not win the challenge during the LCP outage");
    let disprove_timeout_tx = rpc
        .get_raw_transaction(&disprove_timeout_txid, None)
        .await
        .unwrap();
    assert_eq!(
        disprove_timeout_tx.input.len(),
        2,
        "expected DisproveTimeout to spend the disprove connector and the freeze"
    );
    assert_eq!(
        disprove_timeout_tx.input[1].previous_output, freeze,
        "DisproveTimeout must spend the FreezeRound freeze"
    );

    let reimburse_txid =
        get_txid_where_utxo_is_spent_while_synced(&rpc, kickoff_reimburse, &actors, None)
            .await
            .expect("operator was not reimbursed after disproving the challenge");
    let reimburse_tx = rpc
        .get_raw_transaction(&reimburse_txid, None)
        .await
        .unwrap();
    let move_deposit = OutPoint {
        txid: move_txid,
        vout: move_to_vault::spec()
            .output_index(&MoveToVaultOutput::DepositInMove)
            .expect("move-to-vault deposit output must exist") as u32,
    };
    assert_eq!(reimburse_tx.input[0].previous_output, move_deposit);
    assert!(
        reimburse_tx
            .input
            .iter()
            .any(|input| input.previous_output == kickoff_reimburse),
        "Reimburse must spend the truthful kickoff reimbursement output"
    );
}

/// The InternalCreateSignedTxs request for operator 0's regular `kickoff_tx` in round 0.
async fn round_zero_kickoff_request(
    actors: &TestActors<MockCitreaClient>,
    deposit_outpoint: OutPoint,
    kickoff_tx: &Transaction,
) -> TransactionRequest {
    let (_, operator_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let slot_index = kickoff_tx.input[0]
        .previous_output
        .vout
        .checked_sub(1)
        .expect("kickoff must spend a regular kickoff connector");
    TransactionRequest {
        kickoff_id: Some(
            KickoffData::new(
                operator_xonly_pk,
                crate::protocol::ids::KickoffId::new(
                    RoundIdx::new(0),
                    crate::protocol::ids::KickoffSlot::Regular(slot_index as usize),
                ),
            )
            .into(),
        ),
        deposit_outpoint: Some(deposit_outpoint.into()),
    }
}

/// Builds watchtower 0's signed FreezeRound of round 0 against operator 0's regular `kickoff_tx`.
async fn watchtower_freeze_round_tx(
    actors: &TestActors<MockCitreaClient>,
    deposit_outpoint: OutPoint,
    kickoff_tx: &Transaction,
) -> Transaction {
    let signed_txs = actors
        .get_watchtower_client_by_index(0)
        .internal_create_signed_txs(
            round_zero_kickoff_request(actors, deposit_outpoint, kickoff_tx).await,
        )
        .await
        .unwrap()
        .into_inner();
    get_tx_from_signed_txs_with_type(&signed_txs, TransactionType::FreezeRound(RoundIdx::new(0)))
        .unwrap()
}

/// Sends `freeze_round_tx` through the aggregator and mines it.
async fn send_external_freeze_round(
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<MockCitreaClient>,
    freeze_round_tx: &Transaction,
) {
    actors
        .get_aggregator()
        .internal_send_tx(SendTxRequest {
            raw_tx: Some(RawSignedTx {
                raw_tx: bitcoin::consensus::serialize(freeze_round_tx),
            }),
            fee_type: FeeType::Cpfp as i32,
        })
        .await
        .unwrap();
    mine_once_after_in_mempool(
        rpc,
        freeze_round_tx.compute_txid(),
        Some("external FreezeRound tx"),
        Some(300),
    )
    .await
    .unwrap();
}

/// Verifies the manual burn path: a truthful operator burns a freeze with the transactions its
/// InternalCreateSignedTxs returns, and is then reimbursed.
///
/// Watchtower 0 freezes round 0 right after the kickoff and stops, so it never sends
/// PostChallenge. ChallengeTimeout is made slower than `burn_connectors_timelock`, so the
/// operator's own ChallengeTimeout cannot settle the freeze first. Bitcoind relays nonstandard
/// txs, as BurnConnectors creates zero-value connectors.
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_live_freeze_is_burned() {
    let mut config = create_test_config_with_thread_name().await;
    config.test_params.accept_non_standard_txs = true;
    let mut paramset = *config.protocol_paramset();
    paramset.challenge_timeout_timelock = 2 * paramset.burn_connectors_timelock;
    config.protocol_paramset = Box::leak(Box::new(paramset));

    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();
    let mut actors = create_actors::<MockCitreaClient>(&config).await;
    let (deposit_info, move_txid, _, _) =
        run_single_deposit(&mut config, rpc.clone(), None, &actors, None)
            .await
            .unwrap();
    let deposit_height = rpc.get_block_count().await.unwrap() + 1;
    citrea_client
        .insert_deposit_move_txid(deposit_height, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    let kickoff_tx =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 0)
            .await
            .kickoff_tx;
    let freeze_round_tx =
        watchtower_freeze_round_tx(&actors, deposit_info.deposit_outpoint, &kickoff_tx).await;
    actors.stop_watchtower(0).await.unwrap();
    send_external_freeze_round(&rpc, &actors, &freeze_round_tx).await;

    let freeze = freeze_round::freeze_outpoint(freeze_round_tx.compute_txid());
    let signed_txs = actors
        .get_operator_client_by_index(0)
        .internal_create_signed_txs(
            round_zero_kickoff_request(&actors, deposit_info.deposit_outpoint, &kickoff_tx).await,
        )
        .await
        .unwrap()
        .into_inner();
    let burn_connectors_tx = get_tx_from_signed_txs_with_type(
        &signed_txs,
        TransactionType::BurnConnectors(RoundIdx::new(0)),
    )
    .unwrap();
    let burn_challenges = signed_txs
        .signed_txs
        .iter()
        .filter(|signed| signed.transaction_type.starts_with("BurnChallenge"))
        .map(|signed| bitcoin::consensus::deserialize::<Transaction>(&signed.raw_tx).unwrap())
        .filter(|tx| tx.input[1].previous_output == freeze)
        .collect::<Vec<_>>();
    assert_eq!(
        burn_challenges.len(),
        paramset.num_burn_connectors_per_setup,
        "the operator must return every BurnChallenge the freeze's setup presigned"
    );
    send_transactions_while_synced(
        &rpc,
        &actors,
        None,
        &[
            ("BurnConnectors", &burn_connectors_tx),
            ("BurnChallenge", &burn_challenges[0]),
        ],
    )
    .await
    .unwrap();

    let kickoff_reimburse = OutPoint {
        txid: kickoff_tx.compute_txid(),
        vout: crate::protocol::tx::kickoff::spec()
            .output_index(&KickoffOutput::Reimburse)
            .expect("kickoff reimburse output must exist") as u32,
    };
    get_txid_where_utxo_is_spent_while_synced(&rpc, kickoff_reimburse, &actors, None)
        .await
        .expect("operator was not reimbursed after burning the freeze");
}

/// Tests that replacing a move while its kickoff is live retains the payout entitlement.
///
/// # Arrange
/// * Runs one deposit, fronts one withdrawal, and waits for the operator's kickoff
///
/// # Act
/// * Runs a native replacement deposit for the first deposit's move, spending the old move's
///   vault output, and registers the replacement move on the mock Bridge under the same
///   deposit index while the first kickoff is live
///
/// # Assert
/// * The detected payout stays retained under the stable deposit index and the tracked
///   withdrawal now points at the replacement move
/// * Exactly one new kickoff referencing the replacement move is mined and reimbursed
/// * The old kickoff is not challenged or slashed; its reimburse connector just stays
///   unspent because the old vault is gone
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_replacement_move_retriggers_kickoff() {
    let mut config = create_test_config_with_thread_name().await;
    // Keep the round open after the first kickoff so the replacement kickoff can take a free
    // slot in the same round instead of racing the EndRound burn of unused connectors.
    config.operator_config_mut().end_round_after_num_kickoffs = 2;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();

    let actors = create_actors::<MockCitreaClient>(&config).await;
    let (_deposit_info, move_txid, _deposit_blockhash, _signer_xonly_pks) =
        run_single_deposit(&mut config, rpc.clone(), None, &actors, None)
            .await
            .unwrap();

    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .insert_deposit_move_txid(current_block_height + 1, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    let fronted =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 0).await;
    let old_kickoff_txid = fronted.kickoff_tx.compute_txid();
    let (db, _) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    assert!(
        db.get_retained_operator_withdrawal(None, 0)
            .await
            .unwrap()
            .is_some(),
        "payout must be retained before the replacement"
    );

    // The Bridge replaces the move: the replacement deposit spends the old move's vault
    // output, so the old kickoff can never be reimbursed again.
    let old_signer_xonly_pks = actors.get_signer_xonly_pks();
    let (replacement_deposit_info, replacement_move_txid, _replacement_deposit_blockhash) =
        run_single_replacement_deposit(&mut config, &rpc, move_txid, &actors, old_signer_xonly_pks)
            .await
            .unwrap();
    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .replace_deposit_move_txid(current_block_height - 1, 0, replacement_move_txid)
        .await;
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    // The payout checker detects the authenticated replacement and queues one new kickoff.
    let replacement_kickoff_txid = wait_for_kickoff_txid_onchain_for_deposit_outpoint(
        &db,
        replacement_deposit_info.deposit_outpoint,
        &rpc,
        &actors,
        None,
    )
    .await
    .wrap_err("Timed out while waiting for the replacement kickoff")
    .unwrap();
    assert_ne!(replacement_kickoff_txid, old_kickoff_txid);
    let replacement_kickoff_tx = rpc
        .get_raw_transaction(&replacement_kickoff_txid, None)
        .await
        .unwrap();
    let (replacement_kickoff_move_txid, _) =
        kickoff_move_txid_and_payout_op_return_data(&replacement_kickoff_tx)
            .expect("replacement kickoff must have a valid kickoff OP_RETURN");
    assert_eq!(replacement_kickoff_move_txid, replacement_move_txid);

    // The entitlement is retained under the stable deposit index and now tracks the current
    // move.
    let retained_withdrawal = db
        .get_retained_operator_withdrawal(None, 0)
        .await
        .unwrap()
        .expect("payout must be retained after the replacement");
    assert_eq!(retained_withdrawal.outpoint, fronted.withdrawal_outpoint);
    let retained = db
        .get_operator_withdrawals_for_replacement_check(None)
        .await
        .unwrap();
    assert!(
        retained.iter().any(|withdrawal| {
            withdrawal.deposit_index == 0 && withdrawal.tracked_move_txid == replacement_move_txid
        }),
        "tracked withdrawal must point at the replacement move"
    );

    let reimburse_vout = crate::protocol::tx::kickoff::spec()
        .output_index(&KickoffOutput::Reimburse)
        .expect("kickoff reimburse output must exist") as u32;
    let old_reimburse_connector = OutPoint {
        txid: old_kickoff_txid,
        vout: reimburse_vout,
    };
    let replacement_reimburse_connector = OutPoint {
        txid: replacement_kickoff_txid,
        vout: reimburse_vout,
    };

    // The replacement kickoff is reimbursed normally.
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();
    ensure_outpoint_spent(&rpc, replacement_reimburse_connector)
        .await
        .unwrap();

    // The old kickoff just stays there: the replacement deposit spent the old vault, so its
    // reimburse connector can never be spent. What the operator has to release instead is the
    // reimbursement connector of the next round, which this test never reaches.
    assert!(
        rpc.get_tx_out(
            &old_reimburse_connector.txid,
            old_reimburse_connector.vout,
            Some(false),
        )
        .await
        .unwrap()
        .is_some(),
        "replaced kickoff unexpectedly reached reimbursement"
    );

    // The operator is not challenged or slashed for the replaced kickoff. A watchtower freezes as
    // a reaction to the kickoff, which is already final, so a freeze would confirm within this.
    let paramset = config.protocol_paramset();
    rpc.mine_blocks_while_synced(
        u64::from(config.finality_depth.get()) + u64::from(paramset.max_confirmation_delay),
        &actors,
        None,
    )
    .await
    .unwrap();
    for freeze in recreate_freeze_round_txids(&actors, 0, RoundIdx::new(0))
        .await
        .unwrap()
    {
        assert!(
            rpc.get_raw_transaction_info(&freeze, None).await.is_err(),
            "replaced kickoff unexpectedly sent FreezeRound {freeze}"
        );
    }
}

struct FrontedWithdrawal {
    withdrawal_outpoint: OutPoint,
    kickoff_tx: Transaction,
}

/// Fronts one withdrawal through operator 0 and returns its withdrawal and kickoff data.
async fn front_withdrawal_and_wait_for_kickoff(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<MockCitreaClient>,
    citrea_client: &mut MockCitreaClient,
    withdrawal_id: u32,
) -> FrontedWithdrawal {
    let user_sk = SecretKey::from_slice(&[13u8; 32]).unwrap();
    let withdrawal_address = Address::p2tr(
        &SECP,
        user_sk.x_only_public_key(&SECP).0,
        None,
        config.protocol_paramset().network,
    );
    let bridge_amount = config.protocol_paramset().bridge_amount;
    let (dust_utxo, payout_txout, sig) = generate_withdrawal_transaction_and_signature(
        config,
        rpc,
        &withdrawal_address,
        bridge_amount - bridge_amount / 2,
    )
    .await;
    let withdrawal_utxo = dust_utxo.outpoint;

    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .insert_withdrawal_utxo(current_block_height + 1, withdrawal_utxo)
        .await;
    // Mine some blocks so that the block syncer counts the withdrawal as finalized.
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    let withdrawal_params = WithdrawParams {
        withdrawal_id,
        input_signature: sig.serialize().to_vec(),
        input_outpoint: Some(withdrawal_utxo.into()),
        output_script_pubkey: payout_txout.script_pubkey.to_bytes(),
        output_amount: payout_txout.value.to_sat(),
    };
    let verification_signature =
        sign_withdrawal_verification_signature::<OperatorWithdrawalMessage>(
            config,
            withdrawal_params.clone(),
        )
        .to_string();

    let mut operator0 = actors.get_operator_client_by_index(0);
    poll_get(
        async || {
            let withdrawal_response = operator0
                .withdraw(WithdrawParamsWithSig {
                    withdrawal: Some(withdrawal_params.clone()),
                    verification_signature: Some(verification_signature.clone()),
                })
                .await;
            tracing::info!(?withdrawal_response, "Withdrawal response");
            Ok(withdrawal_response.ok().map(|_| ()))
        },
        Some(Duration::from_secs(120)),
        Some(Duration::from_secs(1)),
    )
    .await
    .unwrap_or_else(|_| {
        panic!("operator 0 withdrawal {withdrawal_id} did not become ready");
    });

    let payout_txid = get_txid_where_utxo_is_spent(rpc, withdrawal_utxo)
        .await
        .unwrap();
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    let (db, _) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let kickoff_txid =
        wait_for_kickoff_txid_onchain_for_payout_txid(&db, payout_txid, rpc, actors, None)
            .await
            .wrap_err("Timed out while waiting for payout to be handled")
            .unwrap();
    tracing::info!(%withdrawal_id, %payout_txid, %kickoff_txid, "Kickoff mined for withdrawal");

    FrontedWithdrawal {
        withdrawal_outpoint: withdrawal_utxo,
        kickoff_tx: rpc.get_raw_transaction(&kickoff_txid, None).await.unwrap(),
    }
}

/// Tests that an operator falls back to extended kickoffs once the round's regular kickoff
/// connectors are spent, and ends the round after a restart lowers its kickoff target.
///
/// # Arrange
/// * Shrinks the round to two regular kickoffs
/// * Lets bitcoind relay non-standard txs, as extended rounds create zero-value connectors
/// * Sets END_ROUND_AFTER_NUM_KICKOFFS to every kickoff slot of a round, so the operator opens
///   the extended round once it runs out of regular kickoffs, and runs two deposits
///
/// # Act
/// * Fronts one withdrawal, burns the remaining regular connector, then fronts another
/// * No deposit is left to kick off, so restarts the operator with END_ROUND_AFTER_NUM_KICKOFFS
///   below the kickoffs the round already has
///
/// # Assert
/// * The first kickoff spends the round's only regular kickoff connector
/// * The extended round stays closed until the second withdrawal needs a kickoff slot
/// * The second kickoff spends an extended kickoff connector signed for its own deposit
/// * The round stays open before the restart and the operator ends it after the restart
/// * Both kickoffs' reimburse connectors are spent
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_extended_round_kickoff_after_regular_is_spent() {
    let mut config = create_test_config_with_thread_name().await;
    config.test_params.accept_non_standard_txs = true;
    let mut paramset = *config.protocol_paramset();
    paramset.num_kickoffs_per_round = 2;
    config.protocol_paramset = Box::leak(Box::new(paramset));
    config.operator_config_mut().end_round_after_num_kickoffs =
        paramset.num_kickoffs_per_round + paramset.extended_round_num_kickoffs;

    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();

    let mut actors = create_actors::<MockCitreaClient>(&config).await;
    let (deposit_infos, move_txids, _deposit_blockhashes, _signer_xonly_pks) =
        run_multiple_deposits(&mut config, rpc.clone(), 2, &actors)
            .await
            .unwrap();

    for move_txid in &move_txids {
        let current_block_height = rpc.get_block_count().await.unwrap();
        citrea_client
            .insert_deposit_move_txid(current_block_height + 1, *move_txid)
            .await;
        actors
            .ensure_operator_deposit_signatures(0, *move_txid)
            .await
            .unwrap();
    }
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    let round = RoundIdx::new(0);
    let first_kickoff =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 0)
            .await
            .kickoff_tx;
    let round_txid = first_kickoff.input[0].previous_output.txid;

    let burn_tx = create_signed_kickoff_connector_burn(
        &config,
        &actors,
        round,
        vec![KickoffConnector::Regular(1)],
    )
    .await
    .unwrap();
    actors
        .get_aggregator()
        .internal_send_tx(SendTxRequest {
            raw_tx: Some(RawSignedTx {
                raw_tx: bitcoin::consensus::serialize(&burn_tx),
            }),
            fee_type: FeeType::Cpfp as i32,
        })
        .await
        .unwrap();
    ensure_tx_onchain_while_synced(&rpc, burn_tx.compute_txid(), &actors, None)
        .await
        .unwrap();

    // Every regular connector is taken, but no kickoff request waits for a slot yet.
    rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()) + 2, &actors, None)
        .await
        .unwrap();
    let round_spec = crate::protocol::tx::round::spec(paramset.num_kickoffs_per_round);
    let generator_vout = round_spec
        .output_index(&RoundOutput::ExtendedRoundGenerator)
        .expect("round extended-round generator output must exist") as u32;
    assert!(
        rpc.get_tx_out(&round_txid, generator_vout, Some(true))
            .await
            .unwrap()
            .is_some(),
        "the round must not open its extended round before a kickoff request needs it"
    );

    let second_kickoff =
        front_withdrawal_and_wait_for_kickoff(&config, &rpc, &actors, &mut citrea_client, 1)
            .await
            .kickoff_tx;
    let spent_connector = second_kickoff.input[0].previous_output;
    assert_ne!(
        spent_connector.txid, round_txid,
        "the second kickoff must spend a kickoff connector of the extended round"
    );

    let (kickoff_move_txid, _) = kickoff_move_txid_and_payout_op_return_data(&second_kickoff)
        .expect("kickoff must carry the move txid it reimburses");
    let deposit_index = move_txids
        .iter()
        .position(|move_txid| *move_txid == kickoff_move_txid)
        .expect("kickoff must reimburse one of the test deposits");
    let (_, operator_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
    let extended_round_spec = crate::protocol::tx::extended_round::spec(
        config.protocol_paramset().extended_round_num_kickoffs,
    );
    let signed_vouts = signed_extended_kickoff_indices(
        config.protocol_paramset(),
        deposit_infos[deposit_index].deposit_outpoint,
        operator_xonly_pk,
        round,
    )
    .into_iter()
    .map(|index| {
        extended_round_spec
            .output_index(&ExtendedRoundOutput::Kickoff(index))
            .expect("extended round kickoff output must exist") as u32
    })
    .collect::<Vec<_>>();
    assert!(
        signed_vouts.contains(&spent_connector.vout),
        "the second kickoff spent extended connector {} but only {:?} are signed for its deposit",
        spent_connector.vout,
        signed_vouts
    );

    let reimburse_vout = crate::protocol::tx::kickoff::spec()
        .output_index(&KickoffOutput::Reimburse)
        .expect("kickoff reimburse output must exist") as u32;
    let reimburse_connectors = [
        OutPoint {
            txid: first_kickoff.compute_txid(),
            vout: reimburse_vout,
        },
        OutPoint {
            txid: second_kickoff.compute_txid(),
            vout: reimburse_vout,
        },
    ];

    // Ending the round would first burn its reimburse connectors, which serve no kickoff in the
    // first round. Once the kickoffs are finalized, they must still be unspent.
    rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()) + 2, &actors, None)
        .await
        .unwrap();
    let round_reimburse_vout = round_spec
        .output_index(&RoundOutput::Reimburse(0))
        .expect("round reimburse output must exist") as u32;
    assert!(
        rpc.get_tx_out(&round_txid, round_reimburse_vout, Some(true))
            .await
            .unwrap()
            .is_some(),
        "the round must wait for END_ROUND_AFTER_NUM_KICKOFFS kickoffs"
    );

    // No deposit is left to kick off, so the operator lowers its target below the kickoffs the
    // round already has.
    actors.stop_operator(0).await.unwrap();
    actors
        .get_operator_mut_by_index(0)
        .unwrap()
        .config
        .operator_config_mut()
        .end_round_after_num_kickoffs = paramset.num_kickoffs_per_round;
    actors.start_operator(0).await.unwrap();
    let end_round_txid =
        create_signed_operator_round_tx(&config, &actors, TransactionType::EndRound(round))
            .await
            .unwrap()
            .compute_txid();
    ensure_tx_onchain_while_synced(&rpc, end_round_txid, &actors, None)
        .await
        .expect("the restarted operator did not end the round");

    // The extended kickoff automatically opens the next extended round for reimbursement.
    for reimburse_connector in reimburse_connectors {
        tracing::warn!(%reimburse_connector, "Ensuring kickoff reimburse connector is spent");
        ensure_outpoint_spent(&rpc, reimburse_connector)
            .await
            .unwrap();
        tracing::warn!(%reimburse_connector, "Kickoff reimburse connector spent");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_run_truthful_opt_payout() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();

    tracing::info!("Running deposit");

    tracing::info!(
        "Deposit starting block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );
    let actors = create_actors::<MockCitreaClient>(&config).await;
    let (_deposit_params, move_txid, _deposit_blockhash, _signer_xonly_pks) =
        run_single_deposit(&mut config, rpc.clone(), None, &actors, None)
            .await
            .unwrap();

    // sleep for 1 second
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    tracing::info!(
        "Deposit ending block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );

    // Make a withdrawal
    let user_sk = SecretKey::from_slice(&[13u8; 32]).unwrap();
    let withdrawal_address = Address::p2tr(
        &SECP,
        user_sk.x_only_public_key(&SECP).0,
        None,
        config.protocol_paramset().network,
    );
    let (
        UTXO {
            outpoint: withdrawal_utxo,
            ..
        },
        payout_txout,
        sig,
    ) = generate_withdrawal_transaction_and_signature(
        &config,
        &rpc,
        &withdrawal_address,
        config.protocol_paramset().bridge_amount - NON_EPHEMERAL_ANCHOR_AMOUNT,
    )
    .await;

    let withdrawal_params = WithdrawParams {
        withdrawal_id: 0,
        input_signature: sig.serialize().to_vec(),
        input_outpoint: Some(withdrawal_utxo.into()),
        output_script_pubkey: payout_txout.script_pubkey.to_bytes(),
        output_amount: payout_txout.value.to_sat(),
    };

    let verification_signature = sign_withdrawal_verification_signature::<OptimisticPayoutMessage>(
        &config,
        withdrawal_params.clone(),
    );

    let verification_signature_str = verification_signature.to_string();

    let mut aggregator = actors.get_aggregator();
    // should give err before deposit is confirmed on citrea
    assert!(aggregator
        .optimistic_payout(OptimisticWithdrawParams {
            withdrawal: Some(withdrawal_params.clone()),
            verification_signature: Some(verification_signature_str.clone()),
        })
        .await
        .is_err());

    tracing::info!("Depositing to Citrea");
    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .insert_deposit_move_txid(current_block_height + 1, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    tracing::info!("Created withdrawal UTXO: {:?}", withdrawal_utxo);

    tracing::info!("Collecting deposits and withdrawals");

    let current_block_height = rpc.get_block_count().await.unwrap();

    // should give err before withdrawal is confirmed on citrea
    let status = aggregator
        .optimistic_payout(OptimisticWithdrawParams {
            withdrawal: Some(withdrawal_params.clone()),
            verification_signature: Some(verification_signature_str.clone()),
        })
        .await
        .expect_err("optimistic payout must fail before the withdrawal is on Citrea");
    // Backyard retries OptimisticPayout only on this exact code and message.
    assert_eq!(status.code(), tonic::Code::Internal);
    assert_eq!(status.message(), "Withdrawal utxo is not set for deposit 0");

    citrea_client
        .insert_withdrawal_utxo(current_block_height + 1, withdrawal_utxo)
        .await;
    // Mine some blocks so that block syncer counts it as finalized
    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    tracing::info!("Withdrawal tx sent");

    let opt_payout_tx = poll_get(
        async || {
            let payout_response = aggregator
                .optimistic_payout(OptimisticWithdrawParams {
                    withdrawal: Some(withdrawal_params.clone()),
                    verification_signature: Some(verification_signature_str.clone()),
                })
                .await;
            match payout_response {
                Ok(response) => {
                    tracing::info!("Withdrawal response: {:?}", response);
                    Ok(Some(Transaction::try_from(response.into_inner()).expect(
                        "optimistic payout response must contain a transaction",
                    )))
                }
                Err(error) => {
                    tracing::warn!(?error, "optimistic payout is not ready");
                    Ok(None)
                }
            }
        },
        Some(Duration::from_secs(120)),
        Some(Duration::from_secs(1)),
    )
    .await
    .expect("optimistic payout did not become ready");

    tracing::info!("Optimistic payout tx: {:?}", opt_payout_tx);

    tracing::info!("Ensuring move txid bridge deposit is spent");
    ensure_outpoint_spent(
        &rpc,
        OutPoint {
            txid: move_txid,
            vout: move_to_vault::spec()
                .output_index(&MoveToVaultOutput::DepositInMove)
                .expect("move to vault deposit output must exist") as u32,
        },
    )
    .await
    .unwrap();
    tracing::info!("Bridge deposit spent");
}

/// Verifies that a malicious kickoff is challenged and cannot reach reimbursement.
///
/// Every watchtower is stopped after the garbled setup and the deposit, and starts again on the
/// same database only after the kickoff is finalized. It starts with a new security council, so it
/// must challenge with its setup for the old one. Right after that, the operator ends the round and sends
/// ReadyToReimburse and the next Round as soon as their timelocks allow, skipping its
/// live-challenge guard. The watchtower must slash the ReadyToReimburse collateral before the next
/// Round can spend it, which fails if `timelock_to_ready_to_reimburse` and `timelock_to_round` are
/// short compared to `ready_to_reimburse_slash_timelock`.
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_run_malicious() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut citrea_client = MockCitreaClient::from_config(&config).await.unwrap();

    tracing::info!("Running deposit");

    tracing::info!(
        "Deposit starting block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );
    let mut actors = create_actors::<MockCitreaClient>(&config).await;
    let (deposit_info, move_txid, _deposit_blockhash, _) =
        run_single_deposit::<MockCitreaClient>(&mut config, rpc.clone(), None, &actors, None)
            .await
            .unwrap();
    let watchtower_indexes = 0..actors.get_num_watchtowers();
    // A security council change while the watchtowers are down. Kickoffs do not depend on the
    // council, and the old setups stay valid until the council retires them, so each watchtower
    // must still challenge the malicious kickoff with its setup for the old council.
    let new_security_council = SecurityCouncil::new(
        vec![
            SecretKey::from_slice(&[14u8; 32])
                .unwrap()
                .x_only_public_key(&SECP)
                .0,
        ],
        1,
    )
    .unwrap();
    for index in watchtower_indexes.clone() {
        actors.stop_watchtower(index).await.unwrap();
        actors
            .get_watchtower_mut_by_index(index)
            .unwrap()
            .config
            .security_council = new_security_council.clone();
    }
    let mut operator_db_config = config.clone();
    operator_db_config.postgres.dbname += "_o0";
    let db = Database::new(&operator_db_config)
        .await
        .expect("failed to create database");

    // sleep for 1 second
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    tracing::info!(
        "Deposit ending block_height: {:?}",
        rpc.get_block_count().await.unwrap()
    );

    // Send deposit to Citrea

    tracing::info!("Depositing to Citrea");
    let current_block_height = rpc.get_block_count().await.unwrap();
    citrea_client
        .insert_deposit_move_txid(current_block_height + 1, move_txid)
        .await;
    rpc.mine_blocks(5).await.unwrap();

    // Make a withdrawal
    let user_sk = SecretKey::from_slice(&[13u8; 32]).unwrap();
    let withdrawal_address = Address::p2tr(
        &SECP,
        user_sk.x_only_public_key(&SECP).0,
        None,
        config.protocol_paramset().network,
    );
    let bridge_amount = config.protocol_paramset().bridge_amount;
    let (
        UTXO {
            outpoint: withdrawal_utxo,
            ..
        },
        _payout_txout,
        _sig,
    ) = generate_withdrawal_transaction_and_signature(
        &config,
        &rpc,
        &withdrawal_address,
        bridge_amount - bridge_amount / 2,
    )
    .await;

    citrea_client
        .insert_withdrawal_utxo(current_block_height + 1, withdrawal_utxo)
        .await;

    // Mine some blocks so that block syncer counts it as finalized
    rpc.mine_blocks(u64::from(config.finality_depth.get()) + 2)
        .await
        .unwrap();

    rpc.mine_blocks(DEFAULT_FINALITY_DEPTH + 2).await.unwrap();

    actors
        .ensure_operator_deposit_signatures(0, move_txid)
        .await
        .unwrap();
    inject_operator_kickoff_request(&actors, 0, deposit_info.deposit_outpoint)
        .await
        .unwrap();
    let kickoff_txid = wait_for_kickoff_txid_onchain_for_deposit_outpoint(
        &db,
        deposit_info.deposit_outpoint,
        &rpc,
        &actors,
        None,
    )
    .await
    .unwrap();

    tracing::info!("Kickoff txid: {:?}", kickoff_txid);

    tracing::info!("Kickoff tx confirmed");

    rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()), &actors, None)
        .await
        .unwrap();
    for index in watchtower_indexes {
        actors.start_watchtower(index).await.unwrap();
    }

    let kickoff_tx = rpc.get_raw_transaction(&kickoff_txid, None).await.unwrap();
    let next_round_tx = rush_to_next_round(&config, &actors, RoundIdx::new(0), &kickoff_tx)
        .await
        .unwrap();

    let freezes = recreate_freeze_round_txids(&actors, 0, RoundIdx::new(0))
        .await
        .unwrap();
    wait_for_recreated_freeze_round(&rpc, &actors, &freezes)
        .await
        .expect("malicious kickoff did not send a recreated FreezeRound");

    assert!(db
        .get_retained_operator_withdrawal(None, 0)
        .await
        .unwrap()
        .is_none());

    // The ReadyToReimburse slash opens long before the PostChallenge deadline, and spending the
    // freeze ends the challenge, so no AssertTimeout follows.
    let collateral = next_round_tx.input[0].previous_output;
    ensure_tx_onchain_while_synced(&rpc, collateral.txid, &actors, None)
        .await
        .expect("ReadyToReimburse was not sent");
    let collateral_spender =
        get_txid_where_utxo_is_spent_while_synced(&rpc, collateral, &actors, None)
            .await
            .unwrap();
    // Reimburse spends a reimbursement connector of the next Round.
    assert_ne!(
        collateral_spender,
        next_round_tx.compute_txid(),
        "malicious operator reached the next round before its collateral was slashed"
    );

    let kickoff_reimburse_outpoint = OutPoint {
        txid: kickoff_txid,
        vout: crate::protocol::tx::kickoff::spec()
            .output_index(&KickoffOutput::Reimburse)
            .expect("kickoff reimburse output must exist") as u32,
    };
    assert!(
        rpc.get_tx_out(
            &kickoff_reimburse_outpoint.txid,
            kickoff_reimburse_outpoint.vout,
            Some(false),
        )
        .await
        .unwrap()
        .is_some(),
        "malicious operator unexpectedly reached reimbursement"
    );
}

/// Builds operator 0's signed kickoff in the first regular slot of round 0 for a deposit that
/// does not exist.
async fn stale_kickoff_tx(
    config: &BridgeConfig,
    actors: &TestActors<MockCitreaClient>,
) -> Transaction {
    let paramset = config.protocol_paramset();
    let operator_data = actors.get_operator_data(0).await.unwrap();
    let operator_xonly_pk = operator_data.xonly_pk;
    let deposit_data = DepositData::new(
        paramset.bridge_version,
        DepositInfo {
            deposit_outpoint: OutPoint {
                txid: bitcoin::hashes::Hash::from_byte_array([7; 32]),
                vout: 0,
            },
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address: EVMAddress([7; 20]),
                recovery_taproot_address: Address::p2tr(
                    &SECP,
                    operator_xonly_pk,
                    None,
                    paramset.network,
                )
                .as_unchecked()
                .clone(),
            }),
        },
        vec![operator_xonly_pk],
        crate::test::common::test_security_council(config),
    )
    .unwrap();
    let kickoff_id = KickoffId::new(RoundIdx::new(0), KickoffSlot::Regular(0));
    let mut ctx = KickoffSharedContext::for_deposit(
        paramset,
        operator_data.presigning_build_data(),
        deposit_data,
    )
    .unwrap()
    .for_kickoff(KickoffData::new(operator_xonly_pk, kickoff_id))
    .unwrap();
    let mut kickoff = build_tx(&mut ctx, TransactionType::Kickoff(kickoff_id)).unwrap();
    let operator = actors.get_operator_by_index(0).unwrap();
    crate::actor::Actor::new(operator.secret_key, paramset.network)
        .sign_schnorr(&mut kickoff, None)
        .unwrap();
    kickoff.ensure_fully_signed().unwrap().into_transaction()
}

/// Verifies that watchtowers refuse a garbled setup with an operator that sent an invalid kickoff
/// before it.
///
/// Before any setup, operator 0 sends a kickoff in round 0 for a deposit that does not exist. Once
/// that kickoff is final, the round can move on before a freeze lands, so each watchtower refuses
/// the setup instead of relying on a challenge.
#[tokio::test(flavor = "multi_thread")]
async fn mock_citrea_stale_kickoff_blocks_the_setup() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let actors = create_actors::<MockCitreaClient>(&config).await;

    let round_0_tx =
        create_signed_operator_round_tx(&config, &actors, TransactionType::Round(RoundIdx::new(0)))
            .await
            .unwrap();
    let stale_kickoff = stale_kickoff_tx(&config, &actors).await;
    send_transactions_while_synced(
        &rpc,
        &actors,
        None,
        &[("Round 0", &round_0_tx), ("stale kickoff", &stale_kickoff)],
    )
    .await
    .unwrap();
    rpc.mine_blocks_while_synced(u64::from(config.finality_depth.get()), &actors, None)
        .await
        .unwrap();

    let error = setup_aggregator_with_source_confirmation_retry(&config, &rpc, &actors)
        .await
        .expect_err("watchtowers must refuse a setup with the operator");
    assert!(
        format!("{error:?}").contains(&format!(
            "sent kickoff {} at height",
            stale_kickoff.compute_txid()
        )),
        "setup failed for another reason: {error:?}"
    );
}
