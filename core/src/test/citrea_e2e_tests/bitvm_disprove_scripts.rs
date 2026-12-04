use std::collections::HashMap;

use crate::citrea::{CitreaClient, CitreaClientT};
use crate::config::{
    OperatorKickoffChallengeProofOverrideForTesting, WatchtowerKickoffClaimProofOverrideForTesting,
};
use crate::database::Database;
use crate::protocol::tx::freeze_round;
use crate::protocol::tx::kickoff::{self, KickoffOutput};
use crate::protocol::tx::move_to_vault::{self, MoveToVaultOutput};
use crate::states::garbled_challenge::State as GarbledChallengeState;
use crate::test::common::citrea::{
    create_citrea_e2e_bitcoin_rpcs, get_bridge_params, CitreaE2EData, CITREA_E2E_LCP_START_HEIGHT,
    SECRET_KEYS,
};
use crate::test::common::clementine_utils::{
    disprove_tests_common_setup_with_challenge_operator, load_garbled_challenge_machines,
    print_garbled_challenge_sizes,
};
use crate::test::common::mining::MINE_BLOCK_COUNT;
use crate::test::common::test_actors::TestActors;
use crate::test::common::tx_utils::get_txid_where_utxo_is_spent_while_synced;
use crate::utils::initialize_logger;
use crate::{
    test::common::mining::TestRpcExtensions,
    test::common::{
        citrea::{self},
        create_test_config_with_thread_name,
    },
};
use async_trait::async_trait;
use bitcoin::{OutPoint, Transaction, Txid};
use bitcoincore_rpc::RpcApi;
use citrea_e2e::config::LightClientProverConfig;
use citrea_e2e::node::NodeKind;
use citrea_e2e::{
    config::{BitcoinConfig, SequencerConfig, TestCaseConfig},
    framework::TestFramework,
    test_case::{TestCase, TestCaseRunner},
    Result,
};
use clementine_extended_rpc::ExtendedBitcoinRpc;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChallengeEnd {
    /// The operator's proof was valid: DisproveTimeout spent the freeze.
    DisproveTimeout {
        txid: Txid,
    },
    /// The operator's proof was invalid: the watchtower sent Disprove.
    Disproved {
        txid: Txid,
    },
    Failed(ChallengeFailure),
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChallengeFailure {
    ChallengeTimeout { txid: Txid },
    AssertTimeout { txid: Txid },
    FreezeSpentUnexpectedly { txid: Txid },
    TerminalStateWithoutKnownTx,
}

#[derive(Debug, Clone)]
struct ChallengeTxids {
    freeze_source: OutPoint,
    circuit_generated: Txid,
    assert: Txid,
    assert_timeout: Txid,
    disprove: Txid,
}

async fn wait_for_challenge_end(
    rpc: &ExtendedBitcoinRpc,
    freeze_outpoint: OutPoint,
    freeze_round_tx: &Transaction,
    actors: &TestActors<CitreaClient>,
    e2e: &CitreaE2EData<'_>,
) -> eyre::Result<ChallengeEnd> {
    let challenge_window_end =
        challenge_end_max_height(rpc, freeze_round_tx.compute_txid(), e2e).await?;

    while rpc.get_block_count().await? < challenge_window_end {
        if let Some(outcome) =
            detect_challenge_end(rpc, freeze_outpoint, freeze_round_tx, actors).await?
        {
            return Ok(outcome);
        }

        rpc.mine_blocks_while_synced(MINE_BLOCK_COUNT, actors, Some(e2e))
            .await?;
    }

    Ok(
        detect_challenge_end(rpc, freeze_outpoint, freeze_round_tx, actors)
            .await?
            .unwrap_or(ChallengeEnd::Undetermined),
    )
}

async fn challenge_end_max_height(
    rpc: &ExtendedBitcoinRpc,
    freeze_round_txid: Txid,
    e2e: &CitreaE2EData<'_>,
) -> eyre::Result<u64> {
    let freeze_height = confirmed_tx_height(rpc, freeze_round_txid).await?;
    let params = e2e.config.protocol_paramset();
    let challenge_window = u64::from(params.challenge_timeout_timelock)
        + u64::from(params.assert_timeout_timelock)
        + u64::from(params.disprove_timeout_timelock)
        + u64::from(e2e.config.finality_depth.get()) * 3;
    let max_height = freeze_height + challenge_window;

    tracing::info!(
        freeze_height,
        challenge_timeout = params.challenge_timeout_timelock,
        assert_timeout = params.assert_timeout_timelock,
        disprove_timeout = params.disprove_timeout_timelock,
        finality_depth = e2e.config.finality_depth.get(),
        max_height,
        "computed protocol challenge window end"
    );

    Ok(max_height)
}

async fn confirmed_tx_height(rpc: &ExtendedBitcoinRpc, txid: Txid) -> eyre::Result<u64> {
    let tx = rpc.get_raw_transaction_info(&txid, None).await?;
    let blockhash = tx
        .blockhash
        .ok_or_else(|| eyre::eyre!("transaction {txid} is not confirmed"))?;
    Ok(rpc.get_block_info(&blockhash).await?.height as u64)
}

async fn detect_challenge_end(
    rpc: &ExtendedBitcoinRpc,
    freeze_outpoint: OutPoint,
    freeze_round_tx: &Transaction,
    actors: &TestActors<CitreaClient>,
) -> eyre::Result<Option<ChallengeEnd>> {
    let challenge = load_challenge_snapshot(actors, freeze_round_tx).await?;

    // Disprove does not spend the freeze; Slash spends it later.
    if let Some(challenge) = challenge.as_ref() {
        if is_confirmed(rpc, challenge.txids.disprove).await? {
            return Ok(Some(ChallengeEnd::Disproved {
                txid: challenge.txids.disprove,
            }));
        }
    }

    if let Some(spender) = find_recent_spender(rpc, freeze_outpoint).await? {
        let txid = spender.compute_txid();
        // ChallengeTimeout spends CircuitGenerated's operator connector first, and
        // DisproveTimeout spends Assert's disprove connector first.
        let first_parent = spender.input[0].previous_output.txid;
        if let Some(challenge) = challenge.as_ref() {
            if first_parent == challenge.txids.circuit_generated {
                return Ok(Some(ChallengeEnd::Failed(
                    ChallengeFailure::ChallengeTimeout { txid },
                )));
            }

            if first_parent == challenge.txids.assert {
                return Ok(Some(ChallengeEnd::DisproveTimeout { txid }));
            }
        }

        return Ok(Some(ChallengeEnd::Failed(
            ChallengeFailure::FreezeSpentUnexpectedly { txid },
        )));
    }

    let Some(challenge) = challenge else {
        return Ok(None);
    };

    if is_confirmed(rpc, challenge.txids.assert_timeout).await? {
        return Ok(Some(ChallengeEnd::Failed(
            ChallengeFailure::AssertTimeout {
                txid: challenge.txids.assert_timeout,
            },
        )));
    }

    if challenge.finished {
        return Ok(Some(ChallengeEnd::Failed(
            ChallengeFailure::TerminalStateWithoutKnownTx,
        )));
    }

    Ok(None)
}

async fn load_challenge_snapshot(
    actors: &TestActors<CitreaClient>,
    freeze_round_tx: &Transaction,
) -> eyre::Result<Option<ChallengeSnapshot>> {
    let freeze_source = freeze_round_tx.input[0].previous_output;
    for index in 0..actors.get_num_watchtowers() {
        let Some(watchtower) = actors.get_watchtower_by_index(index) else {
            continue;
        };
        if let Some(snapshot) = load_challenge_snapshot_from_db(&watchtower.db)
            .await?
            .into_iter()
            .find(|snapshot| snapshot.txids.freeze_source == freeze_source)
        {
            return Ok(Some(snapshot));
        }
    }

    for index in 0..actors.get_num_operators() {
        let Some(operator) = actors.get_operator_by_index(index) else {
            continue;
        };
        if let Some(snapshot) =
            load_challenge_snapshot_from_db(&Database::new(&operator.config).await?)
                .await?
                .into_iter()
                .find(|snapshot| snapshot.txids.freeze_source == freeze_source)
        {
            return Ok(Some(snapshot));
        }
    }

    Ok(None)
}

#[derive(Debug, Clone)]
struct ChallengeSnapshot {
    finished: bool,
    txids: ChallengeTxids,
}

async fn load_challenge_snapshot_from_db(db: &Database) -> eyre::Result<Vec<ChallengeSnapshot>> {
    Ok(load_garbled_challenge_machines(db)
        .await?
        .into_iter()
        .map(|(_, machine)| ChallengeSnapshot {
            finished: *machine.state() == GarbledChallengeState::ChallengeFinished,
            txids: ChallengeTxids {
                freeze_source: machine.txs.freeze_source_outpoint,
                circuit_generated: machine.txs.circuit_generated.txid(),
                assert: machine.txs.assert.txid(),
                assert_timeout: machine.txs.assert_timeout.txid(),
                disprove: machine.txs.disprove.txid(),
            },
        })
        .collect())
}

async fn is_confirmed(rpc: &ExtendedBitcoinRpc, txid: Txid) -> eyre::Result<bool> {
    Ok(rpc
        .get_raw_transaction_info(&txid, None)
        .await
        .ok()
        .and_then(|tx| tx.blockhash)
        .is_some())
}

async fn find_recent_spender(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
) -> eyre::Result<Option<Transaction>> {
    let current_height = rpc.get_block_count().await?;
    let search_depth = current_height.min(30);

    for offset in 0..=search_depth {
        let hash = rpc.get_block_hash(current_height - offset).await?;
        let block = rpc.get_block(&hash).await?;
        if let Some(tx) = block.txdata.into_iter().find(|tx| {
            tx.input
                .iter()
                .any(|input| input.previous_output == outpoint)
        }) {
            return Ok(Some(tx));
        }
    }

    Ok(None)
}

fn assert_reimburse_spends_expected_prevouts(
    reimburse_tx: &Transaction,
    move_deposit_outpoint: OutPoint,
    kickoff_reimburse_outpoint: OutPoint,
) {
    assert_eq!(
        reimburse_tx.input.len(),
        3,
        "expected Reimburse to spend MoveToVault deposit, Kickoff reimburse, and next-round reimburse inputs"
    );
    assert_eq!(
        reimburse_tx.input[0].previous_output, move_deposit_outpoint,
        "Reimburse first input does not spend MoveToVault::DepositInMove"
    );
    assert!(
        reimburse_tx
            .input
            .iter()
            .any(|input| input.previous_output == kickoff_reimburse_outpoint),
        "Reimburse transaction does not spend kickoff reimburse outpoint"
    );
}

async fn assert_outpoint_unspent(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
    name: &str,
) -> eyre::Result<()> {
    assert!(
        rpc.get_tx_out(&outpoint.txid, outpoint.vout, Some(false),)
            .await?
            .is_some(),
        "{name} was spent"
    );
    Ok(())
}

#[derive(Clone, Copy)]
struct DisproveTest {
    disrupt_proof: bool,
    malicious_kickoff: bool,
    watchtower_claim_override: Option<WatchtowerKickoffClaimProofOverrideForTesting>,
    operator_challenge_override: Option<OperatorKickoffChallengeProofOverrideForTesting>,
    /// The operator's proof is valid, so the challenge ends in DisproveTimeout. Otherwise the
    /// watchtower sends Disprove.
    expect_operator_wins: bool,
    expect_reimburse: bool,
    challenge_operator_index: usize,
}

#[async_trait]
impl TestCase for DisproveTest {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![
            "-limitancestorsize=1010",
            "-limitdescendantsize=1010",
        ])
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

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        tracing::info!("Starting Citrea");
        let (sequencer, full_node, lc_prover, batch_prover, da) =
            citrea::start_citrea(Self::sequencer_config(), f).await?;
        crate::test::common::mark_citrea_e2e_test_started();

        let lc_prover = lc_prover.unwrap();
        let batch_prover = batch_prover.unwrap();

        let mut config = create_test_config_with_thread_name().await;
        config.test_params.disrupt_proof = self.disrupt_proof;
        config.test_params.watchtower_kickoff_claim_proof_override = self.watchtower_claim_override;
        config.test_params.operator_kickoff_challenge_proof_override =
            self.operator_challenge_override;
        let num_operators = config.test_params.all_operators_secret_keys.len();
        assert!(
            self.challenge_operator_index < num_operators,
            "challenge_operator_index {} must refer to an existing operator ({num_operators} configured)",
            self.challenge_operator_index
        );
        let num_watchtowers = config.test_params.all_watchtower_secret_keys.len();
        assert!(
            self.challenge_operator_index < num_watchtowers,
            "challenge_operator_index {} must refer to an existing watchtower ({num_watchtowers} configured)",
            self.challenge_operator_index
        );
        if let Some(end_round_after_num_kickoffs) = config
            .test_params
            .end_round_after_num_kickoffs_override_for_testing()
        {
            config.operator_config_mut().end_round_after_num_kickoffs =
                end_round_after_num_kickoffs;
        }

        citrea::update_config_with_citrea_e2e_values(
            &mut config,
            da.get(0).expect("There is a bitcoin node"),
            sequencer,
            Some((
                lc_prover.config.rollup.rpc.bind_host.as_str(),
                lc_prover.config.rollup.rpc.bind_port,
            )),
        )
        .await?;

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

        let bitcoin_rpcs = create_citrea_e2e_bitcoin_rpcs(&rpc, da).await?;
        let citrea_e2e_data = CitreaE2EData {
            sequencer,
            full_node,
            lc_prover,
            batch_prover,
            bitcoin_nodes: da,
            bitcoin_rpcs,
            config: config.clone(),
            citrea_client: &citrea_client,
            rpc: &rpc,
        };

        let setup = disprove_tests_common_setup_with_challenge_operator(
            &citrea_e2e_data,
            self.malicious_kickoff,
            self.watchtower_claim_override,
            self.challenge_operator_index,
        )
        .await;
        assert_eq!(
            setup.freeze_round_tx.compute_txid(),
            setup.freeze_round_txid
        );
        tracing::info!(
            kickoff_txid = %setup.kickoff_txid,
            freeze_round_txid = %setup.freeze_round_txid,
            "current challenge path setup completed"
        );

        let freeze_outpoint = freeze_round::freeze_outpoint(setup.freeze_round_txid);
        let kickoff_reimburse_outpoint = OutPoint {
            txid: setup.kickoff_txid,
            vout: kickoff::spec()
                .output_index(&KickoffOutput::Reimburse)
                .expect("kickoff reimburse output must exist") as u32,
        };

        let outcome = wait_for_challenge_end(
            &rpc,
            freeze_outpoint,
            &setup.freeze_round_tx,
            &setup.actors,
            &citrea_e2e_data,
        )
        .await
        .unwrap_or_else(|err| panic!("failed while waiting for challenge end: {err:?}"));

        if !self.expect_operator_wins {
            let txid = match &outcome {
                ChallengeEnd::Disproved { txid } => *txid,
                unexpected => {
                    panic!("expected the watchtower to send Disprove, got {unexpected:?}")
                }
            };
            let disprove_tx = rpc.get_raw_transaction(&txid, None).await?;
            assert!(
                disprove_tx
                    .input
                    .iter()
                    .all(|input| input.previous_output != freeze_outpoint),
                "Disprove must not spend the freeze"
            );
            assert_outpoint_unspent(&rpc, kickoff_reimburse_outpoint, "kickoff reimburse")
                .await
                .unwrap_or_else(|err| {
                    panic!("failed while checking kickoff reimburse outpoint: {err:?}")
                });
            tracing::info!(
                ?outcome,
                "Watchtower disproved the operator proof; reimburse outpoint remains unspent"
            );
            let _ = print_garbled_challenge_sizes(&setup.actors, &rpc, (0, 0))
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "failed to print garbled challenge sizes");
                });
            return Ok(());
        }

        let txid = match outcome {
            ChallengeEnd::DisproveTimeout { txid } => txid,
            unexpected => panic!("expected DisproveTimeout, got {unexpected:?}"),
        };

        tracing::info!("DisproveTimeout txid: {:?}", txid);
        let disprove_timeout_tx = rpc.get_raw_transaction(&txid, None).await?;

        assert_eq!(
            disprove_timeout_tx.input.len(),
            2,
            "expected DisproveTimeout to spend the disprove connector and the freeze"
        );
        assert_eq!(
            disprove_timeout_tx.input[1].previous_output, freeze_outpoint,
            "DisproveTimeout does not spend the FreezeRound freeze outpoint"
        );

        tracing::info!("DisproveTimeout transaction is onchain");

        if !self.expect_reimburse {
            assert_outpoint_unspent(&rpc, kickoff_reimburse_outpoint, "kickoff reimburse")
                .await
                .unwrap_or_else(|err| {
                    panic!("failed while checking kickoff reimburse outpoint: {err:?}")
                });
            tracing::info!(
                "DisproveTimeout transaction is onchain and kickoff reimburse remains unspent"
            );
            let _ = print_garbled_challenge_sizes(&setup.actors, &rpc, (0, 0))
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "failed to print garbled challenge sizes");
                });
            return Ok(());
        }

        let move_deposit_outpoint = OutPoint {
            txid: setup.move_txid,
            vout: move_to_vault::spec()
                .output_index(&MoveToVaultOutput::DepositInMove)
                .expect("move to vault deposit output must exist") as u32,
        };

        let reimburse_txid = get_txid_where_utxo_is_spent_while_synced(
            &rpc,
            kickoff_reimburse_outpoint,
            &setup.actors,
            Some(&citrea_e2e_data),
        )
        .await
        .unwrap_or_else(|err| panic!("failed while waiting for automatic Reimburse: {err:?}"));
        let reimburse_tx = rpc.get_raw_transaction(&reimburse_txid, None).await?;
        assert_reimburse_spends_expected_prevouts(
            &reimburse_tx,
            move_deposit_outpoint,
            kickoff_reimburse_outpoint,
        );

        tracing::info!(
            "Automatic Reimburse transaction is onchain: {:?}",
            reimburse_txid
        );
        let _ = print_garbled_challenge_sizes(&setup.actors, &rpc, (0, 0))
            .await
            .inspect_err(|error| {
                tracing::error!(?error, "failed to print garbled challenge sizes");
            });
        Ok(())
    }
}

/// Runs one disprove scenario on a fresh Citrea stack, retrying failures before the test starts.
async fn run_disprove_case(test: DisproveTest) -> Result<()> {
    initialize_logger(Some(::tracing::level_filters::LevelFilter::DEBUG))
        .expect("Failed to initialize logger");
    crate::test::common::run_citrea_e2e_with_retry(|| TestCaseRunner::new(test).run()).await
}

/// Tests the current garbled challenge disprove path in a healthy state.
///
/// # Arrange
/// * Sets up full Citrea stack with sequencer, DA node, batch prover, and light client prover.
/// * Uses default bridge configuration without any intentional disruption.
///
/// # Act
/// * Executes deposit and withdrawal flows.
/// * Processes the payout and real kickoff transactions.
/// * Manually marks the real kickoff as signer 0's challenge target.
/// * Queues FreezeRound of round 0 in signer 0's tx_sender.
/// * Waits for the operator's Assert, which reveals a valid proof.
///
/// # Assert
/// * Confirms that the operator's DisproveTimeout transaction is included on Bitcoin.
/// * Verifies that it spends the `FreezeRound::Freeze` output.
/// * Waits for the corresponding automatic Reimburse transaction and verifies that it spends
///   the `MoveToVault::DepositInMove` and kickoff reimburse outputs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn challenge_truthful_can_reimburse() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: false,
        watchtower_claim_override: None,
        operator_challenge_override: None,
        expect_operator_wins: true,
        expect_reimburse: true,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that a disrupted operator proof releases an Argo key, even if kickoff was truthful.
///
/// # Assert
/// * Confirms that the watchtower's Disprove transaction is included on Bitcoin.
/// * Verifies that Disprove does not spend the `FreezeRound::Freeze` output.
/// * Verifies that the kickoff reimburse output is still unspent, so Reimburse was not sent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn disprove_malformed_proof() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: true,
        malicious_kickoff: false,
        watchtower_claim_override: None,
        operator_challenge_override: None,
        expect_operator_wins: false,
        expect_reimburse: false,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that a malicious kickoff does not block reimbursement when the watchtower
/// posts a claim with a corrupted Groth16 proof.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn malicious_kickoff_wrong_watchtower_proof() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: true,
        watchtower_claim_override: Some(
            WatchtowerKickoffClaimProofOverrideForTesting::CorruptGroth16Proof,
        ),
        operator_challenge_override: None,
        expect_operator_wins: true,
        expect_reimburse: true,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that a malicious kickoff cannot trigger reimbursement when the watchtower
/// posts a correct claim proof for that kickoff.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn malicious_kickoff_correct_watchtower_proof_cannot_reimburse() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: true,
        watchtower_claim_override: None,
        operator_challenge_override: Some(
            OperatorKickoffChallengeProofOverrideForTesting::DummyProof,
        ),
        expect_operator_wins: false,
        expect_reimburse: false,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that a malicious kickoff does not block reimbursement when the watchtower
/// accidentally claims a separate truthful kickoff txid.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn malicious_kickoff_wrong_watchtower_kickoff_txid() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: true,
        watchtower_claim_override: Some(
            WatchtowerKickoffClaimProofOverrideForTesting::ClaimFirstTruthfulKickoffAfterTarget,
        ),
        operator_challenge_override: None,
        expect_operator_wins: true,
        expect_reimburse: true,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that an operator can disprove a watchtower claim that assigns another
/// operator's malicious kickoff to them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn malicious_kickoff_against_idle_operator_can_disprove() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: true,
        watchtower_claim_override: None,
        operator_challenge_override: None,
        expect_operator_wins: true,
        expect_reimburse: false,
        challenge_operator_index: 1,
    })
    .await
}

/// Tests that a malicious kickoff does not block reimbursement when the watchtower
/// signs the right kickoff txid at the wrong block height.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn malicious_kickoff_wrong_watchtower_block_height() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: true,
        watchtower_claim_override: Some(
            WatchtowerKickoffClaimProofOverrideForTesting::AddToBlockHeight(1),
        ),
        operator_challenge_override: None,
        expect_operator_wins: true,
        expect_reimburse: true,
        challenge_operator_index: 0,
    })
    .await
}

/// Tests that an operator proof made with non-setup Winternitz public inputs is disproved and
/// cannot trigger reimbursement.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "This test is too slow, run separately"]
async fn wrong_fixed_g16_inputs_cannot_reimburse() -> Result<()> {
    run_disprove_case(DisproveTest {
        disrupt_proof: false,
        malicious_kickoff: false,
        watchtower_claim_override: None,
        operator_challenge_override: Some(
            OperatorKickoffChallengeProofOverrideForTesting::WrongFixedG16Inputs,
        ),
        expect_operator_wins: false,
        expect_reimburse: false,
        challenge_operator_index: 0,
    })
    .await
}
