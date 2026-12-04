//! Measures accepted deposit signing time with parallel operators and parallel deposits.
//!
//! Run with an optimized profile; the dev profile does not optimize secp256k1. For example:
//! `cargo test -p clementine-core --features integration-tests --lib --config 'profile.bench-opt.inherits="release"' --config 'profile.bench-opt.lto=false' --config 'profile.bench-opt.codegen-units=16' --profile bench-opt deposit_signing_benchmark -- --ignored --nocapture`
//!
//! `BENCH_SIGNERS`, `BENCH_OPERATORS` and `BENCH_DEPOSITS` override the actor and deposit counts.
//!
//! `BENCH_DB_PORT` selects a local PostgreSQL port. Use a server with trust authentication: the
//! sqlx SCRAM handshake yields about 800 times per connection, so when every actor shares one
//! saturated runtime, signer pools cannot open connections within the acquire timeout.

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use bitcoin::secp256k1::{rand, SecretKey};
use bitcoin::OutPoint;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use clementine_primitives::EVMAddress;

use crate::actor::Actor;
use crate::citrea::CitreaClientT;
use crate::config::protocol::MAINNET_PARAMSET;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::proto::Deposit;
use crate::protocol::deposit::{BaseDepositData, DepositData, DepositInfo, DepositType};
use crate::test::common::citrea::MockCitreaClient;
use crate::test::common::mining::TestRpcExtensions as _;
use crate::test::common::test_actors::TestActors;
use crate::test::common::{
    create_regtest_rpc, create_test_config_with_thread_name, get_deposit_address,
    initialize_database, test_security_council,
};
use clementine_extended_rpc::ExtendedBitcoinRpc;

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(600);

/// Bitcoin Core rejects an unconfirmed chain longer than 25. Deposit funding and CPFP fee-payer
/// transactions both spend the previous send's change, so confirm a batch before it reaches that.
const MEMPOOL_CHAIN_LIMIT: usize = 20;

fn env_count(name: &str, default: usize) -> usize {
    std::env::var(name)
        .map(|value| value.parse().expect("benchmark count must be a number"))
        .unwrap_or(default)
}

fn random_secret_keys(count: usize) -> Vec<SecretKey> {
    (0..count)
        .map(|_| SecretKey::new(&mut rand::thread_rng()))
        .collect()
}

/// Sends `count` deposits, mines them to finality and registers them in the mock contract.
async fn create_deposits(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    actors: &TestActors<MockCitreaClient>,
    count: usize,
) -> Vec<DepositInfo> {
    let evm_address = EVMAddress([1u8; 20]);
    let recovery = Actor::new(config.secret_key, config.protocol_paramset().network).address;
    let signers = actors.get_signer_xonly_pks();
    let (deposit_address, _) = get_deposit_address(config, evm_address, signers.clone()).unwrap();

    let mut outpoints: Vec<OutPoint> = Vec::with_capacity(count);
    for sent in 0..count {
        outpoints.push(
            rpc.send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
                .await
                .unwrap(),
        );
        if (sent + 1) % MEMPOOL_CHAIN_LIMIT == 0 {
            rpc.mine_blocks(1).await.unwrap();
        }
    }
    rpc.mine_blocks_while_synced(DEFAULT_FINALITY_DEPTH + 1, actors, None)
        .await
        .unwrap();

    let mut deposit_infos = Vec::with_capacity(count);
    for deposit_outpoint in outpoints {
        let deposit_info = DepositInfo {
            deposit_outpoint,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: recovery.as_unchecked().to_owned(),
            }),
        };
        let deposit_data = DepositData::new(
            config.protocol_paramset().bridge_version,
            deposit_info.clone(),
            signers.clone(),
            test_security_council(config),
        )
        .unwrap();
        MockCitreaClient::set_test_contract_state_from_deposit_data(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            config.citrea_request_timeout,
            &deposit_data,
            actors.get_operators_xonly_pks(),
        )
        .await
        .unwrap();
        deposit_infos.push(deposit_info);
    }
    deposit_infos
}

/// Waits until every deposit job after `last_deposit_id` completes and returns the time from
/// acceptance to completion of each one, in seconds.
///
/// Mines one block each time another batch of deposits has completed. Operators fund one
/// unconfirmed CPFP fee-payer per deposit from the previous fee-payer's change, and nothing else
/// mines while this waits.
async fn wait_for_deposit_jobs(
    db: &Database,
    rpc: &ExtendedBitcoinRpc,
    last_deposit_id: i32,
    count: usize,
) -> Vec<f64> {
    let start = Instant::now();
    let mut confirmed_completions = 0;
    loop {
        let jobs = sqlx::query_as::<_, (Option<f64>, Option<String>)>(
            "SELECT EXTRACT(EPOCH FROM (completed_at - created_at))::float8, last_error
             FROM aggregator_deposit_jobs
             WHERE deposit_id > $1;",
        )
        .bind(last_deposit_id)
        .fetch_all(&db.connection)
        .await
        .unwrap();
        if let Some(error) = jobs.iter().find_map(|(_, error)| error.as_ref()) {
            panic!("deposit attempt failed: {error}");
        }
        let latencies = jobs
            .iter()
            .filter_map(|(latency, _)| *latency)
            .collect::<Vec<_>>();
        if latencies.len() >= confirmed_completions + MEMPOOL_CHAIN_LIMIT {
            rpc.mine_blocks(1).await.unwrap();
            confirmed_completions = latencies.len();
        }
        if jobs.len() == count && latencies.len() == count {
            return latencies;
        }
        assert!(
            start.elapsed() < SCENARIO_TIMEOUT,
            "deposits did not complete within {SCENARIO_TIMEOUT:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark"]
async fn deposit_signing_benchmark() {
    let num_signers = env_count("BENCH_SIGNERS", 4);
    let num_operators = env_count("BENCH_OPERATORS", 4);
    let num_deposits = env_count("BENCH_DEPOSITS", 100);

    const DEPOSIT_CONCURRENCY: usize = 2;
    const OPERATOR_CONCURRENCY: usize = 2;

    let mut config = create_test_config_with_thread_name().await;
    let mut paramset = *config.protocol_paramset();
    paramset.num_round_txs = MAINNET_PARAMSET.num_round_txs;
    paramset.num_kickoffs_per_round = MAINNET_PARAMSET.num_kickoffs_per_round;
    paramset.extended_round_num_kickoffs = MAINNET_PARAMSET.extended_round_num_kickoffs;
    paramset.num_signed_extended_kickoffs_per_deposit =
        MAINNET_PARAMSET.num_signed_extended_kickoffs_per_deposit;
    // Signing cost does not depend on the amount. The regtest amount is 10 BTC, and the faucet
    // cannot fund that across every deposit of every scenario.
    paramset.bridge_amount = bitcoin::Amount::from_sat(10_000);
    config.protocol_paramset = Box::leak(Box::new(paramset));
    config.test_params.all_signers_secret_keys = random_secret_keys(num_signers);
    config.test_params.all_operators_secret_keys = random_secret_keys(num_operators);
    if let Ok(port) = std::env::var("BENCH_DB_PORT") {
        config.postgres.port = port.parse().expect("BENCH_DB_PORT must be a port");
        initialize_database(&config).await;
    }

    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();
    let mut actors = TestActors::<MockCitreaClient>::new(&config).await.unwrap();

    let scenarios = [
        (1, 1),
        (OPERATOR_CONCURRENCY, 1),
        (1, DEPOSIT_CONCURRENCY),
        (OPERATOR_CONCURRENCY, DEPOSIT_CONCURRENCY),
    ];
    let mut results: Vec<(usize, usize, Duration, f64, f64)> = Vec::new();
    for (operator_concurrency, deposit_concurrency) in scenarios {
        actors
            .restart_aggregator_with_deposit_concurrency(
                NonZeroUsize::new(deposit_concurrency).unwrap(),
                NonZeroUsize::new(operator_concurrency).unwrap(),
            )
            .await
            .unwrap();
        let db = Database::new(&actors.aggregator.config).await.unwrap();
        let (last_deposit_id,) = sqlx::query_as::<_, (i32,)>(
            "SELECT COALESCE(MAX(deposit_id), 0) FROM aggregator_deposit_jobs;",
        )
        .fetch_one(&db.connection)
        .await
        .unwrap();
        let deposit_infos = create_deposits(&config, &rpc, &actors, num_deposits).await;

        let mut aggregator = actors.get_aggregator();
        let start = Instant::now();
        for deposit_info in deposit_infos {
            aggregator
                .new_deposit(Deposit::from(deposit_info))
                .await
                .unwrap();
        }
        let latencies = wait_for_deposit_jobs(&db, &rpc, last_deposit_id, num_deposits).await;
        let total = start.elapsed();
        rpc.mine_blocks_while_synced(1, &actors, None)
            .await
            .unwrap();

        let mean = latencies.iter().sum::<f64>() / latencies.len() as f64;
        let max = latencies.iter().copied().fold(0.0, f64::max);
        println!(
            "BENCH operators={operator_concurrency} deposits={deposit_concurrency} total={:.1}s per_deposit={:.1}s mean_latency={mean:.1}s max_latency={max:.1}s",
            total.as_secs_f64(),
            total.as_secs_f64() / num_deposits as f64,
        );
        results.push((operator_concurrency, deposit_concurrency, total, mean, max));
    }

    println!(
        "BENCH {num_signers} signers, {num_operators} operators, {num_deposits} deposits, {} signatures per operator per signer",
        config.get_num_required_signer_sigs_for_operator()
    );
    println!("BENCH | operator limit | deposit limit | total | per deposit | mean latency | max latency |");
    for (operator_concurrency, deposit_concurrency, total, mean, max) in results {
        println!(
            "BENCH | {operator_concurrency} | {deposit_concurrency} | {:.1}s | {:.1}s | {mean:.1}s | {max:.1}s |",
            total.as_secs_f64(),
            total.as_secs_f64() / num_deposits as f64,
        );
    }
}
