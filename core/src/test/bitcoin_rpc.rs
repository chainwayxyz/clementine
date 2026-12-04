//! Tests of the Bitcoin RPC client against regtest and Citrea E2E nodes.

use std::collections::HashMap;

use crate::actor::Actor;
use crate::test::common::create_regtest_rpc;
use crate::test::common::{create_test_config_with_thread_name, run_citrea_e2e_with_retry};
use bitcoin::hashes::Hash;
use bitcoin::{amount, key::Keypair, Address, XOnlyPublicKey};
use bitcoin::{Amount, OutPoint, Transaction};
use bitcoincore_rpc::json::CreateRawTransactionInput;
use bitcoincore_rpc::RpcApi;
use citrea_e2e::config::{BitcoinConfig, TestCaseDockerConfig};
use citrea_e2e::node::NodeKind;
use citrea_e2e::test_case::TestCaseRunner;
use citrea_e2e::Result;
use citrea_e2e::{config::TestCaseConfig, framework::TestFramework, test_case::TestCase};
use clementine_config::MempoolConfig;
use clementine_extended_rpc::BitcoinRPCError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::FeeRateKvb;
use clementine_primitives::SECP;
use tonic::async_trait;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Starts a mempool.space stub that reports `tip_height` without a genesis endpoint.
async fn pending_mempool_space_stub_at_height(tip_height: u32) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/blocks/tip/height"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tip_height.to_string()))
        .mount(&server)
        .await;
    server
}

/// Starts a verified mempool.space stub for `network` that always reports `tip_height`.
async fn mempool_space_stub_at_height(tip_height: u32, network: bitcoin::Network) -> MockServer {
    let server = pending_mempool_space_stub_at_height(tip_height).await;
    Mock::given(method("GET"))
        .and(path("/api/block-height/0"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                bitcoin::constants::genesis_block(network)
                    .block_hash()
                    .to_string(),
            ),
        )
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn cross_checked_chain_height_rejects_a_slow_local_node() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc();
    rpc.mine_blocks(2).await.unwrap();
    let local_tip = rpc.get_current_chain_height().await.unwrap();

    // Attaches a stub reporting `tip_height`. The host is the full API base, so the tip
    // endpoint hangs directly off it.
    let with_tip_at = async |tip_height: u32| {
        let server = mempool_space_stub_at_height(tip_height, bitcoin::Network::Regtest).await;
        let config = MempoolConfig {
            host: Some(server.uri()),
            ..Default::default()
        };
        let checked = rpc
            .clone()
            .with_mempool(&config, bitcoin::Network::Regtest)
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !checked.is_mempool_verified() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("mempool API host was not verified");
        (checked, server)
    };

    // Without a configured host there is nothing to cross-check against.
    let chain_height = rpc.cross_checked_chain_height(3).await.unwrap();
    assert_eq!(chain_height, local_tip);

    let pending_server = pending_mempool_space_stub_at_height(local_tip).await;
    let pending = rpc
        .clone()
        .with_mempool(
            &MempoolConfig {
                host: Some(pending_server.uri()),
                ..Default::default()
            },
            bitcoin::Network::Regtest,
        )
        .unwrap();
    let error = pending.cross_checked_chain_height(3).await.unwrap_err();
    assert!(error.to_string().contains("is not yet verified"));

    let (checked, _server) = with_tip_at(local_tip).await;
    assert_eq!(
        checked.cross_checked_chain_height(3).await.unwrap(),
        local_tip
    );

    // An external tip behind the local node is not a local lag.
    let (checked, _server) = with_tip_at(local_tip.saturating_sub(1)).await;
    assert_eq!(
        checked.cross_checked_chain_height(3).await.unwrap(),
        local_tip
    );

    // A lag within the allowance is tolerated.
    let (checked, _server) = with_tip_at(local_tip + 3).await;
    assert_eq!(
        checked.cross_checked_chain_height(3).await.unwrap(),
        local_tip
    );

    let (checked, _server) = with_tip_at(local_tip + 4).await;
    let error = checked.cross_checked_chain_height(3).await.unwrap_err();
    assert!(error.to_string().contains("4 blocks behind mempool.space"));
}

#[tokio::test]
async fn test_rpc_connection_rejects_invalid_credentials() {
    use secrecy::SecretString;

    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;

    // Get a working connection first
    let working_rpc = regtest.rpc();
    let url = working_rpc.url().to_string();

    // Create connection with invalid credentials
    let invalid_user = SecretString::new("invalid_user".to_string().into());
    let invalid_password = SecretString::new("invalid_password".to_string().into());

    let res = ExtendedBitcoinRpc::connect(
        &clementine_config::BitcoinRpcConfig {
            url,
            user: invalid_user,
            password: invalid_password,
        },
        config.finality_depth,
        None,
    )
    .await;

    assert!(res.is_err());
}

#[tokio::test]
async fn tx_checks_in_mempool_and_on_chain() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc();

    let keypair = Keypair::from_secret_key(&SECP, &config.secret_key);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
    let address = Address::p2tr(&SECP, xonly, None, config.protocol_paramset.network);

    let amount = amount::Amount::from_sat(10000);

    // Prepare a transaction.
    let utxo = rpc.send_to_address(&address, amount).await.unwrap();
    let tx = rpc.get_tx_of_txid(&utxo.txid).await.unwrap();
    let txid = tx.compute_txid();
    tracing::debug!("TXID: {}", txid);

    assert_eq!(tx.output[utxo.vout as usize].value, amount);
    assert_eq!(
        tx.output[utxo.vout as usize].script_pubkey,
        address.script_pubkey()
    );
    assert_eq!(utxo.txid, txid);

    // In mempool.
    assert!(rpc.confirmation_blocks(&utxo.txid).await.is_err());
    assert!(rpc.get_blockhash_of_tx(&utxo.txid).await.is_err());
    assert!(!rpc.is_tx_on_chain(&txid).await.unwrap());
    assert!(rpc.is_utxo_spent(&utxo).await.is_err());

    rpc.mine_blocks(1).await.unwrap();
    let height = rpc.get_block_count().await.unwrap();
    assert_eq!(height as u32, rpc.get_current_chain_height().await.unwrap());
    let blockhash = rpc.get_block_hash(height).await.unwrap();

    // On chain.
    assert_eq!(rpc.confirmation_blocks(&utxo.txid).await.unwrap(), 1);
    assert_eq!(
        rpc.get_blockhash_of_tx(&utxo.txid).await.unwrap(),
        blockhash
    );
    assert_eq!(rpc.get_tx_of_txid(&txid).await.unwrap(), tx);
    assert!(rpc.is_tx_on_chain(&txid).await.unwrap());
    assert!(!rpc.is_utxo_spent(&utxo).await.unwrap());

    // Doesn't matter if in mempool or on chain.
    let txout = rpc.get_txout_from_outpoint(&utxo).await.unwrap();
    assert_eq!(txout.value, amount);
    assert_eq!(rpc.get_tx_of_txid(&txid).await.unwrap(), tx);

    let height = rpc.get_current_chain_height().await.unwrap();
    let (hash, header) = rpc.get_block_info_by_height(height.into()).await.unwrap();
    assert_eq!(blockhash, hash);
    assert_eq!(rpc.get_block_header(&hash).await.unwrap(), header);
}

async fn signed_wallet_spend(
    rpc: &ExtendedBitcoinRpc,
    prevouts: &[OutPoint],
    value: Amount,
) -> Transaction {
    let address = rpc.get_new_wallet_address().await.unwrap();
    let mut outputs = HashMap::new();
    outputs.insert(address.to_string(), value);
    let inputs: Vec<CreateRawTransactionInput> = prevouts
        .iter()
        .map(|prevout| CreateRawTransactionInput {
            txid: prevout.txid,
            vout: prevout.vout,
            sequence: None,
            weight: None,
        })
        .collect();
    let raw_tx = rpc
        .create_raw_transaction(&inputs, &outputs, None, Some(false))
        .await
        .unwrap();
    let signed = rpc
        .sign_raw_transaction_with_wallet(&raw_tx, None, None)
        .await
        .unwrap();
    assert!(
        signed.complete,
        "wallet failed to sign: {:?}",
        signed.errors
    );
    signed.transaction().unwrap()
}

#[tokio::test]
async fn confirmed_rpc_helpers_filter_unconfirmed_unspent_and_reorged() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc();
    let address = rpc.get_new_wallet_address().await.unwrap();
    let amount = Amount::from_sat(100_000);

    let unspent = rpc.send_to_address(&address, amount).await.unwrap();
    let mempool_spent = rpc.send_to_address(&address, amount).await.unwrap();
    let confirmed_spent = rpc.send_to_address(&address, amount).await.unwrap();
    rpc.mine_blocks(1).await.unwrap();

    let confirmed_tx = signed_wallet_spend(rpc, &[confirmed_spent], Amount::from_sat(90_000)).await;
    let confirmed_txid = rpc.send_raw_transaction(&confirmed_tx).await.unwrap();
    rpc.mine_blocks(1).await.unwrap();
    let confirmed_height = rpc.get_current_chain_height().await.unwrap();
    let confirmed_block = rpc.get_best_block_hash().await.unwrap();

    let mempool_tx = signed_wallet_spend(rpc, &[mempool_spent], Amount::from_sat(90_000)).await;
    let mempool_txid = rpc.send_raw_transaction(&mempool_tx).await.unwrap();

    assert!(!rpc.is_spent_including_mempool(&unspent).await.unwrap());
    assert!(rpc
        .is_spent_including_mempool(&mempool_spent)
        .await
        .unwrap());
    assert!(rpc
        .is_spent_including_mempool(&confirmed_spent)
        .await
        .unwrap());
    assert!(rpc
        .is_spent_including_mempool(&OutPoint::new(bitcoin::Txid::all_zeros(), 0))
        .await
        .is_err());
    assert!(rpc
        .is_spent_including_mempool(&OutPoint {
            txid: unspent.txid,
            vout: u32::MAX,
        })
        .await
        .is_err());
    assert!(rpc
        .spent_on_or_before(&confirmed_spent, confirmed_height)
        .await
        .unwrap());
    assert!(!rpc
        .spent_on_or_before(&confirmed_spent, confirmed_height - 1)
        .await
        .unwrap());
    assert!(!rpc
        .spent_on_or_before(&unspent, confirmed_height)
        .await
        .unwrap());
    assert!(!rpc
        .spent_on_or_before(&mempool_spent, confirmed_height)
        .await
        .unwrap());

    let confirmed_refs = rpc
        .confirmed_spender_refs(
            &[unspent, mempool_spent, confirmed_spent],
            Some(confirmed_height),
        )
        .await
        .unwrap();
    assert_eq!(
        confirmed_refs.get(&confirmed_spent).map(|spend| spend.txid),
        Some(confirmed_txid)
    );
    assert!(!confirmed_refs.contains_key(&unspent));
    assert!(!confirmed_refs.contains_key(&mempool_spent));
    assert!(rpc
        .confirmed_spender_refs(&[confirmed_spent], Some(confirmed_height - 1))
        .await
        .unwrap()
        .is_empty());

    let tx_heights = rpc
        .confirmed_tx_heights(&[confirmed_txid, mempool_txid, bitcoin::Txid::all_zeros()])
        .await
        .unwrap();
    assert_eq!(tx_heights, vec![(confirmed_txid, confirmed_height)]);

    rpc.invalidate_block(&confirmed_block).await.unwrap();
    assert!(!rpc.is_tx_on_chain(&confirmed_txid).await.unwrap());
    assert!(rpc
        .confirmed_tx_heights(&[confirmed_txid])
        .await
        .unwrap()
        .is_empty());
    assert!(!rpc
        .spent_on_or_before(&confirmed_spent, confirmed_height)
        .await
        .unwrap());
    assert!(rpc
        .confirmed_spender_refs(&[confirmed_spent], Some(confirmed_height))
        .await
        .unwrap()
        .is_empty());
    rpc.reconsider_block(&confirmed_block).await.unwrap();
}

#[tokio::test]
async fn create_bump_fee_tx() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc();

    let keypair = Keypair::from_secret_key(&SECP, &config.secret_key);
    let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
    let address = Address::p2tr(&SECP, xonly, None, config.protocol_paramset.network);

    let amount = amount::Amount::from_sat(10000);

    // Confirmed transaction cannot be fee bumped.
    let utxo = rpc.send_to_address(&address, amount).await.unwrap();
    rpc.mine_blocks(1).await.unwrap();
    assert!(rpc
        .create_bump_fee_tx(utxo.txid, FeeRateKvb::from_sat_per_vb(1).unwrap())
        .await
        .inspect_err(|e| {
            match e {
                BitcoinRPCError::TransactionAlreadyInBlock(_) => {}
                _ => panic!("Unexpected error: {e:?}"),
            }
        })
        .is_err());

    let current_fee_rate = FeeRateKvb::from_sat_per_vb_unchecked(1);

    // Trying to bump a transaction with a fee rate that is already enough
    // should return no replacement.
    let utxo = rpc.send_to_address(&address, amount).await.unwrap();
    let bumped_tx = rpc
        .create_bump_fee_tx(utxo.txid, current_fee_rate)
        .await
        .unwrap();
    assert!(bumped_tx.is_none());

    // A bigger fee rate should return a signed replacement that the node accepts.
    let new_fee_rate = FeeRateKvb::from_sat_per_vb_unchecked(10000);
    let bumped_tx = rpc
        .create_bump_fee_tx(utxo.txid, new_fee_rate)
        .await
        .unwrap()
        .expect("fee rate is higher, so a replacement is needed");
    let bumped_txid = rpc.send_raw_transaction(&bumped_tx).await.unwrap();
    assert_ne!(bumped_txid, utxo.txid);
}

struct ReorgChecks;
#[async_trait]
impl TestCase for ReorgChecks {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![])
    }

    fn test_config() -> TestCaseConfig {
        TestCaseConfig {
            with_sequencer: false,
            with_batch_prover: false,
            n_nodes: HashMap::from([(NodeKind::Bitcoin, 2)]),
            docker: TestCaseDockerConfig {
                bitcoin: true,
                citrea: false,
            },
            ..Default::default()
        }
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        crate::test::common::mark_citrea_e2e_test_started();
        let (da0, da1) = (
            f.bitcoin_nodes.get(0).unwrap(),
            f.bitcoin_nodes.get(1).unwrap(),
        );

        let mut config = create_test_config_with_thread_name().await;
        config.bitcoin_rpc.user = da0.config.rpc_user.clone().into();
        config.bitcoin_rpc.password = da0.config.rpc_password.clone().into();
        config.bitcoin_rpc.url = format!(
            "http://127.0.0.1:{}/wallet/{}",
            da0.config.rpc_port,
            NodeKind::Bitcoin
        );

        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();

        // Reorg starts here.
        f.bitcoin_nodes.disconnect_nodes().await?;

        let before_reorg_tip_height = rpc.get_block_count().await?;
        let before_reorg_tip_hash = rpc.get_block_hash(before_reorg_tip_height).await?;

        let address = Actor::new(config.secret_key, config.protocol_paramset.network).address;
        let tx = rpc
            .send_to_address(&address, Amount::from_sat(10000))
            .await?;

        assert!(!rpc.is_tx_on_chain(&tx.txid).await?);
        rpc.mine_blocks(1).await?;
        assert!(rpc.is_tx_on_chain(&tx.txid).await?);

        // Make the second branch longer and perform a reorg.
        let reorg_depth = 4;
        da1.generate(reorg_depth).await.unwrap();
        f.bitcoin_nodes.connect_nodes().await?;
        f.bitcoin_nodes.wait_for_sync(None).await?;

        // Check that reorg happened.
        let current_tip_height = rpc.get_block_count().await?;
        assert_eq!(
            before_reorg_tip_height + reorg_depth,
            current_tip_height,
            "Re-org did not occur"
        );
        let current_tip_hash = rpc.get_block_hash(current_tip_height).await?;
        assert_ne!(
            before_reorg_tip_hash, current_tip_hash,
            "Re-org did not occur"
        );

        assert!(!rpc.is_tx_on_chain(&tx.txid).await?);

        Ok(())
    }
}

#[tokio::test]
async fn reorg_checks() -> Result<()> {
    run_citrea_e2e_with_retry(|| TestCaseRunner::new(ReorgChecks).run()).await
}

mod retry_config_tests {
    use clementine_extended_rpc::RetryConfig;

    use std::time::Duration;

    #[test]
    fn test_retry_config_default() {
        let config = RetryConfig::default();
        assert_eq!(config.initial_delay_millis, 100);
        assert_eq!(config.max_delay, Duration::from_secs(30));
        assert_eq!(config.max_attempts, 5);
        assert_eq!(config.backoff_multiplier, 2);
        assert!(!config.is_jitter);
    }

    #[test]
    fn test_retry_config_custom() {
        let initial = 200;
        let max = Duration::from_secs(10);
        let attempts = 7;
        let backoff_multiplier = 3;
        let jitter = true;
        let config = RetryConfig::new(initial, max, attempts, backoff_multiplier, jitter);
        assert_eq!(config.initial_delay_millis, initial);
        assert_eq!(config.max_delay, max);
        assert_eq!(config.max_attempts, attempts);
        assert_eq!(config.backoff_multiplier, backoff_multiplier);
        assert!(config.is_jitter);
    }

    #[test]
    fn test_retry_strategy_initial_delay() {
        // Test that the first delay matches the expected initial_delay_millis
        // when initial_delay_millis is divisible by backoff_multiplier
        let initial_delay_millis = 100;
        let backoff_multiplier = 2;
        let config = RetryConfig::new(
            initial_delay_millis,
            Duration::from_secs(30),
            5,
            backoff_multiplier,
            false, // no jitter for predictable testing
        );

        let mut strategy = config.get_strategy();
        let first_delay = strategy.next().expect("Should have first delay");

        // The formula is: first_delay = base * factor
        // We set base = initial_delay_millis / backoff_multiplier
        // So: first_delay = (initial_delay_millis / backoff_multiplier) * backoff_multiplier = initial_delay_millis
        assert_eq!(
            first_delay,
            Duration::from_millis(initial_delay_millis),
            "First delay should match initial_delay_millis"
        );

        // Verify the second delay is approximately initial_delay_millis * backoff_multiplier
        let second_delay = strategy.next().expect("Should have second delay");
        assert_eq!(
            second_delay,
            Duration::from_millis(initial_delay_millis * backoff_multiplier),
            "Second delay should be initial_delay_millis * backoff_multiplier"
        );
    }
}

mod convenience_method_tests {
    use super::*;

    #[tokio::test]
    async fn test_get_block_hash_with_retry() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();

        // Mine a block first
        rpc.mine_blocks(1).await.unwrap();
        let height = rpc.get_block_count().await.unwrap();

        let result = rpc.get_block_hash(height).await;
        assert!(result.is_ok());

        let expected_hash = rpc.get_block_hash(height).await.unwrap();
        assert_eq!(result.unwrap(), expected_hash);
    }

    #[tokio::test]
    async fn test_get_tx_out_with_retry() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();

        // Create a transaction
        let keypair = Keypair::from_secret_key(&SECP, &config.secret_key);
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let address = Address::p2tr(&SECP, xonly, None, config.protocol_paramset.network);
        let amount = Amount::from_sat(10000);

        let utxo = rpc.send_to_address(&address, amount).await.unwrap();

        let result = rpc.get_tx_of_txid(&utxo.txid).await;
        assert!(result.is_ok());

        let tx = result.unwrap();
        assert_eq!(tx.compute_txid(), utxo.txid);
    }

    #[tokio::test]
    async fn test_send_to_address_with_retry() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();

        let keypair = Keypair::from_secret_key(&SECP, &config.secret_key);
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let address = Address::p2tr(&SECP, xonly, None, config.protocol_paramset.network);
        let amount = Amount::from_sat(10000);

        let result = rpc.send_to_address(&address, amount).await;
        assert!(result.is_ok());

        let outpoint = result.unwrap();

        // Verify the transaction exists
        let tx = rpc.get_tx_of_txid(&outpoint.txid).await.unwrap();
        assert_eq!(tx.output[outpoint.vout as usize].value, amount);
    }

    #[tokio::test]
    async fn test_create_bump_fee_tx_with_retry() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();

        let keypair = Keypair::from_secret_key(&SECP, &config.secret_key);
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let address = Address::p2tr(&SECP, xonly, None, config.protocol_paramset.network);
        let amount = Amount::from_sat(10000);

        // Create an unconfirmed transaction
        let utxo = rpc.send_to_address(&address, amount).await.unwrap();
        let new_fee_rate = FeeRateKvb::from_sat_per_vb_unchecked(10000);

        let bumped_tx = rpc
            .create_bump_fee_tx(utxo.txid, new_fee_rate)
            .await
            .unwrap()
            .expect("fee rate is higher, so a replacement is needed");
        // Should return a different txid since fee was actually bumped
        assert_ne!(bumped_tx.compute_txid(), utxo.txid);
    }
}
