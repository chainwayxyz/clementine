//! Clementine integration tests for tx-sender wiring and protocol transactions.

use bitcoin::{Amount, TxOut};
use bitcoincore_rpc::RpcApi;
use clementine_tx_sender::TxSenderDb;
use std::ops::Mul;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, Respond, ResponseTemplate};

use crate::actor::Actor;
use crate::config::protocol::ProtocolParamset;
use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::database::Database;
use crate::protocol;
use crate::protocol::custom::{
    builder as custom_builder, current_tx as custom_current_tx, input as custom_input,
    named_leaf_descriptor, output as custom_output, output_from_script_leaves,
    spendable_from_script_leaves,
};
use crate::protocol::ids::TransactionType;
use crate::protocol::spec::SpendSpec;
use crate::protocol::tx::{
    circuit_generated::{CircuitGeneratedInput, CircuitGeneratedOutput},
    move_to_vault::MoveToVaultOutput,
};
use crate::protocol::{TxHandlerBuilder, UnspentTxOut, DEFAULT_SEQUENCE};
use crate::test::common::tx_utils::{create_bg_tx_sender, create_bumpable_tx, spendable_txin};
use crate::test::common::{
    create_regtest_rpc, create_test_config_with_thread_name, poll_until_condition,
};
use crate::tx_sender::TxSender;
use bitcoin::TapSighashType;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::FeeRateKvb;
use clementine_primitives::SECP;
use tx_builder::output::create_taproot_address;
use tx_builder::script::ScriptLeaf;
use tx_builder::scripts::CheckSig;
use tx_sender_types::FeePayingType;

type TxSenderWithCore = TxSender;

/// Sets up common RPC mocks that are needed for TxSender initialization.
/// This includes:
/// - `ping`: Always returns success
/// - `getnetworkinfo`: Returns a Bitcoin Core v31-compatible response
/// - `getindexinfo`: Returns synced `txindex` and `txospenderindex`
/// - `getnewaddress`: Returns a valid Bitcoin mainnet address
async fn setup_common_rpc_mocks(mock_rpc_server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "ping"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": null
        })))
        .mount(mock_rpc_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getnetworkinfo"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "version": 310000,
                "subversion": "/Satoshi:31.0.0/",
                "protocolversion": 70016,
                "localservices": "0000000000000409",
                "localrelay": true,
                "timeoffset": 0,
                "connections": 0,
                "connections_in": 0,
                "connections_out": 0,
                "networkactive": true,
                "networks": [],
                "relayfee": 0.00001000,
                "incrementalfee": 0.00001000,
                "localaddresses": [],
                "warnings": ""
            }
        })))
        .mount(mock_rpc_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getindexinfo"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "txindex": {
                    "synced": true,
                    "best_block_height": 1
                },
                "txospenderindex": {
                    "synced": true,
                    "best_block_height": 1
                }
            }
        })))
        .mount(mock_rpc_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getnewaddress"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        })))
        .mount(mock_rpc_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getmempoolinfo"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "loaded": true,
                "size": 0,
                "bytes": 0,
                "usage": 0,
                "total_fee": 0.0,
                "maxmempool": 300000000,
                "mempoolminfee": 0.00000100,
                "minrelaytxfee": 0.00000100,
                "incrementalrelayfee": 0.00000100,
                "unbroadcastcount": 0,
                "fullrbf": true
            }
        })))
        .mount(mock_rpc_server)
        .await;
}

/// The mempool API refuses fee lookups until `api/block-height/0` matches this network's genesis.
async fn setup_mempool_genesis_mock(mock_mempool_server: &MockServer, network: bitcoin::Network) {
    let genesis = bitcoin::constants::genesis_block(network)
        .block_hash()
        .to_string();
    Mock::given(method("GET"))
        .and(path("/api/block-height/0"))
        .respond_with(ResponseTemplate::new(200).set_body_string(genesis))
        .mount(mock_mempool_server)
        .await;
}

async fn new_tx_sender_with_verified_mempool(
    config: &crate::config::BridgeConfig,
) -> TxSenderWithCore {
    let tx_sender = TxSenderWithCore::new(config.tx_sender_config())
        .await
        .unwrap();
    poll_until_condition(
        async || Ok(tx_sender.rpc.is_mempool_verified()),
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(10)),
    )
    .await
    .expect("mempool API host was not verified");
    tx_sender
}

#[tokio::test]
async fn test_try_to_send_duplicate() -> Result<(), BridgeError> {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();

    rpc.mine_blocks(1).await.unwrap();

    let (client, _tx_sender, _tx_sender_task, rpc, db, signer, network) =
        create_bg_tx_sender(config).await;

    let tx = create_bumpable_tx(&rpc, &signer, network, FeePayingType::CPFP, false)
        .await
        .unwrap();

    let mut dbtx = db.begin_transaction().await.unwrap();
    let tx_id1 = client
        .insert_try_to_send(&mut dbtx, None, &tx, FeePayingType::CPFP, None, &[])
        .await
        .unwrap();
    let tx_id2 = client
        .insert_try_to_send(&mut dbtx, None, &tx, FeePayingType::CPFP, None, &[])
        .await
        .unwrap();
    dbtx.commit().await.unwrap();

    poll_until_condition(
        async || {
            rpc.mine_blocks(1).await.unwrap();

            match rpc.get_raw_transaction_info(&tx.compute_txid(), None).await {
                Ok(tx_result) => {
                    if let Some(conf) = tx_result.confirmations {
                        return Ok(conf > 0);
                    }
                    Ok(false)
                }
                Err(_) => Ok(false),
            }
        },
        Some(Duration::from_secs(30)),
        Some(Duration::from_millis(100)),
    )
    .await
    .expect("Tx was not confirmed in time");

    let tx_sender_db = TxSenderDb::from_pool(db.get_pool());

    poll_until_condition(
        async || {
            let tx1 = tx_sender_db.get_try_to_send_tx(None, tx_id1).await.unwrap();
            let tx2 = tx_sender_db.get_try_to_send_tx(None, tx_id2).await.unwrap();

            Ok(tx2.seen_at_height.is_some() && tx1.seen_at_height.is_some())
        },
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(100)),
    )
    .await
    .expect("Tx was not confirmed in time");

    Ok(())
}

#[tokio::test]
async fn get_fee_rate() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc().clone();

    let amount = Amount::from_sat(100_000);
    let signer = Actor::new(config.secret_key, config.protocol_paramset().network);
    let (xonly_pk, _) = config.secret_key.public_key(&SECP).x_only_public_key();

    let tx_sender = TxSenderWithCore::new(config.tx_sender_config())
        .await
        .unwrap();

    let script = ScriptLeaf::CheckSig(CheckSig::new(xonly_pk));
    let (taproot_address, _) = create_taproot_address(
        &[script.to_script_buf()],
        Some(xonly_pk),
        config.protocol_paramset().network,
    );

    let input_utxo = rpc.send_to_address(&taproot_address, amount).await.unwrap();

    let (_, output) = output_from_script_leaves(0, amount, vec![script.clone()], Some(xonly_pk));

    let mut will_fail_handler = custom_builder(0)
        .add_input(
            custom_input(0),
            spendable_from_script_leaves(
                0,
                input_utxo,
                amount,
                vec![script.clone()],
                Some(xonly_pk),
            ),
            bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            named_leaf_descriptor(0, 0, bitcoin::TapSighashType::Default),
        )
        .add_output(custom_output(0), output)
        .finalize();

    signer.sign_schnorr(&mut will_fail_handler, None).unwrap();

    rpc.mine_blocks(1).await.unwrap();
    let mempool_info = rpc.get_mempool_info().await.unwrap();
    tracing::info!("Mempool info: {:?}", mempool_info);

    let will_fail_tx = custom_current_tx(&will_fail_handler);

    if mempool_info.mempool_min_fee.to_sat() > 0 {
        assert!(rpc.send_raw_transaction(will_fail_tx).await.is_err());
    }

    let fee_rate = tx_sender.get_fee_rate().await.unwrap();
    tracing::info!("Fee rate: {:?}", fee_rate);
    assert!(fee_rate.to_sat_per_kvb() > 0);
}

/// A tx-sender on mainnet parameters whose Bitcoin RPC and mempool API are mock servers. The
/// servers stop when this is dropped.
struct FeeRateMocks {
    tx_sender: TxSenderWithCore,
    config: crate::config::BridgeConfig,
    rpc: MockServer,
    _mempool: MockServer,
}

/// Starts the mock servers: the RPC answers `estimatesmartfee` with `rpc_fee`, and the mempool
/// API answers `/api/v1/fees/recommended` with `mempool_fees`.
async fn fee_rate_mocks(
    rpc_fee: impl Respond + 'static,
    mempool_fees: impl Respond + 'static,
) -> FeeRateMocks {
    let rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({ "method": "estimatesmartfee" })))
        .respond_with(rpc_fee)
        .mount(&rpc)
        .await;
    setup_common_rpc_mocks(&rpc).await;

    let mempool = MockServer::start().await;
    setup_mempool_genesis_mock(&mempool, bitcoin::Network::Bitcoin).await;
    Mock::given(method("GET"))
        .and(path("/api/v1/fees/recommended"))
        .respond_with(mempool_fees)
        .mount(&mempool)
        .await;

    let mut config = create_test_config_with_thread_name().await;
    config.protocol_paramset = Box::leak(Box::new(ProtocolParamset {
        network: bitcoin::Network::Bitcoin,
        ..ProtocolParamset::default()
    }));
    config.bitcoin_rpc.url = rpc.uri();
    config.bitcoin_rpc.user = "test_user".to_string().into();
    config.bitcoin_rpc.password = "test_password".to_string().into();
    config.mempool.host = Some(mempool.uri() + "/");
    config.mempool.endpoint = Some("api/v1/fees/recommended".into());

    let tx_sender = new_tx_sender_with_verified_mempool(&config).await;
    FeeRateMocks {
        tx_sender,
        config,
        rpc,
        _mempool: mempool,
    }
}

/// An `estimatesmartfee` answer of `btc_per_kvb`.
fn rpc_fee_rate(btc_per_kvb: f64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "feerate": btc_per_kvb, "blocks": 1 }
    }))
}

/// A `/api/v1/fees/recommended` answer, in sat/vB.
fn mempool_fees(fastest: u64, half_hour: u64, hour: u64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "fastestFee": fastest,
        "halfHourFee": half_hour,
        "hourFee": hour
    }))
}

#[tokio::test]
async fn test_get_fee_rate_mempool_higher_than_rpc_uses_rpc() {
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00002), mempool_fees(3, 2, 1)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(2000));
}

#[tokio::test]
async fn test_hard_cap() {
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00500), mempool_fees(500, 499, 498)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(
        fee_rate,
        FeeRateKvb::from_sat_per_kvb(mocks.config.tx_sender_limits.fee_rate_hard_cap.mul(1000))
    );
}

#[tokio::test]
async fn test_get_fee_rate_rpc_higher_than_mempool() {
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00005), mempool_fees(4, 3, 2)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(4000));
}

#[tokio::test]
async fn test_get_fee_rate_rejects_zero_sub_relay_and_overflow_from_mempool() {
    for fastest_fee in [json!(0), json!(-1), json!(0.05), json!(1e20)] {
        let mempool_response = ResponseTemplate::new(200).set_body_json(json!({
            "fastestFee": fastest_fee,
            "halfHourFee": 1,
            "hourFee": 1
        }));
        let mocks = fee_rate_mocks(rpc_fee_rate(0.00005), mempool_response).await;
        let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
        assert_eq!(
            fee_rate,
            FeeRateKvb::from_sat_per_kvb(5000),
            "expected fallback to Core RPC for fastestFee={fastest_fee}"
        );
    }
}

#[tokio::test]
async fn test_get_fee_rate_fallback_respects_mempool_min_fee() {
    let missing_rpc_estimate = ResponseTemplate::new(200).set_body_json(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "blocks": 1,
            "errors": ["Insufficient data or no feerate found"]
        }
    }));
    let mocks = fee_rate_mocks(missing_rpc_estimate, mempool_fees(2, 2, 2)).await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({
            "method": "getmempoolinfo"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "loaded": true,
                "size": 0,
                "bytes": 0,
                "usage": 0,
                "total_fee": 0.0,
                "maxmempool": 300000000,
                "mempoolminfee": 0.00003000,
                "minrelaytxfee": 0.00000100,
                "incrementalrelayfee": 0.00000100,
                "unbroadcastcount": 0,
                "fullrbf": true
            }
        })))
        .with_priority(1)
        .mount(&mocks.rpc)
        .await;

    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(3000));
}

#[tokio::test]
async fn test_stuck_tx_rises_to_rpc_fee_rate_when_mempool_underpays() {
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00050), mempool_fees(2, 2, 2)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(2000));

    let stuck_height = mocks.config.tx_sender_limits.fee_bump_after_blocks;
    let target = mocks
        .tx_sender
        .calculate_target_fee_rate(Some(fee_rate), fee_rate, Some(0), stuck_height)
        .await
        .unwrap();
    assert_eq!(target, FeeRateKvb::from_sat_per_kvb(50_000));
}

#[tokio::test]
async fn test_get_fee_rate_rpc_failure_mempool_fallback() {
    let rpc_error = ResponseTemplate::new(500).set_body_json(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": { "code": -32603, "message": "Internal error" }
    }));
    let mocks = fee_rate_mocks(rpc_error, mempool_fees(10, 9, 8)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(10000));
}

#[tokio::test]
async fn test_get_fee_rate_mempool_space_timeout() {
    let slow_mempool = mempool_fees(2, 1, 1).set_delay(Duration::from_secs(10));
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00008), slow_mempool).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(8000));
}

#[tokio::test]
async fn test_get_fee_rate_rpc_timeout() {
    let slow_rpc = rpc_fee_rate(0.00002).set_delay(Duration::from_secs(31));
    let mocks = fee_rate_mocks(slow_rpc, mempool_fees(8, 1, 1)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(8000));
}

#[tokio::test]
async fn test_rpc_retry_after_failures() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::Request;

    struct RpcSeqResponder {
        n: Arc<AtomicUsize>,
    }
    impl Respond for RpcSeqResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let i = self.n.fetch_add(1, Ordering::SeqCst);
            // Truncated success bodies first: the connection drops mid-response
            // (declared content-length exceeds the body), a mid-flight transport
            // failure that is retried, then the request succeeds.
            match i {
                0 | 1 => ResponseTemplate::new(200)
                    .insert_header("content-length", "512")
                    .set_body_string(r#"{"jsonrpc":"2.0","id":1,"result":{"fee"#),
                _ => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc":"2.0","id":1,"result":{"feerate":0.00003,"blocks":1}
                })),
            }
        }
    }

    let rpc_fee = RpcSeqResponder {
        n: Arc::new(AtomicUsize::new(0)),
    };
    let mocks = fee_rate_mocks(rpc_fee, ResponseTemplate::new(500)).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(3000));
}

#[tokio::test]
async fn test_mempool_retry_after_failures() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::Request;

    struct SeqResponder {
        n: Arc<AtomicUsize>,
    }

    impl Respond for SeqResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let i = self.n.fetch_add(1, Ordering::SeqCst);
            match i {
                0 => ResponseTemplate::new(500),
                1 => ResponseTemplate::new(503),
                _ => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "fastestFee": 6,
                    "halfHourFee": 4,
                    "hourFee": 3
                })),
            }
        }
    }

    let mempool_fees = SeqResponder {
        n: Arc::new(AtomicUsize::new(0)),
    };
    let mocks = fee_rate_mocks(rpc_fee_rate(0.00009), mempool_fees).await;
    let fee_rate = mocks.tx_sender.get_fee_rate().await.unwrap();
    assert_eq!(fee_rate, FeeRateKvb::from_sat_per_kvb(6000));

    // The mempool retries must not query the RPC again.
    let estimates = mocks
        .rpc
        .received_requests()
        .await
        .expect("request recording is on")
        .iter()
        .filter(|request| String::from_utf8_lossy(&request.body).contains("estimatesmartfee"))
        .count();
    assert_eq!(estimates, 1);
}

// Clementine-specific CPFP integration coverage.
async fn create_challenge_tx(
    rpc: &ExtendedBitcoinRpc,
    signer: &Actor,
    network: bitcoin::Network,
) -> Result<bitcoin::Transaction, BridgeError> {
    let (address, spend_info) =
        tx_builder::output::create_taproot_address(&[], Some(signer.xonly_pk), network);

    let amount = Amount::from_sat(100000);
    let outpoint = rpc.send_to_address(&address, amount).await?;

    rpc.mine_blocks(1).await?;

    let sighash_type = TapSighashType::Default;

    let mut txhandler = TxHandlerBuilder::new(TransactionType::CircuitGenerated)
        .with_version(V3)
        .add_input(
            CircuitGeneratedInput::Source,
            spendable_txin(
                outpoint,
                TxOut {
                    value: amount,
                    script_pubkey: address.script_pubkey(),
                },
                vec![],
                Some(spend_info),
            ),
            DEFAULT_SEQUENCE,
            SpendSpec::key_spend(sighash_type),
        )
        .add_output(
            CircuitGeneratedOutput::ChallengeConnector,
            UnspentTxOut::from_partial(TxOut {
                value: MIN_TAPROOT_AMOUNT,
                script_pubkey: address.script_pubkey(),
            }),
        )
        .add_output(
            CircuitGeneratedOutput::FreezeSource,
            UnspentTxOut::from_partial(TxOut {
                value: amount - MIN_TAPROOT_AMOUNT,
                script_pubkey: address.script_pubkey(),
            }),
        )
        .add_output(
            MoveToVaultOutput::Anchor,
            UnspentTxOut::from_partial(protocol::anchor_output(Amount::from_sat(0))),
        )
        .finalize();

    signer.sign_schnorr(&mut txhandler, None).unwrap();

    let tx = txhandler.transaction().clone();
    Ok(tx)
}

#[tokio::test]
async fn test_send_challenge_tx() -> Result<(), BridgeError> {
    let mut config = create_test_config_with_thread_name().await;
    let rpc_cleanup = create_regtest_rpc(&mut config).await;
    let rpc = rpc_cleanup.rpc().clone();

    let network = config.protocol_paramset.network;
    let signer = Actor::new(config.secret_key, network);
    let db = Database::new(&config).await?;
    let tx_sender = TxSenderWithCore::new(config.tx_sender_config()).await?;
    let tx = create_challenge_tx(&rpc, &signer, network).await?;

    let mut dbtx = db.begin_transaction().await?;
    let try_to_send_id = tx_sender
        .client()
        .insert_try_to_send(&mut dbtx, None, &tx, FeePayingType::CPFP, None, &[])
        .await?;
    dbtx.commit().await?;

    let current_fee_rate = tx_sender.get_fee_rate().await?;
    let current_tip_height = rpc.get_current_chain_height().await?;

    tx_sender
        .send_cpfp_tx(
            try_to_send_id,
            tx.clone(),
            None,
            current_fee_rate,
            current_tip_height,
            false,
        )
        .await
        .expect("initial CPFP fee payer provisioning should succeed");

    rpc.mine_blocks(1).await?;
    tx_sender
        .sync_transaction_confirmations_via_rpc(None)
        .await?;

    let current_tip_height = rpc.get_current_chain_height().await?;
    tx_sender
        .send_cpfp_tx(
            try_to_send_id,
            tx.clone(),
            None,
            current_fee_rate,
            current_tip_height,
            false,
        )
        .await
        .expect("CPFP should succeed");

    rpc.get_tx_of_txid(&tx.compute_txid())
        .await
        .expect("Transaction should be in mempool");

    Ok(())
}
