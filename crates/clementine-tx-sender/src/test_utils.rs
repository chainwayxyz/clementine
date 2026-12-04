//! Test utilities for clementine-tx-sender.

use bitcoin::secp256k1::SecretKey;
use clementine_config::TxSenderLimits;
use clementine_extended_rpc::{start_regtest_node, RegtestNodeConfig};
use clementine_utils::tracing::initialize_logger;
use secrecy::ExposeSecret;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::config::TxSenderConfig;
use crate::{TxSender, TxSenderDb};
use clementine_config::{BitcoinRpcConfig, MempoolConfig, PostgresConfig};

struct FailingOnceRelay {
    requests: Arc<AtomicUsize>,
}

impl Respond for FailingOnceRelay {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        if self.requests.fetch_add(1, Ordering::SeqCst) == 0 {
            ResponseTemplate::new(500)
        } else {
            ResponseTemplate::new(200)
        }
    }
}

/// Configures a verified mempool API relay whose first transaction POST fails.
pub async fn setup_failing_once_mempool_relay(
    config: &mut TxSenderConfig,
) -> (MockServer, Arc<AtomicUsize>) {
    let server = MockServer::start().await;
    let genesis = bitcoin::constants::genesis_block(config.network)
        .block_hash()
        .to_string();
    Mock::given(method("GET"))
        .and(path("/api/block-height/0"))
        .respond_with(ResponseTemplate::new(200).set_body_string(genesis))
        .mount(&server)
        .await;

    let requests = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/api/tx"))
        .respond_with(FailingOnceRelay {
            requests: requests.clone(),
        })
        .mount(&server)
        .await;

    config.mempool.host = Some(server.uri());
    config.mempool.broadcast_enabled = true;
    (server, requests)
}

/// Waits until the detached network check has verified the configured mempool API.
pub async fn wait_for_mempool_verification(tx_sender: &TxSender) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !tx_sender.rpc.is_mempool_verified() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("mempool API host was not verified");
}

/// Waits for detached transaction POSTs to reach the test relay.
pub async fn wait_for_mempool_relay_requests(requests: &AtomicUsize, expected: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while requests.load(Ordering::SeqCst) < expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {expected} mempool relay requests, got {}",
            requests.load(Ordering::SeqCst)
        )
    });
}

/// Creates a test environment with a unique database name and a regtest Bitcoin node specific to the test.
pub async fn create_test_environment(
    setup_db: bool,
    setup_rpc: bool,
) -> (
    TxSenderConfig,
    Option<TxSenderDb>,
    Option<WithProcessCleanup>,
) {
    initialize_logger(Some(::tracing::level_filters::LevelFilter::DEBUG))
        .expect("Failed to initialize logger");

    let mut config = TxSenderConfig {
        network: bitcoin::Network::Regtest,
        secret_key: SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng()),
        private_da_key: Some(SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng())),
        postgres: PostgresConfig {
            host: "127.0.0.1".to_string(),
            port: 5432,
            user: "clementine".to_string().into(),
            password: "clementine".to_string().into(),
            dbname: get_current_test_name(),
        },
        bitcoin_rpc: BitcoinRpcConfig {
            url: "http://127.0.0.1:18443".to_string(),
            user: "admin".to_string().into(),
            password: "admin".to_string().into(),
        },
        finality_depth: clementine_config::FinalityDepth::new(1).unwrap(),
        poll_delay_ms: 500,
        wtxid_grind_test_mode: true,
        jsonrpc: None,
        mempool: MempoolConfig::default(),
        limits: TxSenderLimits::default(),
    };

    tracing::info!("Test txsender db name: {}", config.postgres.dbname);

    let rpc = if setup_rpc {
        Some(create_regtest_rpc(&mut config).await)
    } else {
        None
    };
    let db = if setup_db {
        Some(setup_txsender_test_db(&config).await)
    } else {
        None
    };

    (config, db, rpc)
}

/// Sets up a test database with a unique name based on the current test thread name.
///
/// This function follows the same pattern as `core::test::common::create_test_config_with_thread_name`:
/// it extracts the thread name, creates a unique database name, drops/creates the database,
/// and runs migrations.
///
/// # Panics
///
/// Panics if:
/// - The thread name cannot be retrieved
/// - Database connection fails
/// - Database operations fail
pub async fn setup_txsender_test_db(config: &TxSenderConfig) -> TxSenderDb {
    let db_name = config.postgres.dbname.clone();

    // Use same defaults as core test util
    let admin_config = PostgresConfig {
        dbname: "postgres".to_string(),
        ..config.postgres.clone()
    };

    // Connect to postgres database to create/drop the test database
    let admin_db = TxSenderDb::connect(&admin_config)
        .await
        .expect("Failed to connect to postgres database");

    // Drop and create the test database
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name}"
    )))
    .execute(admin_db.pool())
    .await;

    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {} WITH OWNER {}",
        db_name,
        config.postgres.user.expose_secret()
    )))
    .execute(admin_db.pool())
    .await;

    admin_db.pool().close().await;

    // Connect to the test database
    let db = TxSenderDb::connect(&config.postgres)
        .await
        .expect("Failed to connect to test database");
    db.run_migrations().await.expect("Failed to run migrations");
    db
}

pub type WithProcessCleanup = clementine_extended_rpc::RegtestNode;

/// Locks every wallet UTXO, so the wallet cannot fund transactions until a new coin matures.
pub async fn lock_wallet_utxos(tx_sender: &TxSender) {
    use bitcoincore_rpc::RpcApi;

    let utxos: Vec<bitcoin::OutPoint> = tx_sender
        .rpc
        .list_unspent(None, None, None, None, None)
        .await
        .expect("wallet UTXOs should be listed")
        .into_iter()
        .map(|utxo| bitcoin::OutPoint {
            txid: utxo.txid,
            vout: utxo.vout,
        })
        .collect();
    assert!(tx_sender
        .rpc
        .lock_unspent(&utxos)
        .await
        .expect("wallet UTXOs should be locked"));
}

/// Creates a funded Bitcoin regtest node for tx-sender tests.
pub async fn create_regtest_rpc(config: &mut TxSenderConfig) -> WithProcessCleanup {
    let mut node_config = RegtestNodeConfig::new(
        config.bitcoin_rpc.user.clone(),
        config.bitcoin_rpc.password.clone(),
        config.finality_depth,
    );
    node_config.enable_p2p = true;
    node_config.initial_blocks = Some(201);
    node_config
        .extra_args
        .push("-whitelist=noban@127.0.0.1".to_string());

    let node = start_regtest_node(node_config)
        .await
        .unwrap_or_else(|error| panic!("Failed to create Bitcoin regtest RPC: {error}"));
    config.bitcoin_rpc.url = node.node_rpc_url().to_owned();
    config.bitcoin_rpc.user = node.rpc_user().clone();
    config.bitcoin_rpc.password = node.rpc_password().clone();
    node
}

/// Helper to get a dynamically assigned free port.
pub fn get_available_port() -> u16 {
    use std::net::TcpListener;
    TcpListener::bind("127.0.0.1:0")
        .expect("Could not bind to an available port")
        .local_addr()
        .expect("Could not get local address")
        .port()
}

pub fn get_current_test_name() -> String {
    // 1. Try the standard thread name (works for standard `cargo test`)
    let test_name = std::thread::current()
        .name()
        .unwrap_or("main")
        .split(':')
        .next_back()
        .unwrap_or("main")
        .to_string();

    // 2. If running via `cargo nextest`, the thread name is often "main".
    //    In this case, we parse the test name from the CLI arguments.
    if test_name == "main" {
        // Use the Process ID. It is unique for every parallel test.
        let pid = std::process::id();
        format!("tx_sender_{pid}")
    } else {
        test_name
    }
}

/// Test utility: pick a free localhost port, enable JSON-RPC, and spawn txsender loop.
///
/// Returns `(jsonrpc_addr, join_handle)`.
#[cfg(feature = "json-rpc")]
pub fn spawn_txsender_loop_with_free_localhost_jsonrpc_port(
    mut config: TxSenderConfig,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let port = get_available_port();

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    config.jsonrpc = Some(crate::config::TxSenderJsonRpcConfig {
        bind: "127.0.0.1".to_string(),
        port,
    });

    let handle = crate::task::spawn_txsender_loop(config);
    (addr, handle)
}
