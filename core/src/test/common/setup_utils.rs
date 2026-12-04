//! # Testing Utilities

use crate::citrea::CitreaClientT;
use crate::constants::V3;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::payout::{PayoutInput, PayoutOutput};
use crate::utils::initialize_logger;
use crate::{
    actor::Actor,
    config::{BridgeConfig, CitreaSecretKey},
    database::Database,
    protocol,
};
use bitcoin::{sighash, taproot};
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_extended_rpc::{start_regtest_node, RegtestNodeConfig};
use clementine_primitives::{EVMAddress, SECP, UTXO};
use secrecy::ExposeSecret;

use super::{test_actors::TestActors, test_aggregator_secret_key, test_security_council};

pub type WithProcessCleanup = clementine_extended_rpc::RegtestNode;

/// Returns the deterministic Citrea transaction key used by test aggregators.
pub fn test_citrea_secret_key() -> CitreaSecretKey {
    "3333333333333333333333333333333333333333333333333333333333333333"
        .parse()
        .expect("fixed test Citrea key must be valid")
}

/// Returns the X25519 public key paired with the emergency-stop test decryption key.
pub fn test_emergency_stop_encryption_public_key() -> [u8; 32] {
    hex::decode("025d32d10ec7b899df4eeb4d80918b7f0a1f2a28f6af24f71aa2a59c69c0d531")
        .expect("fixed emergency-stop test public key must be hexadecimal")
        .try_into()
        .expect("fixed emergency-stop test public key must be 32 bytes")
}

/// Creates a funded Bitcoin regtest node for core tests.
pub async fn create_regtest_rpc(config: &mut BridgeConfig) -> WithProcessCleanup {
    let mut node_config = RegtestNodeConfig::new(
        config.bitcoin_rpc.user.clone(),
        config.bitcoin_rpc.password.clone(),
        config.finality_depth,
    );
    node_config.initial_blocks = config.test_params.generate_to_address.then_some(110);
    if config.test_params.accept_non_standard_txs {
        // Zero-value connectors are dust, so relaying them needs the standardness check off and
        // the dust threshold at zero.
        node_config.extra_args.extend([
            "-acceptnonstdtxn=1".to_string(),
            "-dustrelayfee=0".to_string(),
        ]);
    }

    let node = start_regtest_node(node_config)
        .await
        .unwrap_or_else(|error| panic!("Failed to create Bitcoin regtest RPC: {error}"));
    config.bitcoin_rpc.url = node.wallet_rpc_url().to_owned();
    config.bitcoin_rpc.user = node.rpc_user().clone();
    config.bitcoin_rpc.password = node.rpc_password().clone();
    node
}

/// Creates a temporary database for testing, using current thread's name as the
/// database name.
///
/// # Parameters
///
/// - `suffix`: Optional suffix added to the thread handle in `Option<str>`
///   type.
///
/// # Returns
///
/// - [`BridgeConfig`]: Modified configuration struct
pub async fn create_test_config_with_thread_name() -> BridgeConfig {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let handle = std::thread::current()
        .name()
        .expect("Failed to get thread name")
        .split(':')
        .next_back()
        .expect("Failed to get thread name")
        .to_owned();

    // Use maximum log level for tests.
    initialize_logger(Some(::tracing::level_filters::LevelFilter::DEBUG))
        .expect("Failed to initialize logger");

    let mut config = BridgeConfig {
        citrea_rpc_url: handle.to_string(),
        aggregator_xonly_pk: test_aggregator_secret_key().x_only_public_key(&SECP).0,
        ..BridgeConfig::default_regtest_config()
    };
    config.postgres.dbname = handle.to_string();
    config.security_council = test_security_council(&config);

    config.finality_depth = clementine_config::FinalityDepth::new(DEFAULT_FINALITY_DEPTH as u32)
        .expect("citrea-e2e finality depth is at least 1");

    initialize_database(&config).await;

    config
}

/// Initializes a new database with given configuration. If the database is
/// already initialized, it will be dropped before initialization. Meaning,
/// a clean state is guaranteed.
///
/// [`Database::new`] must be called after this to connect to the
/// initialized database.
///
/// # Parameters
///
/// - `config`: Configuration options in `BridgeConfig` type.
pub async fn initialize_database(config: &BridgeConfig) {
    // use a temporary config to connect to postgres maintenance db to drop and create the database
    let mut temp_config = config.clone();
    temp_config.postgres.dbname = "postgres".to_string();
    let db = Database::new(&temp_config).await.unwrap();
    let conn = db.get_pool();

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {}",
        config.postgres.dbname
    )))
    .execute(&conn)
    .await
    .expect("Failed to drop database");

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {} WITH OWNER {}",
        config.postgres.dbname,
        config.postgres.user.expose_secret()
    )))
    .execute(&conn)
    .await
    .expect("Failed to create database");

    conn.close().await;

    Database::run_schema_script(config)
        .await
        .expect("Failed to run schema script");
}

/// Starts operators, signers, aggregator and watchtower servers.
///
/// Uses TCP/TLS for communication between services.
pub async fn create_actors<C: CitreaClientT>(config: &BridgeConfig) -> TestActors<C> {
    TestActors::new(config)
        .await
        .expect("Failed to create actors")
}

/// Gets the the deposit address for the user.
///
/// # Returns
///
/// - [`Address`]: Deposit address of the user
pub fn get_deposit_address(
    config: &BridgeConfig,
    evm_address: EVMAddress,
    mut signer_xonly_pks: Vec<bitcoin::XOnlyPublicKey>,
) -> Result<(bitcoin::Address, bitcoin::taproot::TaprootSpendInfo), BridgeError> {
    let signer = Actor::new(config.secret_key, config.protocol_paramset().network);
    signer_xonly_pks.sort_unstable();

    crate::protocol::deposit::DepositSpendTree::from_base_deposit(
        signer_xonly_pks,
        signer.address.as_unchecked(),
        evm_address,
        config.protocol_paramset().user_takes_after,
    )
    .and_then(|tree| tree.taproot_address(config.protocol_paramset().network))
}

/// Generates withdrawal transaction and signs it with `SinglePlusAnyoneCanPay`.
///
/// # Returns
///
/// A tuple of:
///
/// - [`UTXO`]: Dust UTXO used as the input of the withdrawal transaction
/// - [`TxOut`]: Txout of the withdrawal transaction
/// - [`Signature`]: Signature of the withdrawal transaction
pub async fn generate_withdrawal_transaction_and_signature(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    withdrawal_address: &bitcoin::Address,
    withdrawal_amount: bitcoin::Amount,
) -> (UTXO, bitcoin::TxOut, taproot::Signature) {
    let dust_utxo = generate_withdrawal_utxo(config, rpc).await;
    let (txout, sig) =
        sign_withdrawal_output(config, &dust_utxo, withdrawal_address, withdrawal_amount);
    (dust_utxo, txout, sig)
}

pub(crate) async fn generate_withdrawal_utxo(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
) -> UTXO {
    let signer = Actor::new(config.secret_key, config.protocol_paramset().network);

    const WITHDRAWAL_EMPTY_UTXO_SATS: bitcoin::Amount = bitcoin::Amount::from_sat(550);

    let dust_outpoint = rpc
        .send_to_address(&signer.address, WITHDRAWAL_EMPTY_UTXO_SATS)
        .await
        .expect("Failed to send to address");

    UTXO {
        outpoint: dust_outpoint,
        txout: bitcoin::TxOut {
            value: WITHDRAWAL_EMPTY_UTXO_SATS,
            script_pubkey: signer.address.script_pubkey(),
        },
    }
}

pub(crate) fn sign_withdrawal_output(
    config: &BridgeConfig,
    dust_utxo: &UTXO,
    withdrawal_address: &bitcoin::Address,
    withdrawal_amount: bitcoin::Amount,
) -> (bitcoin::TxOut, taproot::Signature) {
    let signer = Actor::new(config.secret_key, config.protocol_paramset().network);
    let txin =
        protocol::SpendableTxIn::new(dust_utxo.outpoint, dust_utxo.txout.clone(), vec![], None);
    let txout = bitcoin::TxOut {
        value: withdrawal_amount,
        script_pubkey: withdrawal_address.script_pubkey(),
    };
    let unspent_txout = protocol::UnspentTxOut::from_partial(txout.clone());

    let tx = protocol::TxHandlerBuilder::new(TransactionType::Payout)
        .with_version(V3)
        .add_input(
            PayoutInput::WithdrawalUtxo,
            txin,
            protocol::DEFAULT_SEQUENCE,
            crate::protocol::spec::SpendSpec::key_spend(
                sighash::TapSighashType::SinglePlusAnyoneCanPay,
            ),
        )
        .add_output(PayoutOutput::User, unspent_txout.clone())
        .finalize();

    let sighash = tx
        .tap_sighash_for_input(PayoutInput::WithdrawalUtxo)
        .expect("Failed to calculate sighash");

    let sig = signer
        .sign_with_tweak_data(
            sighash,
            protocol::sighash::TapTweakData::KeyPath(None),
            None,
        )
        .expect("Failed to sign");

    let sig = taproot::Signature {
        signature: sig,
        sighash_type: sighash::TapSighashType::SinglePlusAnyoneCanPay,
    };

    (txout, sig)
}
