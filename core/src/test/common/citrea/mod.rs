//! # Citrea Related Utilities

use crate::citrea::{
    operator_collateral_outpoint_bytes, parse_contract_xonly_keys, xonly_to_contract_key,
    CitreaClient, CitreaClientT as _, BRIDGE_CONTRACT_ADDRESS,
    CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS, CLEMENTINE_ACTORS_IMPLEMENTATION_CREATE2_SALT,
    CLEMENTINE_ACTORS_IMPLEMENTATION_CREATION_CODE_HASH, CLEMENTINE_ACTORS_PROXY_CREATE2_SALT,
    CLEMENTINE_ACTORS_PROXY_CREATION_CODE_HASH, E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS,
    SATS_TO_WEI_MULTIPLIER,
};
use crate::config::SecurityCouncil;
use crate::config::{protocol::ProtocolParamset, BridgeConfig};
use crate::constants::NON_EPHEMERAL_ANCHOR_AMOUNT;
use crate::header_chain::HeaderChainProver;
use crate::protocol::deposit::{DepositSpendTree, DepositTreeLeaf};
use crate::test::common::mining::TestRpcExtensions as _;
use crate::test::common::{
    generate_withdrawal_utxo, sign_withdrawal_output, test_security_council, test_xonly_pk,
    E2E_TEST_TIMEOUT,
};
use alloy::network::{EthereumWallet, Network, ReceiptResponse};
use alloy::primitives::{keccak256, Address as EvmAddress, Bytes, FixedBytes, U256};
use alloy::providers::{PendingTransactionBuilder, Provider, ProviderBuilder};
use alloy::rpc::types::{TransactionInput, TransactionRequest};
use alloy::signers::{local::PrivateKeySigner, Signer};
use alloy::sol_types::SolValue;
use alloy::transports::http::reqwest::Url;
use bitcoin::consensus::Encodable;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::SecretKey;
use bitcoin::taproot;
use bitcoin::{Address, Block, OutPoint, Transaction, TxOut, Txid, VarInt, XOnlyPublicKey};
use bitcoincore_rpc::RpcApi;
use citrea_e2e::bitcoin::{BitcoinNodeCluster, DEFAULT_FINALITY_DEPTH};
use citrea_e2e::{
    config::{BatchProverConfig, EmptyConfig, LightClientProverConfig, SequencerConfig},
    framework::TestFramework,
    node::{Node, NodeKind},
};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::{EVMAddress, SECP, UTXO};
pub use client_mock::*;
use eyre::Context;
use jsonrpsee::{core::client::ClientT as _, http_client::HttpClient, rpc_params};
pub use parameters::*;
pub use requests::*;
use serde::Deserialize;
use std::{str::FromStr, time::Duration};

use super::test_actors::TestActors;

mod bitcoin_merkle;
mod client_mock;
mod parameters;
mod requests;

/// First L1 height scanned by the Citrea e2e light-client prover.
pub const CITREA_E2E_LCP_START_HEIGHT: u64 = 194;

const CREATE2_DEPLOYER_BOOTSTRAP_SIGNER_ADDRESS: &str =
    "0x3fab184622dc19b6109349b94811493bf2a45362";
// The canonical deployment reserves 0.01 ETH for gas; Citrea also charges an L1 fee.
const CREATE2_DEPLOYER_BOOTSTRAP_FUNDING_WEI: u128 = 20_000_000_000_000_000;
const CITREA_E2E_CONTRACT_CALLER_FUNDING_WEI: u128 = 10_000_000_000_000_000_000;
/// 10 gwei. The e2e chain starts at a 1 gwei base fee and is only a few blocks old during setup.
const CITREA_E2E_MAX_FEE_PER_GAS_WEI: u128 = 10_000_000_000;
const CITREA_E2E_FUNDER_KEY_INDEX: usize = 1;
const BITCOIN_RPC_TRANSACTION_NOT_FOUND_CODE: i32 = -5;
const BATCH_PROVER_NORMAL_PARTITION_MODE: &str = "Normal";

/// Canonical raw transaction for Arachnid's deterministic deployment proxy.
const CREATE2_DEPLOYER_BOOTSTRAP_RAW_TX: &str = "f8a58085174876e800830186a08080b853604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf31ba02222222222222222222222222222222222222222222222222222222222222222a02222222222222222222222222222222222222222222222222222222222222222";
const CREATE2_DEPLOYER_RUNTIME_CODE: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
const CITREA_PROXY_ADMIN_ADDRESS: &str = "0x31fFFfFfFFFffFFFFFFfFFffffFFffffFfFFfffF";
const CLEMENTINE_ACTORS_PROXY_ADMIN_ADDRESS: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const CLEMENTINE_ACTORS_INITIALIZE_SIGNATURE: &[u8] =
    b"initialize(address,address,uint256,uint256,bytes32[])";

alloy::sol! {
    #[allow(missing_docs)]
    #[sol(rpc)]
    interface PROXY_ADMIN_CONTRACT {
        function owner() external view returns (address);
        function getProxyImplementation(address proxy) external view returns (address);
        function upgrade(address proxy, address implementation) external;
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface BRIDGE_MIGRATION_CONTRACT {
        function migration() external view returns (address);
        function startMigration(uint256 newDepositAmount) external;
        function padWithdrawalUTXOs(uint256 count) external;
        function splitDeposits(uint256 count) external;
        function setDepositAmount() external;
        function validateMigration() external view;
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface BRIDGE_MIGRATION_STATE_CONTRACT {
        function withdrawalCount() external view returns (uint256);
        function depositCount() external view returns (uint256);
        function splitCount() external view returns (uint256);
    }
}

/// Prefix of the synthetic deposit txids that `BridgeMigration.splitDeposits` creates.
const BRIDGE_MIGRATION_SPLIT_TXID_PREFIX: &[u8] = b"CITREA_DEPOSIT_SPLIT";

/// A live deposit that the Bridge migration split into synthetic deposits.
#[derive(Debug, Clone)]
pub struct SplitBridgeDeposit {
    /// Move txid of the deposit that was split.
    pub source_move_txid: Txid,
    /// Bridge deposit index and synthetic move txid of each part, in split order.
    pub parts: Vec<(u32, Txid)>,
}

fn xonly_keys_to_contract_keys(
    keys: impl IntoIterator<Item = XOnlyPublicKey>,
) -> Vec<FixedBytes<32>> {
    keys.into_iter().map(xonly_to_contract_key).collect()
}

fn missing_xonly_keys(
    desired: &[XOnlyPublicKey],
    existing: &[XOnlyPublicKey],
) -> Vec<XOnlyPublicKey> {
    desired
        .iter()
        .copied()
        .filter(|key| !existing.contains(key))
        .collect()
}

fn extra_xonly_keys(
    existing: &[XOnlyPublicKey],
    desired: &[XOnlyPublicKey],
) -> Vec<XOnlyPublicKey> {
    existing
        .iter()
        .copied()
        .filter(|key| !desired.contains(key))
        .collect()
}

fn bridge_signer_fixed_bytes(signer_xonly_pks: &[XOnlyPublicKey]) -> Vec<FixedBytes<32>> {
    signer_xonly_pks
        .iter()
        .map(|pk| FixedBytes::from(pk.serialize()))
        .collect()
}

fn clementine_actors_implementation_creation_code() -> eyre::Result<Vec<u8>> {
    let bytecode_hex =
        include_str!("../../../../../contracts/out/ClementineActors.sol/ClementineActors.bin")
            .trim();
    hex::decode(bytecode_hex).wrap_err("Failed to decode pinned ClementineActors bytecode")
}

fn bridge_implementation_create2_salt() -> [u8; 32] {
    let hash = keccak256(b"citrea-bridge-implementation-v2");
    let mut salt = [0u8; 32];
    salt.copy_from_slice(hash.as_ref());
    salt
}

fn bridge_implementation_creation_code() -> eyre::Result<Vec<u8>> {
    let artifact: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../contracts/out/Bridge.sol/Bridge.json"
    ))
    .wrap_err("Failed to parse pinned Bridge artifact")?;
    let bytecode_hex = artifact
        .get("bytecode")
        .and_then(|bytecode| bytecode.get("object"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| eyre::eyre!("Pinned Bridge artifact is missing bytecode.object"))?;
    let bytecode_hex = bytecode_hex.strip_prefix("0x").unwrap_or(bytecode_hex);
    hex::decode(bytecode_hex).wrap_err("Failed to decode pinned Bridge bytecode")
}

fn bridge_migration_create2_salt() -> [u8; 32] {
    let hash = keccak256(b"citrea-bridge-migration-e2e");
    let mut salt = [0u8; 32];
    salt.copy_from_slice(hash.as_ref());
    salt
}

/// Test-only `BridgeMigration` creation code, built from `contracts/src/BridgeMigration.sol`
/// with the pinned settings (24,366 runtime bytes, under Citrea's 24,576-byte EIP-170 limit).
fn bridge_migration_creation_code() -> eyre::Result<Vec<u8>> {
    let bytecode_hex = include_str!("../../data/BridgeMigration.bin").trim();
    hex::decode(bytecode_hex).wrap_err("Failed to decode test BridgeMigration bytecode")
}

fn transparent_upgradeable_proxy_creation_code() -> eyre::Result<Vec<u8>> {
    let bytecode_hex = include_str!(
        "../../../../../contracts/out/TransparentUpgradeableProxy.sol/TransparentUpgradeableProxy.bin"
    )
    .trim();
    hex::decode(bytecode_hex)
        .wrap_err("Failed to decode pinned TransparentUpgradeableProxy bytecode")
}

fn clementine_actors_initialize_calldata(
    owner: EvmAddress,
    maintainer: EvmAddress,
    config: &BridgeConfig,
) -> Vec<u8> {
    let security_council = test_security_council(config);
    let mut calldata = keccak256(CLEMENTINE_ACTORS_INITIALIZE_SIGNATURE)[..4].to_vec();
    calldata.extend_from_slice(
        &(
            owner,
            maintainer,
            U256::from(config.protocol_paramset().bridge_version),
            U256::from(security_council.threshold()),
            bridge_signer_fixed_bytes(security_council.pks()),
        )
            .abi_encode_params(),
    );
    calldata
}

fn clementine_actors_proxy_creation_code(
    implementation: EvmAddress,
    proxy_admin: EvmAddress,
    initialize_calldata: Vec<u8>,
) -> eyre::Result<Vec<u8>> {
    let mut creation_code = transparent_upgradeable_proxy_creation_code()?;
    creation_code.extend_from_slice(
        &(
            implementation,
            proxy_admin,
            Bytes::from(initialize_calldata),
        )
            .abi_encode_params(),
    );
    Ok(creation_code)
}

fn parse_evm_address(label: &str, address: &str) -> eyre::Result<EvmAddress> {
    address
        .parse()
        .wrap_err_with(|| format!("Failed to parse {label}: {address}"))
}

async fn ensure_create2_deployer_bootstrapped(
    citrea_rpc_url: &str,
    chain_id: u32,
    sequencer: &Node<SequencerConfig>,
) -> eyre::Result<()> {
    let deployer_address = parse_evm_address(
        "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
        CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
    )?;
    let bootstrap_signer = parse_evm_address(
        "CREATE2_DEPLOYER_BOOTSTRAP_SIGNER_ADDRESS",
        CREATE2_DEPLOYER_BOOTSTRAP_SIGNER_ADDRESS,
    )?;
    let citrea_rpc_url = Url::parse(citrea_rpc_url).wrap_err("Can't parse Citrea RPC URL")?;
    let key: PrivateKeySigner = SECRET_KEYS[CITREA_E2E_FUNDER_KEY_INDEX]
        .parse()
        .wrap_err("Failed to parse Citrea e2e funding signer")?;
    let key = key.with_chain_id(Some(chain_id.into()));
    let funder_address = key.address();
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key))
        .connect_http(citrea_rpc_url);

    let expected_deployer_code = hex::decode(CREATE2_DEPLOYER_RUNTIME_CODE)
        .wrap_err("Failed to decode CREATE2 deployer runtime code")?;
    let deployed_code = provider.get_code_at(deployer_address).await?;
    if !deployed_code.is_empty() {
        if deployed_code.as_ref() != expected_deployer_code.as_slice() {
            return Err(eyre::eyre!(
                "CREATE2 deployer address {deployer_address} has unexpected code"
            ));
        }
        return Ok(());
    }

    let required_balance = U256::from(CREATE2_DEPLOYER_BOOTSTRAP_FUNDING_WEI);
    let current_balance = provider.get_balance(bootstrap_signer).await?;
    if current_balance < required_balance {
        let funding_tx = TransactionRequest::default()
            .from(funder_address)
            .to(bootstrap_signer)
            .value(required_balance - current_balance);
        let pending_funding_tx = provider
            .send_transaction(funding_tx)
            .await
            .wrap_err("Failed to fund CREATE2 deployer bootstrap signer")?;
        let receipt = confirm_e2e_tx(
            pending_funding_tx,
            "CREATE2 deployer bootstrap funding",
            sequencer,
        )
        .await?;
        if !receipt.status() {
            return Err(eyre::eyre!(
                "CREATE2 deployer bootstrap funding transaction reverted"
            ));
        }
    }

    let raw_tx = hex::decode(CREATE2_DEPLOYER_BOOTSTRAP_RAW_TX)
        .wrap_err("Failed to decode CREATE2 deployer bootstrap raw transaction")?;
    let pending_deploy_tx = provider
        .send_raw_transaction(&raw_tx)
        .await
        .wrap_err("Failed to send CREATE2 deployer bootstrap raw transaction")?;
    let receipt = confirm_e2e_tx(
        pending_deploy_tx,
        "CREATE2 deployer bootstrap raw",
        sequencer,
    )
    .await?;
    if !receipt.status() {
        return Err(eyre::eyre!(
            "CREATE2 deployer bootstrap raw transaction reverted"
        ));
    }

    let deployer_code = provider.get_code_at(deployer_address).await?;
    if deployer_code.is_empty() {
        return Err(eyre::eyre!(
            "CREATE2 deployer bootstrap transaction completed but no code exists at {deployer_address}"
        ));
    }
    if deployer_code.as_ref() != expected_deployer_code.as_slice() {
        return Err(eyre::eyre!(
            "CREATE2 deployer bootstrap transaction deployed unexpected code at {deployer_address}"
        ));
    }

    Ok(())
}

/// Funds the EVM address derived from a Clementine Bitcoin secret key for Citrea e2e contract calls.
pub async fn ensure_citrea_e2e_secret_key_funded(
    citrea_rpc_url: &str,
    chain_id: u32,
    secret_key: &crate::config::CitreaSecretKey,
    label: &str,
    sequencer: &Node<SequencerConfig>,
) -> eyre::Result<()> {
    let recipient = secret_key
        .private_key_signer()
        .with_chain_id(Some(chain_id.into()))
        .address();
    ensure_citrea_e2e_address_funded(citrea_rpc_url, chain_id, recipient, label, sequencer).await
}

pub async fn ensure_citrea_e2e_address_funded(
    citrea_rpc_url: &str,
    chain_id: u32,
    recipient: EvmAddress,
    label: &str,
    sequencer: &Node<SequencerConfig>,
) -> eyre::Result<()> {
    let citrea_rpc_url = Url::parse(citrea_rpc_url).wrap_err("Can't parse Citrea RPC URL")?;
    let key: PrivateKeySigner = SECRET_KEYS[CITREA_E2E_FUNDER_KEY_INDEX]
        .parse()
        .wrap_err("Failed to parse Citrea e2e funding signer")?;
    let key = key.with_chain_id(Some(chain_id.into()));
    let funder_address = key.address();
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(key))
        .connect_http(citrea_rpc_url);

    let required_balance = U256::from(CITREA_E2E_CONTRACT_CALLER_FUNDING_WEI);
    let current_balance = provider
        .get_balance(recipient)
        .await
        .wrap_err_with(|| format!("Failed to query Citrea e2e balance for {label}"))?;
    if current_balance >= required_balance {
        return Ok(());
    }

    let funding_tx = TransactionRequest::default()
        .from(funder_address)
        .to(recipient)
        .value(required_balance - current_balance);
    let pending_funding_tx = provider
        .send_transaction(funding_tx)
        .await
        .wrap_err_with(|| format!("Failed to fund Citrea e2e address for {label}"))?;
    let receipt = confirm_e2e_tx(
        pending_funding_tx,
        &format!("Citrea e2e funding for {label}"),
        sequencer,
    )
    .await?;
    if !receipt.status() {
        return Err(eyre::eyre!(
            "Citrea e2e funding transaction for {label} reverted"
        ));
    }

    Ok(())
}

fn bridge_deposit_script_parts(
    signer_xonly_pks: Vec<XOnlyPublicKey>,
    paramset: &'static ProtocolParamset,
) -> eyre::Result<(Vec<u8>, Vec<u8>)> {
    let dummy_evm_address: EVMAddress = EVMAddress(std::array::from_fn(|i| i as u8));
    let dummy_recovery_taproot_address = bitcoin::Address::from_str(
        "bcrt1p65yp9q9fxtf7dyvthyrx26xxm2czanvrnh9rtvphmlsjvhdt4k6qw4pkss",
    )?;
    let base_deposit_script = DepositSpendTree::from_base_deposit(
        signer_xonly_pks,
        &dummy_recovery_taproot_address,
        dummy_evm_address,
        paramset.user_takes_after,
    )?
    .leaf_script(DepositTreeLeaf::DepositScript)
    .ok_or_else(|| eyre::eyre!("deposit script leaf is missing"))?
    .to_script_buf();

    extract_suffix_and_prefix_from_witness_script(base_deposit_script, &dummy_evm_address.0)
}

fn bridge_replacement_script_parts(
    signer_xonly_pks: Vec<XOnlyPublicKey>,
) -> eyre::Result<(Vec<u8>, Vec<u8>)> {
    let dummy_old_move_txid = Txid::from_byte_array(std::array::from_fn(|i| i as u8));
    let replacement_deposit_script = DepositSpendTree::from_replacement_deposit(
        signer_xonly_pks,
        dummy_old_move_txid,
        SecurityCouncil::new(vec![test_xonly_pk(1)], 1)?,
    )?
    .leaf_script(DepositTreeLeaf::DepositScript)
    .ok_or_else(|| eyre::eyre!("replacement deposit script leaf is missing"))?
    .to_script_buf();

    extract_suffix_and_prefix_from_witness_script(
        replacement_deposit_script,
        dummy_old_move_txid.as_byte_array(),
    )
}

/// Calculates Bridge initializer params from the signer multisig script built
/// from `BridgeConfig::default_regtest_config`.
pub fn get_bridge_params() -> String {
    let config = BridgeConfig::default_regtest_config();

    let signer_xonly_pks: Vec<XOnlyPublicKey> = config
        .test_params
        .all_signers_secret_keys
        .iter()
        .map(|sk| sk.x_only_public_key(&SECP).0)
        .collect();
    let (deposit_prefix, deposit_suffix) =
        bridge_deposit_script_parts(signer_xonly_pks, config.protocol_paramset())
            .expect("default bridge deposit script should be buildable");
    let deposit_amount = U256::from(config.protocol_paramset().bridge_amount.to_sat())
        * U256::from(SATS_TO_WEI_MULTIPLIER);

    let bridge_params =
        hex::encode((deposit_prefix, deposit_suffix, deposit_amount).abi_encode_params());

    tracing::info!("Bridge params: {}", bridge_params);

    bridge_params
}

/// Citrea e2e hardcoded EVM secret keys.
pub const SECRET_KEYS: [&str; 10] = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
    "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
    "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
    "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
];

/// Citrea e2e hardcoded EVM addresses.
pub const EVM_ADDRESSES: [&str; 10] = [
    "f39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    "90F79bf6EB2c4f870365E785982E1f101E93b906",
    "15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
    "9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
    "976EA74026E726554dB657fA54763abd0C3a0aa9",
    "14dC79964da2C08b23698B3D3cc7Ca32193d9955",
    "23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f",
    "a0Ee7A142d267C1f36714E4a8F75612F20a79720",
];

/// Verifies no spawned Citrea process logged an RPC bind collision (`Address already in use`).
///
/// Under concurrent E2E runs (`--test-threads $(nproc)`), `citrea-e2e`'s ephemeral port selection
/// can race so one test's node fails to bind its RPC server without panicking while `wait_for_ready`
/// talks to the other test's node on that port. Catching it here lets `run_citrea_e2e_with_retry`
/// restart the framework on fresh ports before test execution begins.
pub fn ensure_citrea_rpc_servers_bound(f: &TestFramework) -> citrea_e2e::Result<()> {
    let mut dirs = Vec::new();
    if let Some(node) = &f.sequencer {
        dirs.push(("sequencer", &node.config.base.dir));
    }
    if let Some(node) = &f.full_node {
        dirs.push(("full-node", &node.config.base.dir));
    }
    if let Some(node) = &f.batch_prover {
        dirs.push(("batch-prover", &node.config.base.dir));
    }
    if let Some(node) = &f.light_client_prover {
        dirs.push(("light-client-prover", &node.config.base.dir));
    }

    for (name, dir) in dirs {
        for log_file in ["stdout.log", "stderr.log"] {
            let path = dir.join(log_file);
            let Ok(contents) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(line) = contents.lines().find(|line| {
                line.contains("Could not start RPC server")
                    || line.contains("Address already in use")
            }) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!(
                        "{name} failed to bind RPC server ({}): {}",
                        path.display(),
                        line.trim()
                    ),
                )
                .into());
            }
        }
    }
    Ok(())
}

/// Starts typical nodes with typical configs for a test that needs Citrea.
pub async fn start_citrea(
    sequencer_config: SequencerConfig,
    f: &mut TestFramework,
) -> citrea_e2e::Result<(
    &Node<SequencerConfig>,
    &mut Node<EmptyConfig>,
    Option<&Node<LightClientProverConfig>>,
    Option<&Node<BatchProverConfig>>,
    &BitcoinNodeCluster,
)> {
    ensure_citrea_rpc_servers_bound(f)?;

    let min_soft_confirmations_per_commitment = sequencer_config.max_l2_blocks_per_commitment;
    {
        let sequencer = f.sequencer.as_ref().expect("Sequencer is present");
        if sequencer_config.test_mode {
            for _ in 0..min_soft_confirmations_per_commitment {
                sequencer.client.send_publish_batch_request().await?;
            }
        }
        sequencer
            .wait_for_l2_height(min_soft_confirmations_per_commitment, None)
            .await?;
    }
    ensure_citrea_rpc_servers_bound(f)?;
    println!("Sequencer is ready");

    let sequencer = f.sequencer.as_ref().expect("Sequencer is present");
    let full_node = f.full_node.as_mut().expect("Full node is present");
    let batch_prover = f.batch_prover.as_ref();
    let light_client_prover = f.light_client_prover.as_ref();

    Ok((
        sequencer,
        full_node,
        light_client_prover,
        batch_prover,
        &f.bitcoin_nodes,
    ))
}

/// Creates one timeout-hardened RPC client per Citrea E2E Bitcoin node.
pub async fn create_citrea_e2e_bitcoin_rpcs(
    primary_rpc: &ExtendedBitcoinRpc,
    bitcoin_nodes: &BitcoinNodeCluster,
) -> citrea_e2e::Result<Vec<ExtendedBitcoinRpc>> {
    let mut rpcs = Vec::with_capacity(bitcoin_nodes.iter().count());
    rpcs.push(primary_rpc.clone());

    for node in bitcoin_nodes.iter().skip(1) {
        rpcs.push(
            ExtendedBitcoinRpc::connect(
                &clementine_config::BitcoinRpcConfig {
                    url: format!(
                        "http://127.0.0.1:{}/wallet/{}",
                        node.config.rpc_port,
                        NodeKind::Bitcoin
                    ),
                    user: node.config.rpc_user.clone().into(),
                    password: node.config.rpc_password.clone().into(),
                },
                primary_rpc.finality_depth(),
                None,
            )
            .await?,
        );
    }

    Ok(rpcs)
}

/// Updates given config with the values set by the Citrea e2e.
///
/// Also sets the genesis chain state hash from the e2e Bitcoin node at the
/// protocol genesis height.
pub async fn update_config_with_citrea_e2e_values(
    config: &mut BridgeConfig,
    da: &citrea_e2e::bitcoin::BitcoinNode,
    sequencer: &citrea_e2e::node::Node<SequencerConfig>,
    light_client_prover: Option<(&str, u16)>,
) -> citrea_e2e::Result<()> {
    config.bitcoin_rpc.user = da.config.rpc_user.clone().into();
    config.bitcoin_rpc.password = da.config.rpc_password.clone().into();
    config.bitcoin_rpc.url = format!(
        "http://127.0.0.1:{}/wallet/{}",
        da.config.rpc_port,
        NodeKind::Bitcoin // citrea-e2e internal.
    );

    let citrea_url = format!(
        "http://{}:{}",
        sequencer.config.rollup.rpc.bind_host, sequencer.config.rollup.rpc.bind_port
    );
    config.citrea_rpc_url = citrea_url;
    config.citrea_max_fee_per_gas = CITREA_E2E_MAX_FEE_PER_GAS_WEI;

    ensure_create2_deployer_bootstrapped(&config.citrea_rpc_url, config.citrea_chain_id, sequencer)
        .await
        .map_err(|err| {
            std::io::Error::other(format!("failed to bootstrap CREATE2 deployer: {err:?}"))
        })?;

    if let Some(light_client_prover) = light_client_prover {
        let citrea_light_client_prover_url =
            format!("http://{}:{}", light_client_prover.0, light_client_prover.1);
        config.citrea_light_client_prover_url = citrea_light_client_prover_url;
    } else {
        let citrea_light_client_prover_url = format!("http://{}:{}", "127.0.0.1", 8080); // Dummy value
        config.citrea_light_client_prover_url = citrea_light_client_prover_url;
    }

    let genesis_height = config.protocol_paramset().genesis_height;
    let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None).await?;
    let genesis_chain_state_hash = HeaderChainProver::get_chain_state_from_height(
        &rpc,
        genesis_height.into(),
        config.protocol_paramset().network,
    )
    .await?
    .to_hash();

    config.protocol_paramset = Box::leak(Box::new(ProtocolParamset {
        genesis_height,
        genesis_chain_state_hash,
        ..*config.protocol_paramset()
    }));

    Ok(())
}

/// Wait until the light client contract is updated so that given txid is proven
/// or if no txid is given the current finalized block height is proven.
pub async fn wait_until_lc_contract_updated(
    client: &HttpClient,
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
    txid: Option<Txid>,
) -> Result<(), BridgeError> {
    let height;
    if let Some(txid) = txid {
        let mut confirmations = u64::from(e2e.rpc.confirmation_blocks(&txid).await?);
        if confirmations <= DEFAULT_FINALITY_DEPTH {
            e2e.rpc
                .mine_blocks_while_synced(
                    DEFAULT_FINALITY_DEPTH - confirmations + 1, // 1 extra, idk why
                    actors,
                    Some(e2e),
                )
                .await
                .unwrap();
            confirmations = DEFAULT_FINALITY_DEPTH;
        }
        let cur_height = e2e
            .rpc
            .get_block_count()
            .await
            .wrap_err("Failed to get block count")?;
        height = cur_height - confirmations + 1;
    } else {
        height = e2e
            .rpc
            .get_block_count()
            .await
            .wrap_err("Failed to get block count")?
            - DEFAULT_FINALITY_DEPTH
            + 1;
    }
    let mut attempts = 0;
    let max_attempts = E2E_TEST_TIMEOUT.as_secs();

    let current_chain_height = e2e.rpc.get_block_count().await.unwrap();

    while attempts < max_attempts {
        let block_number = block_number(client).await?;
        tracing::info!(
            "LC block number: {block_number}, current chain height: {current_chain_height}, requested height: {height}",
        );
        if block_number >= height as u32 {
            break;
        }
        attempts += 1;
        e2e.sequencer
            .client
            .send_publish_batch_request()
            .await
            .map_err(|e| eyre::eyre!("Failed to send publish batch request: {e}"))?;
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    }
    if attempts == max_attempts {
        return Err(eyre::eyre!("LC block number is less than requested height {height}").into());
    }
    Ok(())
}

/// Convert scriptbuf into how it would look like as a tapscript in a witness
/// (basically adds a VarInt to the beginning of the script)
/// Then search the script bytes, find the location where the next bytes exactly matches cut_bytes
/// cut it from the script and return the resulting prefix and suffix
pub fn extract_suffix_and_prefix_from_witness_script(
    script: bitcoin::ScriptBuf,
    cut_bytes: &[u8],
) -> eyre::Result<(Vec<u8>, Vec<u8>)> {
    // In the witness, the length of the script is appended as VarInt first
    // contract expects this VarInt in the script prefix so we add it manually here
    let mut script_bytes = script.into_bytes();
    let varint = VarInt::from(script_bytes.len());
    let mut varint_vec: Vec<u8> = Vec::with_capacity(varint.size());
    varint.consensus_encode(&mut varint_vec)?;

    // Combine varint and script_bytes back to back
    varint_vec.append(&mut script_bytes);
    let script_bytes = varint_vec;

    // Find the first occurrence of cut_bytes in the script
    if let Some(pos) = script_bytes
        .windows(cut_bytes.len())
        .position(|window| window == cut_bytes)
    {
        let prefix = script_bytes[..pos].to_vec();
        let suffix = script_bytes[pos + cut_bytes.len()..].to_vec();
        Ok((prefix, suffix))
    } else {
        // If cut_bytes is not found, return an error
        Err(eyre::eyre!("The requested bytes not found in script"))
    }
}

/// helper struct to hold e2e nodes and relevant clients/configs
pub struct CitreaE2EData<'a> {
    pub sequencer: &'a Node<SequencerConfig>,
    pub full_node: &'a Node<EmptyConfig>,
    pub lc_prover: &'a Node<LightClientProverConfig>,
    pub batch_prover: &'a Node<BatchProverConfig>,
    pub bitcoin_nodes: &'a BitcoinNodeCluster,
    /// Added to use increased timeouts/retries with the extended rpc compared to citrea-e2e API
    pub bitcoin_rpcs: Vec<ExtendedBitcoinRpc>,
    pub config: BridgeConfig,
    pub citrea_client: &'a CitreaClient,
    pub rpc: &'a ExtendedBitcoinRpc,
}

/// A payout output and the user's signature committing to it.
#[derive(Debug, Clone)]
pub struct SignedPayout {
    pub output: TxOut,
    pub signature: taproot::Signature,
}

/// Distinct operator and optimistic payouts for one registered withdrawal.
#[derive(Debug, Clone)]
pub struct WithdrawalPayouts {
    pub withdrawal_outpoint: OutPoint,
    pub operator: SignedPayout,
    pub optimistic: SignedPayout,
}

struct PendingWithdrawalPayouts {
    withdrawal_utxo: UTXO,
    operator: SignedPayout,
    optimistic: SignedPayout,
}

/// Creates new withdrawal utxos and registers them to Citrea using safeWithdraw
/// For each move txid, it first registers the deposit to Citrea.
/// After it is registered a new utxo is created and mined, it is registered to citrea
/// using safeWithdraw. It then finalizes a batch proof and waits for the LCP to expose the new
/// state, so operators can immediately use the saved UTXO to fulfill withdrawals.
///
/// Operator payouts use a large fee (`bridge_amount / 2`) so net profit is always above any
/// operator's configured `operator_withdrawal_fee_sats`.
///
/// # Parameters
///
/// - `move_txids`: Move txids of the deposits.
/// - `e2e`: Citrea e2e data.
/// - `actors`: Test actors.
pub async fn get_new_withdrawal_utxo_and_register_to_citrea(
    move_txids: &[Txid],
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
) -> Vec<WithdrawalPayouts> {
    register_deposits_to_citrea(move_txids, e2e, actors).await;
    register_new_withdrawals_to_citrea(move_txids.len(), e2e, actors).await
}

/// Registers the deposits of `move_txids` to Citrea once the LC contract has their blocks.
pub async fn register_deposits_to_citrea(
    move_txids: &[Txid],
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
) {
    // First, wait for all move txids to be reflected in the LC contract before proceeding.
    for move_txid in move_txids {
        wait_until_lc_contract_updated(
            e2e.sequencer.client.http_client(),
            e2e,
            actors,
            Some(*move_txid),
        )
        .await
        .unwrap();
    }

    for move_txid in move_txids {
        let (tx, block, block_height) = get_tx_information_for_citrea(e2e, *move_txid)
            .await
            .unwrap();

        tracing::info!("Depositing to Citrea...");

        deposit(
            e2e.rpc,
            e2e.sequencer.client.http_client().clone(),
            block,
            block_height.try_into().unwrap(),
            tx,
        )
        .await
        .unwrap();

        wait_until_citrea_deposit_credited(e2e.sequencer, EVMAddress([1; 20]))
            .await
            .unwrap();

        tracing::info!("Deposit operations are successful.");
    }
}

/// Creates `count` withdrawal utxos and registers them to Citrea using safeWithdraw, so they
/// take the next Bridge withdrawal indices. It then finalizes a batch proof and waits for the
/// LCP to expose the new state.
pub async fn register_new_withdrawals_to_citrea(
    count: usize,
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
) -> Vec<WithdrawalPayouts> {
    let mut results = Vec::with_capacity(count);
    let mut pending_withdrawals = Vec::with_capacity(count);

    let bridge_amount = e2e.config.protocol_paramset().bridge_amount;
    // Large enough to exceed any operator's configured withdrawal fee.
    let operator_fee = bridge_amount / 2;
    let operator_amount = bridge_amount
        .checked_sub(operator_fee)
        .expect("operator withdrawal fee must not exceed bridge amount");
    let optimistic_amount = bridge_amount
        .checked_sub(NON_EPHEMERAL_ANCHOR_AMOUNT)
        .expect("payout anchor amount must not exceed bridge amount");

    for _ in 0..count {
        // Prepare withdrawal transaction.
        let user_sk = SecretKey::from_slice(&[13u8; 32]).unwrap();
        let withdrawal_address = Address::p2tr(
            &SECP,
            user_sk.x_only_public_key(&SECP).0,
            None,
            e2e.config.protocol_paramset().network,
        );
        let withdrawal_utxo = generate_withdrawal_utxo(&e2e.config, e2e.rpc).await;
        let (operator_output, operator_signature) = sign_withdrawal_output(
            &e2e.config,
            &withdrawal_utxo,
            &withdrawal_address,
            operator_amount,
        );
        let (optimistic_output, optimistic_signature) = sign_withdrawal_output(
            &e2e.config,
            &withdrawal_utxo,
            &withdrawal_address,
            optimistic_amount,
        );

        pending_withdrawals.push(PendingWithdrawalPayouts {
            withdrawal_utxo,
            operator: SignedPayout {
                output: operator_output,
                signature: operator_signature,
            },
            optimistic: SignedPayout {
                output: optimistic_output,
                signature: optimistic_signature,
            },
        });
    }

    // Mine once for all pending withdrawals, then wait for LC updates for all of them together.
    if !pending_withdrawals.is_empty() {
        e2e.rpc
            .mine_blocks_while_synced(1, actors, Some(e2e))
            .await
            .unwrap();

        for withdrawal in &pending_withdrawals {
            wait_until_lc_contract_updated(
                e2e.sequencer.client.http_client(),
                e2e,
                actors,
                Some(withdrawal.withdrawal_utxo.outpoint.txid),
            )
            .await
            .unwrap();
        }
    }

    // Register all withdrawals on Citrea in one L2 block. Citrea's `pending` nonce ignores its
    // mempool, so the unmined batch numbers its own nonces.
    let first_nonce = e2e.citrea_client.next_nonce().await.unwrap();
    let mut pending_citrea_txs = Vec::with_capacity(pending_withdrawals.len());
    for (nonce, withdrawal) in (first_nonce..).zip(pending_withdrawals) {
        let params = get_citrea_safe_withdraw_params(
            e2e.rpc,
            withdrawal.withdrawal_utxo.clone(),
            withdrawal.optimistic.output.clone(),
            withdrawal.optimistic.signature,
        )
        .await
        .unwrap();

        tracing::info!("Params: {:?}", params);

        let withdrawal_outpoint = withdrawal.withdrawal_utxo.outpoint;
        tracing::info!("Created withdrawal UTXO: {:?}", withdrawal_outpoint);

        let citrea_withdrawal_tx = e2e
            .citrea_client
            .contract
            .safeWithdraw(params.0, params.1, params.2, params.3, params.4)
            .value(U256::from(
                e2e.config.protocol_paramset().bridge_amount.to_sat() * SATS_TO_WEI_MULTIPLIER,
            ))
            .nonce(nonce)
            .send()
            .await
            .unwrap();
        tracing::info!("Withdrawal TX sent in Citrea");

        pending_citrea_txs.push(citrea_withdrawal_tx);
        results.push(WithdrawalPayouts {
            withdrawal_outpoint,
            operator: withdrawal.operator,
            optimistic: withdrawal.optimistic,
        });
    }

    // Publish the batch at the end to minimize block usage.
    if !results.is_empty() {
        publish_pending_l2_transactions(e2e.sequencer)
            .await
            .unwrap();
        tracing::info!("Citrea withdrawal transactions published");

        // Check receipts after publication to ensure all txs are finalized.
        for tx in pending_citrea_txs {
            let receipt = confirm_e2e_tx(tx, "Citrea withdrawal", e2e.sequencer)
                .await
                .unwrap();
            tracing::info!("Citrea withdrawal tx receipt: {:?}", receipt);
        }

        finalize_l2_state_for_lcp(e2e, actors).await.unwrap();
    }

    results
}

const L2_BLOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const L2_BLOCK_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Longest wait for a sequencer DA transaction before mining a block anyway. The sequencer checks
/// for new commitments every 2 seconds.
const DA_SUBMISSION_WAIT: Duration = Duration::from_secs(4);

#[derive(Deserialize)]
struct L2HeightAndIndex {
    height: u64,
    commitment_index: u32,
}

/// Waits for an L2 height using the sequencer's inexpensive ledger-height RPC.
async fn wait_for_l2_height(
    sequencer: &Node<SequencerConfig>,
    target_height: u64,
) -> eyre::Result<()> {
    tokio::time::timeout(L2_BLOCK_WAIT_TIMEOUT, async {
        loop {
            let height = sequencer
                .client
                .ledger_get_head_l2_block_height()
                .await
                .map_err(|e| eyre::eyre!("Failed to get current L2 block height: {e:?}"))?;
            if height >= target_height {
                return Ok(());
            }
            tokio::time::sleep(L2_BLOCK_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| eyre::eyre!("Timed out waiting for L2 block {target_height}"))?
}

/// Publishes `block_count` L2 blocks and waits until they are processed.
async fn publish_l2_blocks(
    sequencer: &Node<SequencerConfig>,
    block_count: u64,
) -> eyre::Result<()> {
    let initial_height = sequencer
        .client
        .ledger_get_head_l2_block_height()
        .await
        .map_err(|e| eyre::eyre!("Failed to get current L2 block height: {e:?}"))?;

    for _ in 0..block_count {
        sequencer
            .client
            .send_publish_batch_request()
            .await
            .map_err(|e| eyre::eyre!("Failed to publish block: {e:?}"))?;
    }

    wait_for_l2_height(sequencer, initial_height + block_count).await
}

/// Publishes one L2 block and waits until the Citrea deposit is visible on `recipient`.
///
/// `citrea_sendRawDepositTransaction` only queues the deposit. One
/// `testPublishBlock` is enough: if the sequencer is catching up, later L2
/// blocks from that same publish will fetch the mempool deposit.
async fn wait_until_citrea_deposit_credited(
    sequencer: &Node<SequencerConfig>,
    recipient: EVMAddress,
) -> eyre::Result<()> {
    publish_l2_block(sequencer).await?;

    tokio::time::timeout(L2_BLOCK_WAIT_TIMEOUT, async {
        loop {
            let balance = eth_get_balance(sequencer.client.http_client().clone(), recipient)
                .await
                .map_err(|e| eyre::eyre!("Failed to get Citrea deposit balance: {e:?}"))?;
            if balance != 0 {
                return Ok(());
            }
            tokio::time::sleep(L2_BLOCK_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| eyre::eyre!("Timed out waiting for Citrea deposit to credit {recipient:?}"))?
}

/// Publishes one L2 block and waits until it is processed.
pub async fn publish_l2_block(sequencer: &Node<SequencerConfig>) -> eyre::Result<()> {
    publish_l2_blocks(sequencer, 1).await
}

/// Publishes enough L2 blocks to guarantee a commitment covering the current head.
async fn force_sequencer_to_commit(sequencer: &Node<SequencerConfig>) -> eyre::Result<()> {
    let blocks_per_commitment = sequencer.config.node.max_l2_blocks_per_commitment;
    if blocks_per_commitment == 0 {
        return Err(eyre::eyre!("Sequencer commitment interval must be nonzero"));
    }
    publish_l2_blocks(sequencer, blocks_per_commitment).await
}

/// Publishes L2 blocks until `pending` is mined and returns its receipt.
///
/// In Citrea test mode the sequencer only produces blocks on `citrea_testPublishBlock`, and a
/// single publish can leave a valid transaction unmined: the default 500ms `dry_run_time_limit_ms`
/// can expire under parallel E2E load before the transaction is selected, async mempool
/// maintenance (`CanonStateNotification::Commit`) can still hold the sender's prior mined nonce
/// (causing `mark_invalid` to skip descendants for that block), or missed DA blocks can emit
/// multiple L2 blocks per publish so `publish_l2_block` returns on an earlier in-flight block.
pub async fn confirm_e2e_tx<N: Network>(
    pending: PendingTransactionBuilder<N>,
    label: &str,
    sequencer: &Node<SequencerConfig>,
) -> eyre::Result<N::ReceiptResponse> {
    let tx_hash = *pending.tx_hash();
    let provider = pending.provider().clone();
    tokio::time::timeout(L2_BLOCK_WAIT_TIMEOUT, async {
        let mut published = false;
        loop {
            if let Some(receipt) = provider
                .get_transaction_receipt(tx_hash)
                .await
                .wrap_err_with(|| format!("Failed to query receipt for {label} ({tx_hash})"))?
            {
                return Ok(receipt);
            }
            if published {
                // Give async mempool maintenance and any extra DA catch-up blocks a moment to
                // settle before triggering another block.
                tokio::time::sleep(L2_BLOCK_POLL_INTERVAL).await;
            }
            publish_l2_block(sequencer).await?;
            published = true;
        }
    })
    .await
    .map_err(|_| eyre::eyre!("Timed out confirming {label} transaction ({tx_hash})"))?
}

/// Publishes blocks until every transaction currently queued in the sequencer is processed.
pub async fn publish_pending_l2_transactions(
    sequencer: &Node<SequencerConfig>,
) -> eyre::Result<()> {
    tokio::time::timeout(L2_BLOCK_WAIT_TIMEOUT, async {
        loop {
            let content: serde_json::Value = sequencer
                .client
                .http_client()
                .request("txpool_content", rpc_params![])
                .await
                .map_err(|e| eyre::eyre!("Failed to query sequencer transaction pool: {e:?}"))?;
            let pending_empty = content
                .get("pending")
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| eyre::eyre!("txpool_content response has no pending object"))?
                .is_empty();
            let queued_empty = content
                .get("queued")
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| eyre::eyre!("txpool_content response has no queued object"))?
                .is_empty();
            if pending_empty && queued_empty {
                return Ok(());
            }
            publish_l2_block(sequencer).await?;
            tokio::time::sleep(L2_BLOCK_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| eyre::eyre!("Timed out draining sequencer transaction pool"))?
}

/// Mines DA submissions until the full node confirms a commitment covering `target_l2_height`.
async fn mine_until_l2_committed(
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
    target_l2_height: u64,
) -> eyre::Result<u32> {
    let da = e2e
        .bitcoin_nodes
        .get(0)
        .ok_or_else(|| eyre::eyre!("Citrea Bitcoin node 0 is unavailable"))?;

    // The full node keeps a commitment whose L2 blocks it has not synced as pending, and retries it
    // only when it scans a later L1 block. In test mode, no commitment ends above the current head.
    let sequencer_l2_height = e2e
        .sequencer
        .client
        .ledger_get_head_l2_block_height()
        .await
        .map_err(|e| eyre::eyre!("Failed to get sequencer L2 height: {e:?}"))?;
    e2e.full_node
        .wait_for_l2_height(sequencer_l2_height, Some(L2_BLOCK_WAIT_TIMEOUT))
        .await
        .map_err(|e| eyre::eyre!("Full node did not sync L2 {sequencer_l2_height}: {e:?}"))?;

    tokio::time::timeout(E2E_TEST_TIMEOUT, async {
        loop {
            let committed: Option<L2HeightAndIndex> = e2e
                .full_node
                .client
                .http_client()
                .request("citrea_getLastCommittedL2Height", rpc_params![])
                .await
                .map_err(|e| eyre::eyre!("Failed to query committed L2 height: {e:?}"))?;
            if let Some(committed) = committed.filter(|c| c.height >= target_l2_height) {
                return Ok(committed.commitment_index);
            }

            // Other actors also fill the DA node's mempool. Both DA transactions pay change to the
            // sequencer wallet, so an output there with fewer than finality-depth confirmations
            // belongs to a DA transaction that is not final yet. The wait is bounded because
            // Citrea sends DA transactions that the mempool rejected only after a new block.
            let deadline = tokio::time::Instant::now() + DA_SUBMISSION_WAIT;
            while tokio::time::Instant::now() < deadline
                && e2e
                    .sequencer
                    .da
                    .list_unspent(
                        Some(0),
                        Some(DEFAULT_FINALITY_DEPTH as usize - 1),
                        None,
                        None,
                        None,
                    )
                    .await
                    .wrap_err("Failed to list the sequencer's DA outputs")?
                    .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            e2e.rpc
                .mine_blocks_while_synced(1, actors, Some(e2e))
                .await?;
            let finalized_height = da
                .get_finalized_height(None)
                .await
                .map_err(|e| eyre::eyre!("Failed to get finalized commitment height: {e:?}"))?;
            e2e.full_node
                .wait_for_l1_height(finalized_height, Some(E2E_TEST_TIMEOUT))
                .await
                .map_err(|e| eyre::eyre!("Full node did not process commitment: {e:?}"))?;
        }
    })
    .await
    .map_err(|_| {
        eyre::eyre!("Timed out waiting for an L1 commitment covering L2 {target_l2_height}")
    })?
}

/// Forces proving of all currently pending commitments, bypassing prover sampling.
async fn force_batch_prover(batch_prover: &Node<BatchProverConfig>) -> eyre::Result<()> {
    let _: Vec<String> = batch_prover
        .client
        .http_client()
        .request(
            "batchProver_prove",
            rpc_params![BATCH_PROVER_NORMAL_PARTITION_MODE],
        )
        .await
        .map_err(|e| eyre::eyre!("Failed to force batch proving: {e:?}"))?;
    Ok(())
}

/// Checks whether Bitcoin knows the transaction through its mempool or active chain.
async fn is_transaction_in_mempool_or_active_chain(
    rpc: &ExtendedBitcoinRpc,
    txid: &Txid,
) -> eyre::Result<bool> {
    let transaction = match rpc.get_raw_transaction_info(txid, None).await {
        Ok(transaction) => transaction,
        Err(bitcoincore_rpc::Error::JsonRpc(bitcoincore_rpc::RpcError::Rpc(error)))
            if error.code == BITCOIN_RPC_TRANSACTION_NOT_FOUND_CODE =>
        {
            return Ok(false);
        }
        Err(error) => {
            return Err(error).wrap_err_with(|| {
                format!("Failed to query batch proof transaction {txid} on Bitcoin")
            });
        }
    };

    let confirmations = transaction.confirmations.unwrap_or_default();
    let in_active_chain = confirmations > 0;
    if in_active_chain {
        tracing::info!(
            %txid,
            confirmations,
            "Batch proof transaction was confirmed before the submission waiter observed it"
        );
    }

    Ok(transaction.blockhash.is_none() || in_active_chain)
}

/// Waits until the batch prover submits a proof covering `target_l2_height` to Bitcoin.
async fn wait_for_batch_proof_submission(
    batch_prover: &Node<BatchProverConfig>,
    rpc: &ExtendedBitcoinRpc,
    commitment_index: u32,
    target_l2_height: u64,
) -> eyre::Result<()> {
    // The fields of Citrea's `JobRpcResponse` that this reads.
    #[derive(serde::Deserialize)]
    struct JobRpcResponse {
        proof: Option<BatchProofResponse>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BatchProofResponse {
        l1_tx_id: Option<alloy::primitives::B256>,
        proof_output: BatchProofOutput,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BatchProofOutput {
        last_l2_height: alloy::primitives::U64,
    }

    tokio::time::timeout(E2E_TEST_TIMEOUT, async {
        loop {
            let job: Option<JobRpcResponse> = batch_prover
                .client
                .http_client()
                .request(
                    "batchProver_getProvingJobOfCommitment",
                    rpc_params![commitment_index, true],
                )
                .await
                .map_err(|e| eyre::eyre!("Failed to query batch proving job: {e:?}"))?;
            if let Some(proof) = job.and_then(|job| job.proof) {
                let txid = proof
                    .l1_tx_id
                    .filter(|txid| *txid != alloy::primitives::B256::ZERO)
                    .map(|txid| Txid::from_byte_array(txid.0));
                if proof.proof_output.last_l2_height.to::<u64>() >= target_l2_height {
                    if let Some(txid) = txid {
                        if is_transaction_in_mempool_or_active_chain(rpc, &txid).await? {
                            return Ok(());
                        }
                    }
                }
            }
            tokio::time::sleep(L2_BLOCK_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| {
        eyre::eyre!("Timed out waiting for a batch proof covering L2 {target_l2_height}")
    })?
}

/// Advances Citrea until the latest L2 state is available through an LCP checkpoint.
pub(crate) async fn finalize_l2_state_for_lcp(
    e2e: &CitreaE2EData<'_>,
    actors: &TestActors<CitreaClient>,
) -> Result<(), BridgeError> {
    let target_l2_height = e2e
        .sequencer
        .client
        .ledger_get_head_l2_block_height()
        .await
        .map_err(|e| eyre::eyre!("Failed to get target L2 height: {e:?}"))?;
    force_sequencer_to_commit(e2e.sequencer).await?;
    let commitment_index = mine_until_l2_committed(e2e, actors, target_l2_height).await?;
    let da = e2e
        .bitcoin_nodes
        .get(0)
        .ok_or_else(|| eyre::eyre!("Citrea Bitcoin node 0 is unavailable"))?;
    let commitment_l1_height = da
        .get_finalized_height(None)
        .await
        .map_err(|e| eyre::eyre!("Failed to get finalized commitment height: {e:?}"))?;
    e2e.batch_prover
        .wait_for_l1_height(commitment_l1_height, Some(E2E_TEST_TIMEOUT))
        .await
        .map_err(|e| eyre::eyre!("Batch prover did not process commitment: {e:?}"))?;
    force_batch_prover(e2e.batch_prover).await?;
    wait_for_batch_proof_submission(
        e2e.batch_prover,
        e2e.rpc,
        commitment_index,
        target_l2_height,
    )
    .await?;

    e2e.rpc
        .mine_blocks_while_synced(DEFAULT_FINALITY_DEPTH, actors, Some(e2e))
        .await?;
    let batch_proof_l1_height = da
        .get_finalized_height(None)
        .await
        .map_err(|e| eyre::eyre!("Failed to get finalized batch-proof height: {e:?}"))?;
    e2e.lc_prover
        .wait_for_l1_height(batch_proof_l1_height, Some(E2E_TEST_TIMEOUT))
        .await
        .map_err(|e| eyre::eyre!("Light-client prover did not process batch proof: {e:?}"))?;
    Ok(())
}

/// For a given txid, get the full tx, block that includes it and height of the block
pub async fn get_tx_information_for_citrea(
    e2e: &CitreaE2EData<'_>,
    txid: Txid,
) -> eyre::Result<(Transaction, Block, u64)> {
    let tx = e2e.rpc.get_raw_transaction(&txid, None).await?;
    let tx_info = e2e.rpc.get_raw_transaction_info(&txid, None).await?;
    let block = e2e.rpc.get_block(&tx_info.blockhash.unwrap()).await?;
    let block_height = e2e.rpc.get_block_info(&block.block_hash()).await?.height as u64;
    Ok((tx, block, block_height))
}

/// After replacement deposits are done, registers them on Citrea in one L2 block. For each
/// `(replacement_move_txid, deposit_id)` pair, `replaceDeposit` updates the move txid of
/// `deposit_id` to `replacement_move_txid`. It then finalizes a batch proof and waits for the
/// LCP to expose the new state.
pub async fn register_replacement_deposits_to_citrea(
    e2e: &CitreaE2EData<'_>,
    replacements: &[(Txid, u32)],
    actors: &TestActors<CitreaClient>,
) -> eyre::Result<()> {
    for (replacement_move_txid, _) in replacements {
        wait_until_lc_contract_updated(
            e2e.sequencer.client.http_client(),
            e2e,
            actors,
            Some(*replacement_move_txid),
        )
        .await?;
    }

    tracing::info!("Setting operator to our address");
    // first set our address as operator
    let set_operator_tx = e2e
        .citrea_client
        .contract
        .setOperator(e2e.citrea_client.wallet_address)
        .send()
        .await?;
    let receipt = confirm_e2e_tx(set_operator_tx, "Bridge setOperator", e2e.sequencer).await?;
    tracing::info!("Set operator tx receipt: {:?}", receipt);

    // Citrea's `pending` nonce ignores its mempool, so the unmined batch numbers its own nonces.
    let first_nonce = e2e.citrea_client.next_nonce().await?;
    let mut pending_replace_txs = Vec::with_capacity(replacements.len());
    for (nonce, &(replacement_move_txid, deposit_id)) in (first_nonce..).zip(replacements) {
        let (replace_tx, block, block_height) =
            get_tx_information_for_citrea(e2e, replacement_move_txid).await?;

        tracing::info!("Replace transaction: {:?}", replace_tx);
        tracing::info!("Replace transaction block: {:?}", block);

        let (replace_tx, tx_proof, sha_script_pubkeys) = get_citrea_deposit_params(
            e2e.rpc,
            replace_tx,
            block,
            block_height as u32,
            replacement_move_txid,
        )
        .await?;

        tracing::info!("Replace transaction block height: {:?}", block_height);
        tracing::info!(
            "Current chain height: {:?}",
            e2e.rpc.get_current_chain_height().await.unwrap()
        );
        tracing::info!("Replace transaction tx proof : {:?}", tx_proof);

        let replace_deposit_tx = e2e
            .citrea_client
            .contract
            .replaceDeposit(
                replace_tx,
                tx_proof,
                U256::from(deposit_id),
                sha_script_pubkeys,
            )
            .from(e2e.citrea_client.wallet_address)
            .nonce(nonce)
            .send()
            .await?;
        pending_replace_txs.push((deposit_id, replace_deposit_tx));
    }

    publish_pending_l2_transactions(e2e.sequencer).await?;

    for (deposit_id, replace_deposit_tx) in pending_replace_txs {
        let receipt = confirm_e2e_tx(
            replace_deposit_tx,
            &format!("replaceDeposit for deposit {deposit_id}"),
            e2e.sequencer,
        )
        .await?;
        tracing::info!("Replace deposit tx receipt: {:?}", receipt);
        eyre::ensure!(
            receipt.status(),
            "replaceDeposit for deposit {deposit_id} reverted"
        );
    }

    finalize_l2_state_for_lcp(e2e, actors).await?;
    Ok(())
}

impl CitreaClient {
    /// Validates the owner and maintainer set atomically by proxy initialization.
    pub async fn validate_clementine_actors_initialized(&self) -> Result<(), BridgeError> {
        let owner = self
            .actors_contract
            .owner()
            .call()
            .await
            .wrap_err("Failed to query ClementineActors owner")?;
        let maintainer = self
            .actors_contract
            .maintainer()
            .call()
            .await
            .wrap_err("Failed to query ClementineActors maintainer")?;
        if owner != self.wallet_address || maintainer != self.wallet_address {
            return Err(eyre::eyre!(
                "ClementineActors initialization mismatch: expected owner and maintainer {}, got owner {owner} and maintainer {maintainer}",
                self.wallet_address
            )
            .into());
        }
        Ok(())
    }

    /// Returns all known operator x-only public keys from ClementineActors.
    pub async fn get_clementine_known_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "ClementineActors known operator",
            self.actors_contract
                .getKnownOperators()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors known operators")?,
        )
    }

    /// Returns all known watchtower x-only public keys from ClementineActors.
    pub async fn get_clementine_known_watchtowers(
        &self,
    ) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "ClementineActors known watchtower",
            self.actors_contract
                .getKnownWatchtowers()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors known watchtowers")?,
        )
    }

    /// Returns active operator x-only public keys from ClementineActors.
    pub async fn get_clementine_active_operators(
        &self,
    ) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "ClementineActors active operator",
            self.actors_contract
                .getActiveOperators()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors active operators")?,
        )
    }

    /// Returns active watchtower x-only public keys from ClementineActors.
    pub async fn get_clementine_active_watchtowers(
        &self,
    ) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "ClementineActors active watchtower",
            self.actors_contract
                .getActiveWatchtowers()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors active watchtowers")?,
        )
    }

    async fn ensure_create2_contract_deployed(
        &self,
        label: &str,
        expected_address: EvmAddress,
        salt: [u8; 32],
        creation_code: Vec<u8>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let provider = self.actors_contract.provider();
        let deployer_address = parse_evm_address(
            "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
            CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
        )?;
        let deployer_code = provider.get_code_at(deployer_address).await?;
        if deployer_code.is_empty() {
            return Err(eyre::eyre!(
                "CREATE2 deployer {deployer_address} has no code; bootstrap the standard deterministic deployment proxy before deploying {label}"
            ));
        }

        let creation_code_hash = keccak256(&creation_code);
        let computed_address = deployer_address.create2(FixedBytes::from(salt), creation_code_hash);
        if computed_address != expected_address {
            return Err(eyre::eyre!(
                "{label} CREATE2 address mismatch: expected {expected_address}, computed {computed_address}"
            ));
        }

        if !provider.get_code_at(expected_address).await?.is_empty() {
            return Ok(());
        }

        let mut deploy_calldata = Vec::with_capacity(32 + creation_code.len());
        deploy_calldata.extend_from_slice(&salt);
        deploy_calldata.extend_from_slice(&creation_code);

        let deploy_tx = TransactionRequest::default()
            .from(self.wallet_address)
            .to(deployer_address)
            .input(TransactionInput::new(Bytes::from(deploy_calldata)));
        let pending_deploy_tx = provider
            .send_transaction(deploy_tx)
            .await
            .wrap_err_with(|| format!("Failed to send {label} CREATE2 deployment transaction"))?;

        let receipt = confirm_e2e_tx(
            pending_deploy_tx,
            &format!("{label} CREATE2 deployment"),
            sequencer,
        )
        .await?;
        if !receipt.status() {
            return Err(eyre::eyre!(
                "{label} CREATE2 deployment transaction reverted"
            ));
        }

        let deployed_code = provider.get_code_at(expected_address).await?;
        if deployed_code.is_empty() {
            return Err(eyre::eyre!(
                "{label} deployment transaction completed but no code exists at {expected_address}"
            ));
        }

        Ok(())
    }

    /// Deploys the pinned ClementineActors implementation and initialized proxy through CREATE2.
    ///
    /// The standard deterministic deployment proxy must already exist at
    /// `CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS`; this helper intentionally
    /// fails if the proxy is absent.
    pub async fn ensure_clementine_actors_deployed_with_create2(
        &self,
        config: &BridgeConfig,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let actors_address = parse_evm_address(
            "E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS",
            E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS,
        )?;
        let deployer_address = parse_evm_address(
            "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
            CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
        )?;

        let implementation_creation_code = clementine_actors_implementation_creation_code()?;
        let implementation_creation_code_hash = keccak256(&implementation_creation_code);
        if implementation_creation_code_hash
            != FixedBytes::from(CLEMENTINE_ACTORS_IMPLEMENTATION_CREATION_CODE_HASH)
        {
            return Err(eyre::eyre!(
                "pinned ClementineActors implementation bytecode hash mismatch: expected {}, got {}",
                FixedBytes::<32>::from(CLEMENTINE_ACTORS_IMPLEMENTATION_CREATION_CODE_HASH),
                implementation_creation_code_hash
            ));
        }

        let implementation_address = deployer_address.create2(
            FixedBytes::from(CLEMENTINE_ACTORS_IMPLEMENTATION_CREATE2_SALT),
            implementation_creation_code_hash,
        );
        self.ensure_create2_contract_deployed(
            "ClementineActors implementation",
            implementation_address,
            CLEMENTINE_ACTORS_IMPLEMENTATION_CREATE2_SALT,
            implementation_creation_code,
            sequencer,
        )
        .await?;

        let proxy_base_creation_code = transparent_upgradeable_proxy_creation_code()?;
        let proxy_base_creation_code_hash = keccak256(&proxy_base_creation_code);
        if proxy_base_creation_code_hash
            != FixedBytes::from(CLEMENTINE_ACTORS_PROXY_CREATION_CODE_HASH)
        {
            return Err(eyre::eyre!(
                "pinned TransparentUpgradeableProxy bytecode hash mismatch: expected {}, got {}",
                FixedBytes::<32>::from(CLEMENTINE_ACTORS_PROXY_CREATION_CODE_HASH),
                proxy_base_creation_code_hash
            ));
        }

        let proxy_admin = parse_evm_address(
            "CLEMENTINE_ACTORS_PROXY_ADMIN_ADDRESS",
            CLEMENTINE_ACTORS_PROXY_ADMIN_ADDRESS,
        )?;
        let proxy_creation_code = clementine_actors_proxy_creation_code(
            implementation_address,
            proxy_admin,
            clementine_actors_initialize_calldata(self.wallet_address, self.wallet_address, config),
        )?;
        self.ensure_create2_contract_deployed(
            "ClementineActors proxy",
            actors_address,
            CLEMENTINE_ACTORS_PROXY_CREATE2_SALT,
            proxy_creation_code,
            sequencer,
        )
        .await
    }

    /// Upgrades the Citrea Bridge proxy to the pinned Bridge artifact unless it already uses it.
    ///
    /// Bridge semantics can change without an ABI change, so this compares the proxy
    /// implementation address instead of probing functions.
    pub async fn ensure_bridge_implementation_upgraded_for_e2e(
        &self,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let bridge_proxy = parse_evm_address("BRIDGE_CONTRACT_ADDRESS", BRIDGE_CONTRACT_ADDRESS)?;
        let proxy_admin_address =
            parse_evm_address("CITREA_PROXY_ADMIN_ADDRESS", CITREA_PROXY_ADMIN_ADDRESS)?;
        let deployer_address = parse_evm_address(
            "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
            CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
        )?;

        let bridge_creation_code = bridge_implementation_creation_code()?;
        let bridge_creation_code_hash = keccak256(&bridge_creation_code);
        let bridge_implementation_address = deployer_address.create2(
            FixedBytes::from(bridge_implementation_create2_salt()),
            bridge_creation_code_hash,
        );
        let proxy_admin =
            PROXY_ADMIN_CONTRACT::new(proxy_admin_address, self.contract.provider().clone());
        let current_implementation = proxy_admin
            .getProxyImplementation(bridge_proxy)
            .call()
            .await
            .wrap_err("Failed to query Citrea Bridge implementation")?;
        if current_implementation == bridge_implementation_address {
            return Ok(());
        }

        self.ensure_create2_contract_deployed(
            "Bridge implementation",
            bridge_implementation_address,
            bridge_implementation_create2_salt(),
            bridge_creation_code,
            sequencer,
        )
        .await?;

        let proxy_admin_owner = proxy_admin
            .owner()
            .call()
            .await
            .wrap_err("Failed to query Citrea ProxyAdmin owner")?;
        if proxy_admin_owner != self.wallet_address {
            return Err(eyre::eyre!(
                "Citrea ProxyAdmin owner is {proxy_admin_owner}, but e2e wallet is {}",
                self.wallet_address
            ));
        }

        let upgrade_tx = proxy_admin
            .upgrade(bridge_proxy, bridge_implementation_address)
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send Bridge implementation upgrade transaction")?;
        Self::confirm_e2e_contract_tx(upgrade_tx, "Bridge implementation upgrade", sequencer)
            .await?;

        let upgraded_implementation = proxy_admin
            .getProxyImplementation(bridge_proxy)
            .call()
            .await
            .wrap_err("Failed to query Citrea Bridge implementation after upgrade")?;
        if upgraded_implementation != bridge_implementation_address {
            return Err(eyre::eyre!(
                "Bridge implementation is {upgraded_implementation} after upgrade, expected {bridge_implementation_address}"
            ));
        }

        Ok(())
    }

    /// Lowers the Bridge deposit amount to `new_deposit_amount` with the `BridgeMigration` flow:
    /// pause the Bridge, upgrade it to `BridgeMigration`, pad the withdrawals of live deposits,
    /// split each live deposit into synthetic deposits, set the new amount, then upgrade back to
    /// the pinned Bridge and unpause.
    ///
    /// Returns the split deposits in Bridge deposit order.
    pub async fn migrate_bridge_deposit_amount_for_e2e(
        &self,
        new_deposit_amount: bitcoin::Amount,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<Vec<SplitBridgeDeposit>> {
        let bridge_proxy = parse_evm_address("BRIDGE_CONTRACT_ADDRESS", BRIDGE_CONTRACT_ADDRESS)?;
        let proxy_admin_address =
            parse_evm_address("CITREA_PROXY_ADMIN_ADDRESS", CITREA_PROXY_ADMIN_ADDRESS)?;
        let deployer_address = parse_evm_address(
            "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
            CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
        )?;
        let provider = self.contract.provider().clone();
        let proxy_admin = PROXY_ADMIN_CONTRACT::new(proxy_admin_address, provider.clone());
        let migration = BRIDGE_MIGRATION_CONTRACT::new(bridge_proxy, provider.clone());

        let pause_tx = self
            .contract
            .pause()
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send Bridge pause transaction")?;
        Self::confirm_e2e_contract_tx(pause_tx, "Bridge pause", sequencer).await?;

        let migration_creation_code = bridge_migration_creation_code()?;
        let migration_implementation = deployer_address.create2(
            FixedBytes::from(bridge_migration_create2_salt()),
            keccak256(&migration_creation_code),
        );
        self.ensure_create2_contract_deployed(
            "BridgeMigration implementation",
            migration_implementation,
            bridge_migration_create2_salt(),
            migration_creation_code,
            sequencer,
        )
        .await?;
        let upgrade_tx = proxy_admin
            .upgrade(bridge_proxy, migration_implementation)
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send BridgeMigration upgrade transaction")?;
        Self::confirm_e2e_contract_tx(upgrade_tx, "BridgeMigration upgrade", sequencer).await?;

        let new_deposit_amount_wei =
            U256::from(new_deposit_amount.to_sat()) * U256::from(SATS_TO_WEI_MULTIPLIER);
        let start_tx = migration
            .startMigration(new_deposit_amount_wei)
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send startMigration transaction")?;
        Self::confirm_e2e_contract_tx(start_tx, "startMigration", sequencer).await?;

        let state = BRIDGE_MIGRATION_STATE_CONTRACT::new(
            migration
                .migration()
                .call()
                .await
                .wrap_err("Failed to query BridgeMigrationState address")?,
            provider,
        );
        let withdrawal_count = u32::try_from(state.withdrawalCount().call().await?)
            .wrap_err("Migration withdrawal count does not fit u32")?;
        let deposit_count = u32::try_from(state.depositCount().call().await?)
            .wrap_err("Migration deposit count does not fit u32")?;
        let split_count = u32::try_from(state.splitCount().call().await?)
            .wrap_err("Migration split count does not fit u32")?;
        let live_deposit_count = U256::from(deposit_count - withdrawal_count);

        if deposit_count > withdrawal_count {
            let pad_tx = migration
                .padWithdrawalUTXOs(live_deposit_count)
                .from(self.wallet_address)
                .send()
                .await
                .wrap_err("Failed to send padWithdrawalUTXOs transaction")?;
            Self::confirm_e2e_contract_tx(pad_tx, "padWithdrawalUTXOs", sequencer).await?;
            let split_tx = migration
                .splitDeposits(live_deposit_count)
                .from(self.wallet_address)
                .send()
                .await
                .wrap_err("Failed to send splitDeposits transaction")?;
            Self::confirm_e2e_contract_tx(split_tx, "splitDeposits", sequencer).await?;
        }

        let set_amount_tx = migration
            .setDepositAmount()
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send setDepositAmount transaction")?;
        Self::confirm_e2e_contract_tx(set_amount_tx, "setDepositAmount", sequencer).await?;
        migration
            .validateMigration()
            .call()
            .await
            .wrap_err("BridgeMigration validation failed")?;

        self.ensure_bridge_implementation_upgraded_for_e2e(sequencer)
            .await?;
        let unpause_tx = self
            .contract
            .unpause()
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send Bridge unpause transaction")?;
        Self::confirm_e2e_contract_tx(unpause_tx, "Bridge unpause", sequencer).await?;

        let mut split_deposits = Vec::new();
        for (offset, source_index) in (withdrawal_count..deposit_count).enumerate() {
            let source_txid = self
                .contract
                .depositTxIds(U256::from(source_index))
                .call()
                .await?;
            let mut parts = Vec::with_capacity(split_count as usize);
            for part in 0..split_count {
                let index = deposit_count + offset as u32 * split_count + part;
                let txid = self.contract.depositTxIds(U256::from(index)).call().await?;
                let expected_txid = bitcoin::hashes::sha256::Hash::hash(
                    &[
                        BRIDGE_MIGRATION_SPLIT_TXID_PREFIX,
                        source_txid.as_slice(),
                        &part.to_be_bytes(),
                    ]
                    .concat(),
                );
                eyre::ensure!(
                    txid.0 == expected_txid.to_byte_array(),
                    "synthetic deposit {index} has txid {txid}, expected {expected_txid}"
                );
                parts.push((index, Txid::from_byte_array(txid.0)));
            }
            split_deposits.push(SplitBridgeDeposit {
                source_move_txid: Txid::from_byte_array(source_txid.0),
                parts,
            });
        }

        Ok(split_deposits)
    }

    async fn confirm_e2e_contract_tx<N: Network>(
        pending: PendingTransactionBuilder<N>,
        label: &str,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let receipt = confirm_e2e_tx(pending, label, sequencer).await?;
        if !receipt.status() {
            return Err(eyre::eyre!("{label} transaction reverted"));
        }
        Ok(())
    }

    /// Adds missing candidate operators and watchtowers, committing each Citrea e2e transaction.
    pub async fn sync_clementine_actor_candidates_with_e2e_commit(
        &self,
        operators: Vec<(XOnlyPublicKey, OutPoint)>,
        watchtower_keys: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let known_operators = self.get_clementine_known_operators().await?;
        let missing_operators = operators
            .into_iter()
            .filter(|(key, _)| !known_operators.contains(key))
            .collect();
        self.add_clementine_candidate_operators_with_e2e_commit(missing_operators, sequencer)
            .await?;

        let known_watchtowers = self.get_clementine_known_watchtowers().await?;
        let missing_watchtowers = missing_xonly_keys(&watchtower_keys, &known_watchtowers);
        self.add_clementine_candidate_watchtowers_with_e2e_commit(missing_watchtowers, sequencer)
            .await
    }

    /// Adds candidate operators and forces a Citrea e2e block before waiting for the receipt.
    pub async fn add_clementine_candidate_operators_with_e2e_commit(
        &self,
        operators: Vec<(XOnlyPublicKey, OutPoint)>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if operators.is_empty() {
            return Ok(());
        }

        let operator_keys = operators.iter().map(|(key, _)| *key).collect::<Vec<_>>();
        let collateral_outpoints = operators
            .into_iter()
            .map(|(_, outpoint)| operator_collateral_outpoint_bytes(outpoint))
            .collect::<Result<Vec<_>, _>>()?;
        let pending = self
            .actors_contract
            .addCandidateOperators(
                xonly_keys_to_contract_keys(operator_keys),
                collateral_outpoints,
            )
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors addCandidateOperators transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors addCandidateOperators", sequencer)
            .await
    }

    /// Adds candidate watchtowers and forces a Citrea e2e block before waiting for the receipt.
    pub async fn add_clementine_candidate_watchtowers_with_e2e_commit(
        &self,
        watchtower_keys: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if watchtower_keys.is_empty() {
            return Ok(());
        }

        let pending = self
            .actors_contract
            .addCandidateWatchtowers(xonly_keys_to_contract_keys(watchtower_keys))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors addCandidateWatchtowers transaction")?;

        Self::confirm_e2e_contract_tx(
            pending,
            "ClementineActors addCandidateWatchtowers",
            sequencer,
        )
        .await
    }

    /// Reconciles active operators/watchtowers and commits every Citrea e2e state transaction.
    ///
    /// Every active-set change pauses signing in the contract, so this always ends by unpausing.
    pub async fn sync_clementine_active_actors_with_e2e_commit(
        &self,
        desired_operators: Vec<XOnlyPublicKey>,
        desired_watchtowers: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if desired_operators.is_empty() || desired_watchtowers.is_empty() {
            return Err(eyre::eyre!(
                "cannot sync ClementineActors active set with empty operators or watchtowers"
            ));
        }

        let active_operators = self.get_clementine_active_operators().await?;
        for key in extra_xonly_keys(&active_operators, &desired_operators) {
            self.disable_clementine_operator_with_e2e_commit(key, sequencer)
                .await?;
        }

        let active_watchtowers = self.get_clementine_active_watchtowers().await?;
        for key in extra_xonly_keys(&active_watchtowers, &desired_watchtowers) {
            self.disable_clementine_watchtower_with_e2e_commit(key, sequencer)
                .await?;
        }

        for key in desired_operators.iter().copied() {
            if self
                .actors_contract
                .isDisabledOperator(xonly_to_contract_key(key))
                .call()
                .await
                .wrap_err("Failed to query ClementineActors disabled operator state")?
            {
                self.reinstate_clementine_operator_with_e2e_commit(key, sequencer)
                    .await?;
            }
        }
        for key in desired_watchtowers.iter().copied() {
            if self
                .actors_contract
                .isDisabledWatchtower(xonly_to_contract_key(key))
                .call()
                .await
                .wrap_err("Failed to query ClementineActors disabled watchtower state")?
            {
                self.reinstate_clementine_watchtower_with_e2e_commit(key, sequencer)
                    .await?;
            }
        }

        let active_operators = self.get_clementine_active_operators().await?;
        let active_watchtowers = self.get_clementine_active_watchtowers().await?;
        if active_operators.is_empty() && active_watchtowers.is_empty() {
            self.set_clementine_active_actors_with_e2e_commit(
                desired_operators,
                desired_watchtowers,
                sequencer,
            )
            .await?;
            return self
                .set_clementine_signing_pause_with_e2e_commit(false, sequencer)
                .await;
        }

        let missing_operators = missing_xonly_keys(&desired_operators, &active_operators);
        let missing_watchtowers = missing_xonly_keys(&desired_watchtowers, &active_watchtowers);
        if active_watchtowers.is_empty() {
            if !missing_watchtowers.is_empty() {
                self.add_clementine_active_watchtowers_with_e2e_commit(
                    missing_watchtowers,
                    sequencer,
                )
                .await?;
            }
            if !missing_operators.is_empty() {
                self.add_clementine_active_operators_with_e2e_commit(missing_operators, sequencer)
                    .await?;
            }
            return self
                .set_clementine_signing_pause_with_e2e_commit(false, sequencer)
                .await;
        }

        if !missing_operators.is_empty() {
            self.add_clementine_active_operators_with_e2e_commit(missing_operators, sequencer)
                .await?;
        }
        if !missing_watchtowers.is_empty() {
            self.add_clementine_active_watchtowers_with_e2e_commit(missing_watchtowers, sequencer)
                .await?;
        }

        self.set_clementine_signing_pause_with_e2e_commit(false, sequencer)
            .await
    }

    /// Sets the initial active actor set and commits the Citrea e2e transaction.
    pub async fn set_clementine_active_actors_with_e2e_commit(
        &self,
        operator_keys: Vec<XOnlyPublicKey>,
        watchtower_keys: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let pending = self
            .actors_contract
            .setActiveActors(
                xonly_keys_to_contract_keys(operator_keys),
                xonly_keys_to_contract_keys(watchtower_keys),
            )
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors setActiveActors transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors setActiveActors", sequencer).await
    }

    /// Adds active operators and forces a Citrea e2e block before waiting for the receipt.
    pub async fn add_clementine_active_operators_with_e2e_commit(
        &self,
        operator_keys: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if operator_keys.is_empty() {
            return Ok(());
        }

        let pending = self
            .actors_contract
            .addActiveOperators(xonly_keys_to_contract_keys(operator_keys))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors addActiveOperators transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors addActiveOperators", sequencer)
            .await
    }

    /// Adds active watchtowers and forces a Citrea e2e block before waiting for the receipt.
    pub async fn add_clementine_active_watchtowers_with_e2e_commit(
        &self,
        watchtower_keys: Vec<XOnlyPublicKey>,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if watchtower_keys.is_empty() {
            return Ok(());
        }

        let pending = self
            .actors_contract
            .addActiveWatchtowers(xonly_keys_to_contract_keys(watchtower_keys))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors addActiveWatchtowers transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors addActiveWatchtowers", sequencer)
            .await
    }

    /// Disables an active operator and commits the Citrea e2e transaction.
    pub async fn disable_clementine_operator_with_e2e_commit(
        &self,
        operator_key: XOnlyPublicKey,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let pending = self
            .actors_contract
            .disableOperator(xonly_to_contract_key(operator_key))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors disableOperator transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors disableOperator", sequencer).await
    }

    /// Disables an active watchtower and commits the Citrea e2e transaction.
    pub async fn disable_clementine_watchtower_with_e2e_commit(
        &self,
        watchtower_key: XOnlyPublicKey,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let pending = self
            .actors_contract
            .disableWatchtower(xonly_to_contract_key(watchtower_key))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors disableWatchtower transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors disableWatchtower", sequencer)
            .await
    }

    async fn reinstate_clementine_operator_with_e2e_commit(
        &self,
        operator_key: XOnlyPublicKey,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let pending = self
            .actors_contract
            .reinstateOperator(xonly_to_contract_key(operator_key))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors reinstateOperator transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors reinstateOperator", sequencer)
            .await
    }

    async fn reinstate_clementine_watchtower_with_e2e_commit(
        &self,
        watchtower_key: XOnlyPublicKey,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        let pending = self
            .actors_contract
            .reinstateWatchtower(xonly_to_contract_key(watchtower_key))
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to send ClementineActors reinstateWatchtower transaction")?;

        Self::confirm_e2e_contract_tx(pending, "ClementineActors reinstateWatchtower", sequencer)
            .await
    }

    /// Pauses or unpauses ClementineActors signing and commits the transaction.
    pub async fn set_clementine_signing_pause_with_e2e_commit(
        &self,
        signing_paused: bool,
        sequencer: &Node<SequencerConfig>,
    ) -> eyre::Result<()> {
        if signing_paused {
            let pending = self
                .actors_contract
                .pauseSigning()
                .from(self.wallet_address)
                .send()
                .await
                .wrap_err("Failed to send ClementineActors pauseSigning transaction")?;
            Self::confirm_e2e_contract_tx(pending, "ClementineActors pauseSigning", sequencer).await
        } else {
            let pending = self
                .actors_contract
                .unpauseSigning()
                .from(self.wallet_address)
                .send()
                .await
                .wrap_err("Failed to send ClementineActors unpauseSigning transaction")?;
            Self::confirm_e2e_contract_tx(pending, "ClementineActors unpauseSigning", sequencer)
                .await
        }
    }

    /// Updates the Bridge signer set and signer-controlled deposit scripts.
    ///
    /// It updates both deposit and replacement scripts on Citrea side.
    /// To do this it creates a dummy deposit and replacement deposit.
    /// For the deposit script, it cuts the EVM address (only dynamic part) from the script and
    /// sends the prefix and suffix of the remaining script to citrea.
    /// For the replacement script, it cuts the old move txid from the script (again the only dynamic part) instead.
    pub async fn update_bridge_scripts_for_signers(
        &self,
        mut signer_xonly_pks: Vec<XOnlyPublicKey>,
        paramset: &'static crate::config::protocol::ProtocolParamset,
        sequencer: &citrea_e2e::node::Node<citrea_e2e::config::SequencerConfig>,
    ) -> eyre::Result<()> {
        signer_xonly_pks.sort_unstable();
        let signer_bytes = bridge_signer_fixed_bytes(&signer_xonly_pks);
        let signers_tx = self
            .contract
            .setSigners(signer_bytes)
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to update Bridge signers")?;

        Self::confirm_e2e_contract_tx(signers_tx, "Bridge setSigners", sequencer).await?;

        let (deposit_prefix, deposit_suffix) =
            bridge_deposit_script_parts(signer_xonly_pks.clone(), paramset)?;

        // Make the transaction more explicit
        let dep_script_tx = self
            .contract
            .setDepositScript(deposit_prefix.into(), deposit_suffix.into())
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to update Bridge deposit script")?;

        Self::confirm_e2e_contract_tx(dep_script_tx, "Bridge setDepositScript", sequencer).await?;

        let (replacement_prefix, replacement_suffix) =
            bridge_replacement_script_parts(signer_xonly_pks)?;

        let rep_deposit_tx = self
            .contract
            .setReplaceScript(replacement_prefix.into(), replacement_suffix.into())
            .from(self.wallet_address)
            .send()
            .await
            .wrap_err("Failed to update Bridge replacement script")?;

        Self::confirm_e2e_contract_tx(rep_deposit_tx, "Bridge setReplaceScript", sequencer).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_clementine_actors_proxy_create2_address_matches_bytecode() {
        let deployer = parse_evm_address(
            "CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS",
            CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS,
        )
        .unwrap();

        let implementation_creation_code =
            clementine_actors_implementation_creation_code().unwrap();
        let implementation_creation_code_hash = keccak256(&implementation_creation_code);
        assert_eq!(
            implementation_creation_code_hash,
            FixedBytes::from(CLEMENTINE_ACTORS_IMPLEMENTATION_CREATION_CODE_HASH)
        );
        let implementation_address = deployer.create2(
            FixedBytes::from(CLEMENTINE_ACTORS_IMPLEMENTATION_CREATE2_SALT),
            implementation_creation_code_hash,
        );

        let proxy_base_creation_code = transparent_upgradeable_proxy_creation_code().unwrap();
        assert_eq!(
            keccak256(&proxy_base_creation_code),
            FixedBytes::from(CLEMENTINE_ACTORS_PROXY_CREATION_CODE_HASH)
        );

        let owner = parse_evm_address("ClementineActors e2e owner", EVM_ADDRESSES[0]).unwrap();
        let proxy_admin = parse_evm_address(
            "CLEMENTINE_ACTORS_PROXY_ADMIN_ADDRESS",
            CLEMENTINE_ACTORS_PROXY_ADMIN_ADDRESS,
        )
        .unwrap();
        let proxy_creation_code = clementine_actors_proxy_creation_code(
            implementation_address,
            proxy_admin,
            clementine_actors_initialize_calldata(
                owner,
                owner,
                &BridgeConfig::default_regtest_config(),
            ),
        )
        .unwrap();
        let expected = parse_evm_address(
            "E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS",
            E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS,
        )
        .unwrap();

        assert_eq!(
            deployer.create2(
                FixedBytes::from(CLEMENTINE_ACTORS_PROXY_CREATE2_SALT),
                keccak256(&proxy_creation_code)
            ),
            expected
        );
    }
}
