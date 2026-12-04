//! This module defines a command line interface for the RPC client.

use std::net::SocketAddr;
use std::str::FromStr;

use bitcoin::{
    address::NetworkUnchecked, secp256k1::SecretKey, Address as BitcoinAddress, Amount, Network,
    ScriptBuf, Txid, XOnlyPublicKey,
};
use clap::{Args, Parser, Subcommand};
use clementine_core::{
    config::GrpcLimits,
    config::SecurityCouncil,
    node::compatibility::CompatibilityParams,
    proto::{
        self, deposit::DepositData, entity_addresses_with_id::AddressesResult,
        entity_data_with_id::DataResult, AggregatorWithdrawalInput, BaseDeposit, Deposit, Empty,
        EntityStatus, EntityType, Outpoint, Outpoints, ReplacementDeposit, XOnlyPublicKeyRpc,
    },
    rpc::{self, TrustedServer},
};
use clementine_primitives::{EVMAddress, SECP};
use eyre::{bail, Context, OptionExt, Result};
use tokio::net::TcpListener;
use tonic::transport::Channel;
use tonic::Request;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// A Clementine node. The CLI authenticates as `SECRET_KEY`, which is the node's own key where the
/// node runs, or else a key that the node lists in its `ALLOWLIST_KEYS`.
#[derive(Args)]
struct NodeArgs {
    /// The URL of the node's gRPC server. Defaults to `https://127.0.0.1:$PORT`
    #[arg(short, long)]
    node_url: Option<String>,
    /// The x-only public key the node must prove, which is its `SECRET_KEY`'s. Defaults to the
    /// x-only key of the CLI's `SECRET_KEY`
    #[arg(long)]
    node_xonly_pk: Option<XOnlyPublicKey>,
    /// Accept any node, such as to learn a node's x-only key with `get-xonly-pk`. Anyone on the
    /// network path can then pose as the node
    #[arg(long, conflicts_with = "node_xonly_pk")]
    any_node: bool,
}

impl NodeArgs {
    /// The node's URL, by default the node on this host at `PORT`.
    fn url(&self) -> Result<String> {
        match &self.node_url {
            Some(url) => Ok(url.clone()),
            None => Ok(format!(
                "https://127.0.0.1:{}",
                parse_env_var::<u16>("PORT").wrap_err("Set --node-url or PORT")?
            )),
        }
    }
}

#[derive(Args)]
struct WithdrawalArgs {
    #[arg(long)]
    withdrawal_id: u32,
    #[arg(long)]
    input_signature: String,
    #[arg(long)]
    input_outpoint_txid: Txid,
    #[arg(long)]
    input_outpoint_vout: u32,
    #[arg(long, value_parser = parse_script_buf)]
    output_script_pubkey: ScriptBuf,
    #[arg(long)]
    output_amount: u64,
}

#[derive(Subcommand)]
enum Commands {
    /// Operator service commands
    Operator {
        #[command(flatten)]
        node: NodeArgs,
        #[command(subcommand)]
        command: OperatorCommands,
    },
    /// Common commands that every node serves
    Node {
        #[command(flatten)]
        node: NodeArgs,
        #[command(subcommand)]
        command: NodeCommands,
    },
    /// Aggregator service commands
    Aggregator {
        #[command(flatten)]
        node: NodeArgs,
        #[command(subcommand)]
        command: AggregatorCommands,
    },
    #[command(flatten)]
    DepositAddress(DepositAddressCommands),
    /// Forward plaintext gRPC from a local address to the node, for clients that cannot
    /// authenticate by key. Anyone who can reach the address acts as `SECRET_KEY`
    Proxy {
        #[command(flatten)]
        node: NodeArgs,
        /// The address to listen on
        #[arg(long, default_value = "127.0.0.1:17100")]
        listen: SocketAddr,
    },
}

#[derive(Subcommand)]
enum OperatorCommands {
    /// Withdraw funds
    Withdraw {
        #[command(flatten)]
        withdrawal: WithdrawalArgs,
    },
    /// Transfer outpoints from operator's address to the BTC wallet
    InternalTransferToBtcWallet {
        #[arg(long, num_args = 1.., value_delimiter = ',')]
        outpoints: Vec<bitcoin::OutPoint>,
    },
    /// Request the operator to end its current protocol round
    InternalEndRound,
    // Add other operator commands as needed
}

#[derive(Subcommand)]
enum NodeCommands {
    /// Get the node's x-only public key
    GetXonlyPk,
    /// Get compatibility parameters
    GetCompatibilityParams,
    /// Get the node's status
    GetCurrentStatus,
    /// Get the node's public addresses
    GetAddresses,
    /// Get vergen build information
    Vergen,
}

#[derive(Subcommand)]
enum AggregatorCommands {
    /// Setup the system
    Setup,
    /// Process new deposit
    NewDeposit {
        #[arg(long)]
        deposit_outpoint_txid: Txid,
        #[arg(long)]
        deposit_outpoint_vout: u32,
        #[arg(long, value_parser = parse_evm_address)]
        evm_address: EVMAddress,
        #[arg(long)]
        recovery_taproot_address: BitcoinAddress<NetworkUnchecked>,
    },
    /// Show asynchronous signing progress for an accepted deposit
    TrackDeposit {
        #[arg(long)]
        deposit_outpoint_txid: Txid,
        #[arg(long)]
        deposit_outpoint_vout: u32,
    },
    /// Sign a replacement deposit
    NewReplacementDeposit {
        #[arg(long)]
        deposit_outpoint_txid: Txid,
        #[arg(long)]
        deposit_outpoint_vout: u32,
        #[arg(long)]
        old_move_txid: Txid,
    },
    /// Process a new withdrawal
    NewWithdrawal {
        #[command(flatten)]
        withdrawal: WithdrawalArgs,
        #[arg(long)]
        verification_signature: Option<String>,
        #[arg(long)]
        operator_xonly_pks: Option<Vec<XOnlyPublicKey>>,
    },
    NewOptimisticWithdrawal {
        #[command(flatten)]
        withdrawal: WithdrawalArgs,
        #[arg(long)]
        verification_signature: Option<String>,
    },
    /// Get the status of all entities (operators, signers, and watchtowers)
    GetEntityStatuses {
        /// Print full task error messages instead of only occurrence counts and timestamps
        #[arg(long)]
        show_errors: bool,
    },
    /// Get the public addresses of all entities and the aggregator
    GetEntityAddresses,
    /// Internal command to get the emergency stop encryption public key
    InternalGetEmergencyStopTx {
        #[arg(long, num_args = 1.., value_delimiter = ',')]
        /// A comma-separated list of move txids
        move_txids: Vec<Txid>,
    },
    /// Get compatibility parameters for all entities
    GetCompatibilityParamsFromAll,
}

#[derive(Subcommand)]
enum DepositAddressCommands {
    /// Get deposit address
    GetDepositAddress {
        #[arg(long, num_args = 1.., value_delimiter = ',')]
        signer_xonly_pks: Vec<XOnlyPublicKey>,
        #[arg(long, value_parser = parse_evm_address)]
        evm_address: EVMAddress,
        #[arg(long)]
        recovery_taproot_address: BitcoinAddress<NetworkUnchecked>,
        #[arg(long, default_value = "bitcoin")]
        network: Network,
        #[arg(long, default_value_t = 200)]
        user_takes_after: u16,
    },
    GetReplacementDepositAddress {
        #[arg(long, num_args = 1.., value_delimiter = ',')]
        signer_xonly_pks: Vec<XOnlyPublicKey>,
        #[arg(long)]
        move_txid: Txid,
        #[arg(long, default_value = "bitcoin")]
        network: Network,
        #[arg(long)]
        security_council: SecurityCouncil,
    },
}

fn parse_env_var<T: FromStr>(name: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    std::env::var(name)
        .wrap_err_with(|| format!("{name} environment variable not set"))?
        .parse()
        .map_err(|e| eyre::eyre!("Failed to parse {name}: {e}"))
}

/// Returns a client for the node at `node.url()` that authenticates as `SECRET_KEY` and accepts
/// only a node that proves `node.node_xonly_pk`, by default the x-only key of `SECRET_KEY`, or any
/// node with `node.any_node`.
fn connect<C>(node: NodeArgs, client: impl FnOnce(Channel, &GrpcLimits) -> C) -> Result<C> {
    let secret_key: SecretKey = parse_env_var("SECRET_KEY")?;
    let trusted = if node.any_node {
        TrustedServer::Any
    } else {
        TrustedServer::Key(
            node.node_xonly_pk
                .unwrap_or_else(|| secret_key.x_only_public_key(&SECP).0),
        )
    };
    Ok(clementine_core::rpc::get_client(
        &node.url()?,
        client,
        &secret_key,
        &GrpcLimits::default(),
        trusted,
    )?)
}

/// Serves plaintext gRPC on `listen` and forwards it to the node (see [`rpc::proxy`]).
async fn handle_proxy(node: NodeArgs, listen: SocketAddr) -> Result<()> {
    let node_url = node.url()?;
    let upstream = connect(node, |channel, _| channel)?;
    let listener = TcpListener::bind(listen)
        .await
        .wrap_err_with(|| format!("Failed to listen on {listen}"))?;
    println!("Forwarding gRPC from {listen} to {node_url}");
    rpc::proxy::serve(listener, upstream).await;
    Ok(())
}

fn parse_script_buf(script: &str) -> std::result::Result<ScriptBuf, String> {
    ScriptBuf::from_hex(script).map_err(|error| error.to_string())
}

fn parse_evm_address(address: &str) -> std::result::Result<EVMAddress, String> {
    alloy::primitives::Address::from_str(address)
        .map(|address| EVMAddress(address.into_array()))
        .map_err(|error| error.to_string())
}

fn withdrawal_params_from_args(
    withdrawal: WithdrawalArgs,
) -> Result<clementine_core::proto::WithdrawParams> {
    Ok(clementine_core::proto::WithdrawParams {
        withdrawal_id: withdrawal.withdrawal_id,
        input_signature: hex::decode(withdrawal.input_signature)
            .wrap_err("Failed to decode input signature")?,
        input_outpoint: Some(Outpoint {
            txid: Some(withdrawal.input_outpoint_txid.into()),
            vout: withdrawal.input_outpoint_vout,
        }),
        output_script_pubkey: withdrawal.output_script_pubkey.into_bytes(),
        output_amount: withdrawal.output_amount,
    })
}

async fn handle_operator_call(node: NodeArgs, command: OperatorCommands) -> Result<()> {
    let mut operator = connect(node, clementine_core::rpc::operator_client)
        .wrap_err("Failed to connect to operator")?;

    match command {
        OperatorCommands::Withdraw { withdrawal } => {
            println!("Processing withdrawal with id {}", withdrawal.withdrawal_id);

            let params = withdrawal_params_from_args(withdrawal)?;
            operator
                .internal_withdraw(Request::new(params))
                .await
                .wrap_err("Failed to make internal_withdraw request to operator")?;
        }
        OperatorCommands::InternalEndRound => {
            operator
                .internal_end_round(Request::new(Empty {}))
                .await
                .wrap_err("Failed to make internal_end_round request to operator")?;
        }
        OperatorCommands::InternalTransferToBtcWallet { outpoints } => {
            if outpoints.is_empty() {
                bail!("At least one outpoint is required");
            }

            let parsed_outpoints = outpoints
                .into_iter()
                .map(proto::Outpoint::from)
                .collect::<Vec<_>>();

            println!(
                "Transferring {} outpoint(s) to BTC wallet",
                parsed_outpoints.len()
            );
            let response = operator
                .internal_transfer_to_btc_wallet(Request::new(Outpoints {
                    outpoints: parsed_outpoints,
                }))
                .await
                .wrap_err("Failed to make internal_transfer_to_btc_wallet request to operator")?;

            let raw_tx = response.into_inner().raw_tx;
            let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw_tx)
                .wrap_err("Failed to deserialize transaction")?;
            let txid = tx.compute_txid();
            println!("Transaction created: {txid}");
            println!("Raw transaction: {}", hex::encode(raw_tx));
        }
    }
    Ok(())
}

async fn handle_node_call(node: NodeArgs, command: NodeCommands) -> Result<()> {
    println!("Connecting to node at {}", node.url()?);
    let mut node =
        connect(node, clementine_core::rpc::entity_client).wrap_err("Failed to connect to node")?;

    match command {
        NodeCommands::GetXonlyPk => {
            let xonly_pk: XOnlyPublicKey = node
                .get_xonly_pk(Empty {})
                .await
                .wrap_err("Failed to get x-only public key")?
                .into_inner()
                .try_into()?;
            println!("x-only public key: {xonly_pk}");
        }
        NodeCommands::GetCompatibilityParams => {
            let params = node
                .get_compatibility_params(Empty {})
                .await
                .wrap_err("Failed to make get_compatibility_params request")?
                .into_inner();
            let params = CompatibilityParams::try_from(params)
                .wrap_err("Failed to convert compatibility params")?;
            println!("Compatibility params:\n{params}");
        }
        NodeCommands::GetCurrentStatus => {
            let status = node
                .get_current_status(Empty {})
                .await
                .wrap_err("Failed to make get_current_status request")?
                .into_inner();
            println!("Entity status:\n{status:#?}");
        }
        NodeCommands::GetAddresses => {
            let addresses = node
                .get_addresses(Empty {})
                .await
                .wrap_err("Failed to make get_addresses request")?
                .into_inner();
            println!("{addresses}");
        }
        NodeCommands::Vergen => {
            let response = node
                .vergen(Empty {})
                .await
                .wrap_err("Failed to make vergen request")?;
            println!("Vergen response:\n{}", response.into_inner().response);
        }
    }
    Ok(())
}

fn format_rpc_xonly_key(key: Option<&XOnlyPublicKeyRpc>) -> Result<String> {
    match key {
        Some(key) => Ok(XOnlyPublicKey::try_from(key.clone())?.to_string()),
        None => Ok("<missing>".to_string()),
    }
}

fn print_error_lines(indent: &str, error: &str) {
    for line in error
        .lines()
        .flat_map(|line| line.split("; "))
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        println!("{indent}- {line}");
    }
}

/// Prints the deposit address that `command` describes.
fn print_deposit_address(command: DepositAddressCommands) -> Result<()> {
    match command {
        DepositAddressCommands::GetDepositAddress {
            signer_xonly_pks,
            evm_address,
            recovery_taproot_address,
            network,
            user_takes_after,
        } => {
            recovery_taproot_address
                .clone()
                .require_network(network)
                .wrap_err("--recovery-taproot-address does not match --network")?;

            let deposit_address =
                clementine_core::protocol::deposit::DepositSpendTree::from_base_deposit(
                    signer_xonly_pks,
                    &recovery_taproot_address,
                    evm_address,
                    user_takes_after,
                )
                .and_then(|tree| tree.taproot_address(network))
                .wrap_err("Failed to generate deposit address")?;

            let address = &deposit_address.0;
            println!("Deposit address: {address}");
        }
        DepositAddressCommands::GetReplacementDepositAddress {
            signer_xonly_pks,
            move_txid,
            network,
            security_council,
        } => {
            let (replacement_deposit_address, _) =
                clementine_core::protocol::deposit::DepositSpendTree::from_replacement_deposit(
                    signer_xonly_pks,
                    move_txid,
                    security_council,
                )
                .wrap_err("Failed to build replacement deposit spend tree")?
                .taproot_address(network)
                .wrap_err("Failed to generate replacement deposit address")?;

            println!("Replacement deposit address: {replacement_deposit_address}");
        }
    }
    Ok(())
}

async fn handle_aggregator_call(node: NodeArgs, command: AggregatorCommands) -> Result<()> {
    println!("Connecting to aggregator at {}", node.url()?);
    let mut aggregator = connect(node, clementine_core::rpc::aggregator_client)
        .wrap_err("Failed to connect to aggregator")?;

    match command {
        AggregatorCommands::Setup => {
            let setup = aggregator
                .setup(Empty {})
                .await
                .wrap_err("Failed to make setup request to aggregator")?;
            println!("{setup:?}");
        }
        AggregatorCommands::GetCompatibilityParamsFromAll => {
            let params = aggregator
                .get_compatibility_data_from_entities(Empty {})
                .await
                .wrap_err(
                    "Failed to make get_compatibility_data_from_entities request to aggregator",
                )?;
            let params = params.into_inner();
            for entity in params.entities_compatibility_data {
                match entity.entity_id {
                    Some(entity_id) => {
                        let kind = EntityType::try_from(entity_id.kind)
                            .wrap_err("Failed to convert kind to entity type")?;
                        println!("Entity: {:?}, ID: {:?}", kind, entity_id.id);
                    }
                    None => {
                        println!("No entity id received");
                    }
                }
                match entity.data_result {
                    Some(data_result) => match data_result {
                        DataResult::Data(data) => {
                            let params = CompatibilityParams::try_from(data)
                                .wrap_err("Failed to convert compatibility params")?;
                            println!("{params}");
                        }
                        DataResult::Error(error) => {
                            println!("Error: {error}");
                        }
                    },
                    None => {
                        println!("No data");
                    }
                }
            }
        }
        AggregatorCommands::NewDeposit {
            deposit_outpoint_txid,
            deposit_outpoint_vout,
            evm_address,
            recovery_taproot_address,
        } => {
            let deposit_outpoint_txid: proto::Txid = deposit_outpoint_txid.into();

            let txid: bitcoin::Txid = aggregator
                .new_deposit(Deposit {
                    deposit_outpoint: Some(Outpoint {
                        txid: Some(deposit_outpoint_txid),
                        vout: deposit_outpoint_vout,
                    }),
                    deposit_data: Some(DepositData::BaseDeposit(BaseDeposit {
                        evm_address: evm_address.0.to_vec(),
                        recovery_taproot_address: recovery_taproot_address
                            .assume_checked()
                            .to_string(),
                    })),
                })
                .await
                .wrap_err("Failed to make new_deposit request to aggregator")?
                .into_inner()
                .try_into()?;
            println!("Deposit accepted. Move txid: {txid}");
        }
        AggregatorCommands::TrackDeposit {
            deposit_outpoint_txid,
            deposit_outpoint_vout,
        } => {
            let status = aggregator
                .track_deposit(proto::TrackDepositRequest {
                    deposit_outpoint: Some(Outpoint {
                        txid: Some(deposit_outpoint_txid.into()),
                        vout: deposit_outpoint_vout,
                    }),
                })
                .await
                .wrap_err("Failed to track deposit")?
                .into_inner();
            let move_txid: bitcoin::Txid = status
                .move_txid
                .ok_or_eyre("Aggregator response is missing move_txid")?
                .try_into()?;

            println!("\nDeposit {deposit_outpoint_txid}:{deposit_outpoint_vout}");
            println!("  Move txid: {move_txid}");
            if !status.signed_move_tx_hex.is_empty() {
                println!(
                    "  Signed MoveToVault transaction: {}",
                    status.signed_move_tx_hex
                );
            }

            let mut printed_pending = false;
            for missing in status
                .missing_move_tx_signers
                .iter()
                .filter(|missing| missing.error.is_empty())
            {
                if !printed_pending {
                    println!("\nPending:");
                    printed_pending = true;
                }
                println!(
                    "  MoveToVault signer {}",
                    format_rpc_xonly_key(missing.signer.as_ref())?
                );
            }
            for operator in &status.operator_reimburse_signatures {
                for missing in operator
                    .missing_signers
                    .iter()
                    .filter(|missing| missing.error.is_empty())
                {
                    if !printed_pending {
                        println!("\nPending:");
                        printed_pending = true;
                    }
                    println!(
                        "  Reimbursement operator {}, signer {}",
                        format_rpc_xonly_key(operator.operator.as_ref())?,
                        format_rpc_xonly_key(missing.signer.as_ref())?
                    );
                }
            }

            let mut printed_errors = false;
            for missing in status
                .missing_move_tx_signers
                .iter()
                .filter(|missing| !missing.error.is_empty())
            {
                if !printed_errors {
                    println!("\nErrors:");
                    printed_errors = true;
                }
                println!(
                    "  MoveToVault signer {}:",
                    format_rpc_xonly_key(missing.signer.as_ref())?
                );
                print_error_lines("    ", &missing.error);
            }
            for operator in &status.operator_reimburse_signatures {
                for missing in operator
                    .missing_signers
                    .iter()
                    .filter(|missing| !missing.error.is_empty())
                {
                    if !printed_errors {
                        println!("\nErrors:");
                        printed_errors = true;
                    }
                    println!(
                        "  Reimbursement operator {}, signer {}:",
                        format_rpc_xonly_key(operator.operator.as_ref())?,
                        format_rpc_xonly_key(missing.signer.as_ref())?
                    );
                    print_error_lines("    ", &missing.error);
                }
            }
            if !status.error.is_empty() {
                if !printed_errors {
                    println!("\nErrors:");
                }
                println!("  Deposit:");
                print_error_lines("    ", &status.error);
            }
            println!();
        }
        AggregatorCommands::NewOptimisticWithdrawal {
            withdrawal,
            verification_signature,
        } => {
            println!("Processing withdrawal with id {}", withdrawal.withdrawal_id);

            let params = withdrawal_params_from_args(withdrawal)?;

            let withdraw_params_with_sig = clementine_core::proto::OptimisticWithdrawParams {
                withdrawal: Some(params),
                verification_signature: verification_signature.clone(),
            };

            let response = aggregator
                .optimistic_payout(Request::new(withdraw_params_with_sig))
                .await
                .wrap_err("Failed to make optimistic_payout request to aggregator")?;
            println!("Tx: {}", hex::encode(response.get_ref().raw_tx.clone()));
        }
        AggregatorCommands::InternalGetEmergencyStopTx { move_txids } => {
            let response = aggregator
                .internal_get_emergency_stop_tx(Request::new(proto::GetEmergencyStopTxRequest {
                    txids: move_txids.clone().into_iter().map(Into::into).collect(),
                }))
                .await
                .wrap_err("Failed to make internal_get_emergency_stop_tx request to aggregator")?
                .into_inner();
            println!("Emergency stop tx: {response:?}");
            let mut found = Vec::with_capacity(response.emergency_stop_txs.len());
            for emergency_stop_tx in response.emergency_stop_txs {
                let move_txid =
                    Txid::try_from(emergency_stop_tx.move_txid.ok_or_eyre(
                        "Aggregator returned an emergency stop tx without a move txid",
                    )?)
                    .wrap_err("Aggregator returned an invalid move txid")?;
                println!(
                    "Emergency stop tx for move tx {move_txid}: {}",
                    hex::encode(&emergency_stop_tx.encrypted_tx)
                );
                found.push(move_txid);
            }
            for move_txid in move_txids.iter().filter(|txid| !found.contains(txid)) {
                println!("No emergency stop tx found for move tx {move_txid}");
            }
        }
        AggregatorCommands::NewReplacementDeposit {
            deposit_outpoint_txid,
            deposit_outpoint_vout,
            old_move_txid,
        } => {
            let old_move_txid: proto::Txid = old_move_txid.into();
            let deposit_outpoint_txid: proto::Txid = deposit_outpoint_txid.into();

            let txid: bitcoin::Txid = aggregator
                .new_deposit(Deposit {
                    deposit_outpoint: Some(Outpoint {
                        txid: Some(deposit_outpoint_txid),
                        vout: deposit_outpoint_vout,
                    }),
                    deposit_data: Some(DepositData::ReplacementDeposit(ReplacementDeposit {
                        old_move_txid: Some(old_move_txid),
                    })),
                })
                .await
                .wrap_err("Failed to make new_deposit request to aggregator")?
                .into_inner()
                .try_into()?;
            println!("Replacement deposit accepted. Move txid: {txid}");
        }
        AggregatorCommands::NewWithdrawal {
            withdrawal,
            verification_signature,
            operator_xonly_pks,
        } => {
            println!("Processing withdrawal with id {}", withdrawal.withdrawal_id);

            let params = withdrawal_params_from_args(withdrawal)?;

            let withdraw_params_with_sig = clementine_core::proto::WithdrawParamsWithSig {
                withdrawal: Some(params),
                verification_signature,
            };

            let operator_xonly_pks = operator_xonly_pks
                .map(|pks| {
                    pks.into_iter()
                        .map(XOnlyPublicKeyRpc::from)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            let response = aggregator
                .withdraw(Request::new(AggregatorWithdrawalInput {
                    withdrawal: Some(withdraw_params_with_sig),
                    operator_xonly_pks,
                }))
                .await
                .wrap_err("Failed to make withdraw request to aggregator")?;

            let withdraw_responses = response.get_ref().withdraw_responses.clone();

            for (i, result) in withdraw_responses.iter().enumerate() {
                println!("Operator {i}: {result:?}");
            }
        }
        AggregatorCommands::GetEntityStatuses { show_errors } => {
            let response = aggregator
                .get_entity_statuses(Request::new(Empty {}))
                .await
                .wrap_err("Failed to make get_entity_statuses request to aggregator")?;

            println!("Entities status:");
            for entity_status in &response.get_ref().entity_statuses {
                match &entity_status.entity_id {
                    Some(entity_id) => {
                        let kind = EntityType::try_from(entity_id.kind)
                            .wrap_err("Failed to convert kind to entity type")?;
                        println!("Entity: {:?}, ID: {:?}", kind, entity_id.id);
                        match &entity_status.status_result {
                            Some(
                                clementine_core::proto::entity_status_with_id::StatusResult::Status(
                                    status,
                                ),
                            ) => {
                                let EntityStatus {
                                    wallet_balance_sats,
                                    tx_sender_synced_height,
                                    hcp_last_proven_height,
                                    rpc_tip_height,
                                    state_manager_scanned_height,
                                    btc_fee_rate_sat_vb,
                                    citrea_l2_block_height,
                                    payout_wallet_available_utxos,
                                    payout_wallet_reserved_utxos,
                                    task_errors,
                                } = &status;
                                let wallet_balance = wallet_balance_sats
                                    .map(|sats| format!("{} BTC", Amount::from_sat(sats).to_btc()))
                                    .unwrap_or_else(|| "N/A".to_string());
                                println!("  Wallet balance: {wallet_balance}");
                                let btc_fee_rate_sat_vb = btc_fee_rate_sat_vb
                                    .map_or("N/A".to_string(), |r| r.to_string());
                                println!("  BTC fee rate: {btc_fee_rate_sat_vb} sat/vB");
                                let tx_sender_height = tx_sender_synced_height
                                    .map_or("N/A".to_string(), |h| h.to_string());
                                println!("  TX sender synced height: {tx_sender_height}");
                                let hcp_height = hcp_last_proven_height
                                    .map_or("N/A".to_string(), |h| h.to_string());
                                println!("  HCP last proven height: {hcp_height}");
                                let rpc_tip_height =
                                    rpc_tip_height.map_or("N/A".to_string(), |h| h.to_string());
                                println!("  RPC tip height: {rpc_tip_height}");
                                let state_manager_height = state_manager_scanned_height
                                    .map_or("N/A".to_string(), |h| h.to_string());
                                println!("  State manager scanned height: {state_manager_height}");
                                let citrea_l2_height = citrea_l2_block_height
                                    .map_or("N/A".to_string(), |h| h.to_string());
                                println!("  Citrea L2 block height: {citrea_l2_height}");
                                if let Some(count) = payout_wallet_available_utxos {
                                    println!("  Available payout-wallet UTXOs: {count}");
                                }
                                if let Some(count) = payout_wallet_reserved_utxos {
                                    println!("  Reserved payout-wallet UTXOs: {count}");
                                }
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|duration| duration.as_secs() as i64)
                                    .unwrap_or(0);
                                for errors in task_errors {
                                    if show_errors {
                                        println!(
                                            "  {}: {} occurrences since start",
                                            errors.task, errors.error_count
                                        );
                                        for error in &errors.errors {
                                            let age =
                                                (now - error.occurred_at).max(0) as f64 / 60.0;
                                            println!(
                                                "    {} occurrences; last seen {age:.2}m ago: {}",
                                                error.occurrence_count, error.error
                                            );
                                        }
                                    } else {
                                        let last_seen = errors
                                            .errors
                                            .first()
                                            .map(|error| {
                                                let age =
                                                    (now - error.occurred_at).max(0) as f64 / 60.0;
                                                format!("; last seen {age:.2}m ago")
                                            })
                                            .unwrap_or_default();
                                        println!(
                                            "  {}: {} occurrences since start{last_seen}",
                                            errors.task, errors.error_count
                                        );
                                    }
                                }
                            }
                            Some(
                                clementine_core::proto::entity_status_with_id::StatusResult::Err(
                                    error,
                                ),
                            ) => {
                                let error_msg = &error.error;
                                println!("  Error: {error_msg}");
                            }
                            None => {
                                println!("  No status available");
                            }
                        }
                    }
                    None => {
                        println!("Entity: Unknown");
                    }
                }
                println!();
            }
        }
        AggregatorCommands::GetEntityAddresses => {
            let response = aggregator
                .get_entity_addresses(Request::new(Empty {}))
                .await
                .wrap_err("Failed to make get_entity_addresses request to aggregator")?;

            println!("Entities addresses:");
            for entity_addresses in &response.get_ref().entity_addresses {
                match &entity_addresses.entity_id {
                    Some(entity_id) => {
                        let kind = EntityType::try_from(entity_id.kind)
                            .wrap_err("Failed to convert kind to entity type")?;
                        println!("Entity: {:?}, ID: {:?}", kind, entity_id.id);
                        match &entity_addresses.addresses_result {
                            Some(AddressesResult::Addresses(addresses)) => {
                                println!("{addresses}");
                            }
                            Some(AddressesResult::Err(error)) => {
                                println!("Error: {}", error.error);
                            }
                            None => {
                                println!("No addresses available");
                            }
                        }
                    }
                    None => {
                        println!("Entity: Unknown");
                    }
                }
                println!();
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli { command } = Cli::parse();

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| eyre::eyre!("Failed to install rustls crypto provider"))?;

    match command {
        Commands::Operator { node, command } => {
            handle_operator_call(node, command).await?;
        }
        Commands::Node { node, command } => {
            handle_node_call(node, command).await?;
        }
        Commands::Aggregator { node, command } => {
            handle_aggregator_call(node, command).await?;
        }
        Commands::DepositAddress(command) => {
            print_deposit_address(command)?;
        }
        Commands::Proxy { node, listen } => {
            handle_proxy(node, listen).await?;
        }
    }
    Ok(())
}
