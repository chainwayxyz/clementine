//! # Command Line Interface
//!
//! This module defines command line interface for server binaries. `Clap` is used
//! for easy generation of help messages and handling arguments.

use crate::config::{ActorRole, BridgeConfig};
use crate::utils::delayed_panic;
use clap::Parser;
use clementine_errors::BridgeError;
use eyre::Context;
use std::env;
use std::process;

/// Clementine (C) 2025 Chainway Limited
#[derive(Parser, Debug, Clone)]
#[command(version, about, long_about = None)]
pub struct Args {
    /// Verbosity level, ranging from 0 (none) to 5 (highest)
    #[arg(short, long, default_value_t = 3, global = true)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum Command {
    /// Run the signer service
    Signer,
    /// Run the operator service
    Operator,
    /// Run the aggregator service
    Aggregator,
    /// Run the watchtower service
    Watchtower,
}

impl Command {
    /// The actor this command runs.
    pub fn actor(&self) -> ActorRole {
        match self {
            Self::Signer => ActorRole::Signer,
            Self::Operator => ActorRole::Operator,
            Self::Aggregator => ActorRole::Aggregator,
            Self::Watchtower => ActorRole::Watchtower,
        }
    }
}

/// Parse given iterator with our clap Args and handle help/version cases.
///
/// Returns: (status code, message)
/// If the status code != 0, the message is an error message.
///
/// Cases:
/// - On successful parse, returns `Ok(Args)`
/// - On help/version, returns `Err((0, msg))`
/// - On general errors, returns `Err((1, formatted_error_msg))`
fn parse_cli_args<I, T>(itr: I) -> Result<Args, (i32, String)>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Args::try_parse_from(itr) {
        Ok(c) => Ok(c),
        Err(e)
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                    | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            Err((0, e.to_string()))
        }
        Err(e) => Err((
            1,
            format!(
                "Failed to parse CLI arguments: {}",
                BridgeError::ConfigError(e.to_string())
            ),
        )),
    }
}

/// Returns CLI arguments after handling help/version cases with BridgeError.
///
/// If there are any errors or help/version display requests, prints and exits.
pub fn get_cli_args() -> Args {
    match parse_cli_args(env::args()) {
        Ok(args) => args,
        Err((code, msg)) => {
            if code == 0 {
                println!("{msg}");
            } else {
                eprintln!("{msg}");
            }
            process::exit(code);
        }
    }
}

/// Gets configuration using CLI arguments, for binaries. If there are any errors, prints
/// error and panics.
///
/// Actor settings are loaded from environment variables. Protocol parameters are
/// selected from the embedded paramset for `NETWORK`.
pub fn get_config(args: Args) -> BridgeConfig {
    match get_config_from_args(args) {
        Ok(config) => config,
        Err(e) => delayed_panic!("Failed to load configuration: {e:?}"),
    }
}

/// Wrapped function for tests
fn get_config_from_args(args: Args) -> Result<BridgeConfig, BridgeError> {
    Ok(BridgeConfig::from_env(args.command.actor())
        .wrap_err("Failed to read configuration from environment variables.")?)
}

#[cfg(test)]
mod tests {
    use super::{get_config_from_args, parse_cli_args, Command};
    use clementine_primitives::SECP;
    use std::env;

    /// With help message flag, we should see the help message. Shocking.
    #[test]
    fn help_message() {
        match parse_cli_args(vec!["clementine-core", "--help"]) {
            Ok(_) => panic!("expected configuration error"),
            Err((0, _)) => {}
            e => panic!("unexpected error {e:#?}"),
        }
    }

    /// With version flag, we should see the program version read from
    /// `Cargo.toml`.
    #[test]
    fn version() {
        match parse_cli_args(vec!["clementine-core", "--version"]) {
            Ok(_) => panic!("expected configuration error"),
            Err((0, _)) => {}
            e => panic!("unexpected error {e:#?}"),
        }
    }

    fn setup_config_env_vars() {
        env::set_var("HOST", "127.0.0.1");
        env::set_var("PORT", "17000");
        env::set_var(
            "SECRET_KEY",
            "1111111111111111111111111111111111111111111111111111111111111111",
        );
        env::set_var(
            "CITREA_SECRET_KEY",
            "3333333333333333333333333333333333333333333333333333333333333333",
        );
        env::set_var("OPERATOR_WITHDRAWAL_FEE_SATS", "100000");
        env::set_var(
            "OPERATOR_FEE_COLLECTOR_ADDRESS",
            "bcrt1pvaua4gvvglk27al5trh337xz8l8zzhgzageky0xt0dgv64xee8tqwwvzmf",
        );
        env::set_var("AGGREGATOR_ENDPOINT", "http://127.0.0.1:17004");
        env::set_var(
            "SIGNER_ENDPOINTS",
            "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27@http://127.0.0.1:17001,3c72addb4fdf09af94f0c94d7fe92a386a7e70cf8a1d85916386bb2535c7b1b1@http://127.0.0.1:17002",
        );
        env::set_var(
            "OPERATOR_ENDPOINTS",
            "2c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e668680991@http://127.0.0.1:17005",
        );
        env::set_var(
            "WATCHTOWER_ENDPOINTS",
            "9ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b@http://127.0.0.1:17006",
        );
        env::set_var(
            "EMERGENCY_STOP_ENCRYPTION_PUBLIC_KEY",
            "025d32d10ec7b899df4eeb4d80918b7f0a1f2a28f6af24f71aa2a59c69c0d531",
        );
        env::set_var("BITCOIN_RPC_URL", "http://127.0.0.1:18443/wallet/admin");
        env::set_var("BITCOIN_RPC_USER", "admin");
        env::set_var("BITCOIN_RPC_PASSWORD", "admin");
        env::set_var("DB_HOST", "127.0.0.1");
        env::set_var("DB_PORT", "5432");
        env::set_var("DB_USER", "clementine");
        env::set_var("DB_PASSWORD", "clementine");
        env::set_var("DB_NAME", "clementine");
        env::set_var("CITREA_RPC_URL", "");
        env::set_var("CITREA_LIGHT_CLIENT_PROVER_URL", "");
        env::set_var("CITREA_CHAIN_ID", "5655");
        env::set_var(
            "AGGREGATOR_XONLY_PK",
            "1617d38ed8d8657da4d4761e8057bc396ea9e4b9d29776d4be096016dbd2509b",
        );
        env::set_var(
            "SECURITY_COUNCIL",
            "1:50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
        );
        env::set_var("TELEMETRY_HOST", "0.0.0.0");
        env::set_var("TELEMETRY_PORT", "8081");
        env::set_var("TX_SENDER_FEE_RATE_HARD_CAP", "100");
        env::set_var("TX_SENDER_MEMPOOL_FEE_RATE_MULTIPLIER", "1");
        env::set_var("TX_SENDER_MEMPOOL_FEE_RATE_OFFSET_SAT_KVB", "0");
        env::set_var("TX_SENDER_CPFP_FEE_PAYER_BUMP_WAIT_TIME_SECONDS", "3600");
        env::set_var("END_ROUND_AFTER_NUM_KICKOFFS", "1");
        env::set_var("NETWORK", "regtest");
        env::set_var("FINALITY_DEPTH", "5");
    }

    fn cleanup_config_env_vars() {
        env::remove_var("HOST");
        env::remove_var("PORT");
        env::remove_var("SECRET_KEY");
        env::remove_var("CITREA_SECRET_KEY");
        env::remove_var("OPERATOR_WITHDRAWAL_FEE_SATS");
        env::remove_var("OPERATOR_FEE_COLLECTOR_ADDRESS");
        env::remove_var("SIGNER_ENDPOINTS");
        env::remove_var("OPERATOR_ENDPOINTS");
        env::remove_var("WATCHTOWER_ENDPOINTS");
        env::remove_var("AGGREGATOR_ENDPOINT");
        env::remove_var("EMERGENCY_STOP_ENCRYPTION_PUBLIC_KEY");
        env::remove_var("BITCOIN_RPC_URL");
        env::remove_var("BITCOIN_RPC_USER");
        env::remove_var("BITCOIN_RPC_PASSWORD");
        env::remove_var("DB_HOST");
        env::remove_var("DB_PORT");
        env::remove_var("DB_USER");
        env::remove_var("DB_PASSWORD");
        env::remove_var("DB_NAME");
        env::remove_var("CITREA_RPC_URL");
        env::remove_var("CITREA_LIGHT_CLIENT_PROVER_URL");
        env::remove_var("AGGREGATOR_XONLY_PK");
        env::remove_var("SECURITY_COUNCIL");
        env::remove_var("TELEMETRY_HOST");
        env::remove_var("TELEMETRY_PORT");
        env::remove_var("END_ROUND_AFTER_NUM_KICKOFFS");
        env::remove_var("NETWORK");
        env::remove_var("FINALITY_DEPTH");
    }

    #[test]
    #[serial_test::serial]
    fn test_get_cli_config_env_mode() {
        setup_config_env_vars();

        for command in ["operator", "aggregator", "signer", "watchtower"] {
            let args = vec!["clementine-core", command];

            let cli_args = parse_cli_args(args).expect("Failed to parse CLI arguments");
            let config = get_config_from_args(cli_args.clone()).expect("Failed to get CLI config");
            assert_eq!(config.host, "127.0.0.1");
            assert_eq!(config.port, 17000);
            assert_eq!(config.protocol_paramset.network.to_string(), "regtest");

            match command {
                "operator" => {
                    assert!(matches!(cli_args.command, Command::Operator));
                    config
                        .operator_config()
                        .expect("operator env config must load operator settings");
                }
                "aggregator" => {
                    assert!(matches!(cli_args.command, Command::Aggregator));
                    config
                        .aggregator_config()
                        .expect("aggregator env config must load aggregator settings");
                    assert_eq!(
                        config.aggregator_xonly_pk,
                        config.secret_key.x_only_public_key(&SECP).0
                    );
                }
                "signer" => {
                    assert!(matches!(cli_args.command, Command::Signer));
                    config
                        .signer_config()
                        .expect("signer env config must load signer settings");
                }
                "watchtower" => {
                    assert!(matches!(cli_args.command, Command::Watchtower));
                    config
                        .watchtower_config()
                        .expect("watchtower env config must load watchtower settings");
                }
                _ => unreachable!(),
            }
        }

        cleanup_config_env_vars();
    }

    #[test]
    fn test_parse_cli_args_success() {
        // A minimal, valid invocation: program name + required actor
        let args = vec!["clementine-core", "signer"];

        let result = parse_cli_args(args);
        let parsed = result.expect("Expected successful CLI parsing");

        assert!(matches!(parsed.command, Command::Signer));
        // Default verbosity should be 3
        assert_eq!(parsed.verbose, 3);
    }

    #[test]
    fn test_parse_cli_args_help_and_version_exit_code_zero() {
        // --help should map to a exit code 0 with help message
        let help_args = vec!["clementine-core", "--help"];
        let help_result = parse_cli_args(help_args);
        let (help_code, help_msg) =
            help_result.expect_err("Expected help invocation to request exit");
        assert_eq!(help_code, 0);
        assert!(
            help_msg.contains("Usage") || help_msg.contains("USAGE"),
            "help output should contain usage text, got: {help_msg}"
        );

        // --version should also map to exit code 0 with version message
        let version_args = vec!["clementine-core", "--version"];
        let version_result = parse_cli_args(version_args);
        let (version_code, version_msg) =
            version_result.expect_err("Expected version invocation to request exit");
        assert_eq!(version_code, 0);
        // The exact version string is dynamic; just assert it's non-empty
        assert!(
            !version_msg.trim().is_empty(),
            "version output should not be empty"
        );
    }

    #[test]
    fn test_parse_cli_args_invalid_args_exit_code_one() {
        // Unknown flag should be treated as a general error, leading to exit code 1
        let args = vec!["clementine-core", "--unknown-flag"];

        let result = parse_cli_args(args);
        let (code, msg) = result.expect_err("Expected invalid arguments to cause an error");

        assert_eq!(code, 1);
        assert!(
            msg.contains("Failed to parse CLI arguments"),
            "error message should include prefix, got: {msg}"
        );
        assert!(
            msg.contains("unexpected") || msg.contains("Unknown") || msg.contains("unknown"),
            "underlying clap error should be included in message, got: {msg}"
        );
    }
}
