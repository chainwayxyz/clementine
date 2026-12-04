//! TxSender standalone configuration.

use bitcoin::secp256k1::SecretKey;
use bitcoin::Network;
use clementine_config::{
    env::{read_optional, read_optional_bool, read_required},
    tx_sender::TxSenderLimits,
    BitcoinRpcConfig, FinalityDepth, MempoolConfig, PostgresConfig,
};
use clementine_errors::BridgeError;

const DEFAULT_POLL_DELAY_MS: u64 = 30_000;

#[derive(Clone, Debug)]
pub struct TxSenderJsonRpcConfig {
    /// Bind address for the JSON-RPC server. Restricted to 127.0.0.1 or 0.0.0.0.
    pub bind: String,
    /// TCP port for the JSON-RPC server.
    pub port: u16,
}

/// Configuration for running the tx-sender service standalone.
#[derive(Clone, Debug)]
pub struct TxSenderConfig {
    pub network: Network,
    /// Taproot signing key used by tx-sender.
    ///
    /// In clementine_core usage this is derived from `BridgeConfig.secret_key`.
    /// In standalone usage it is sourced from env `SECRET_KEY`.
    pub secret_key: SecretKey,
    /// Optional Citrea DA blob signing key.
    ///
    /// If not provided, tx-sender falls back to `secret_key` for Citrea blob signing.
    pub private_da_key: Option<SecretKey>,
    pub postgres: PostgresConfig,
    pub bitcoin_rpc: BitcoinRpcConfig,
    pub mempool: MempoolConfig,
    pub limits: TxSenderLimits,
    /// How many confirmations are required before tx-sender treats an observation as final.
    ///
    /// In clementine_core usage this is the node's own finality depth.
    pub finality_depth: FinalityDepth,

    /// Poll delay for the txsender loop if txsender is used as standalone, in milliseconds.
    ///
    /// If not provided, defaults to 30 seconds.
    pub poll_delay_ms: u64,

    /// Whether tx-sender should use wtxid-grind test-mode behavior.
    ///
    /// Test mode relaxes wtxid grinding to prefix `[2]`; otherwise the
    /// production prefix is `[2, 2]`.
    pub wtxid_grind_test_mode: bool,

    /// Optional JSON-RPC configuration, will not be used if json-rpc feature is not .
    pub jsonrpc: Option<TxSenderJsonRpcConfig>,
}

pub(crate) fn resolve_wtxid_grind_prefix(wtxid_grind_test_mode: bool) -> Vec<u8> {
    if wtxid_grind_test_mode {
        vec![2]
    } else {
        vec![2, 2]
    }
}

impl TxSenderConfig {
    pub fn from_env() -> Result<Self, BridgeError> {
        let network = read_required::<Network>("NETWORK")?;
        let secret_key = read_required::<SecretKey>("SECRET_KEY")?;
        let private_da_key = read_optional::<SecretKey>("PRIVATE_DA_KEY")?;

        let postgres = PostgresConfig::from_env()?;
        let bitcoin_rpc = BitcoinRpcConfig::from_env()?;
        let mempool = MempoolConfig::from_env()?;
        let limits = TxSenderLimits::from_env()?;
        let finality_depth = read_required::<FinalityDepth>("FINALITY_DEPTH")?;
        let poll_delay_ms =
            read_optional::<u64>("TX_SENDER_POLL_DELAY_MS")?.unwrap_or(DEFAULT_POLL_DELAY_MS);
        if poll_delay_ms == 0 {
            return Err(BridgeError::EnvVarMalformed(
                "TX_SENDER_POLL_DELAY_MS",
                "poll_delay_ms must be >= 1".to_string(),
            ));
        }

        let wtxid_grind_test_mode = read_optional_bool("WTXID_GRIND_TEST_MODE")?.unwrap_or(false);

        #[cfg(feature = "json-rpc")]
        let jsonrpc = {
            let port = read_optional::<u16>("TX_SENDER_JSONRPC_PORT")?;
            port.map(|port| {
                let bind = read_optional::<String>("TX_SENDER_JSONRPC_BIND")?
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                if bind != "127.0.0.1" && bind != "0.0.0.0" {
                    return Err(BridgeError::EnvVarMalformed(
                        "TX_SENDER_JSONRPC_BIND",
                        "bind must be either 127.0.0.1 or 0.0.0.0".to_string(),
                    ));
                }
                Ok(TxSenderJsonRpcConfig { bind, port })
            })
            .transpose()?
        };

        #[cfg(not(feature = "json-rpc"))]
        let jsonrpc = None;

        Ok(Self {
            network,
            secret_key,
            private_da_key,
            postgres,
            bitcoin_rpc,
            mempool,
            limits,
            finality_depth,
            poll_delay_ms,
            wtxid_grind_test_mode,
            jsonrpc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_wtxid_grind_prefix;

    #[test]
    fn wtxid_grind_prefix_is_derived_from_test_mode() {
        assert_eq!(resolve_wtxid_grind_prefix(true), vec![2]);
        assert_eq!(resolve_wtxid_grind_prefix(false), vec![2, 2]);
    }
}
