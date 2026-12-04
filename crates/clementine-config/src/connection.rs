//! Connection settings of the services a node talks to. Core and the tx-sender read them from the
//! same environment variables.

use crate::env::{read_optional, read_optional_bool, read_required};
use clementine_errors::BridgeError;
use secrecy::SecretString;

/// PostgreSQL connection settings.
#[derive(Clone, Debug)]
pub struct PostgresConfig {
    pub host: String,
    pub port: u16,
    pub user: SecretString,
    pub password: SecretString,
    pub dbname: String,
}

impl PostgresConfig {
    /// Reads `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD` and `DB_NAME`.
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            host: read_required("DB_HOST")?,
            port: read_required("DB_PORT")?,
            user: read_required::<String>("DB_USER")?.into(),
            password: read_required::<String>("DB_PASSWORD")?.into(),
            dbname: read_required("DB_NAME")?,
        })
    }
}

/// Bitcoin Core RPC connection settings.
#[derive(Clone, Debug)]
pub struct BitcoinRpcConfig {
    /// RPC URL, including the wallet path when a wallet is used.
    pub url: String,
    pub user: SecretString,
    pub password: SecretString,
}

impl BitcoinRpcConfig {
    /// Reads `BITCOIN_RPC_URL`, `BITCOIN_RPC_USER` and `BITCOIN_RPC_PASSWORD`.
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            url: read_required("BITCOIN_RPC_URL")?,
            user: read_required::<String>("BITCOIN_RPC_USER")?.into(),
            password: read_required::<String>("BITCOIN_RPC_PASSWORD")?.into(),
        })
    }
}

/// Where and whether to use a mempool.space-compatible API.
#[derive(Clone, Debug, Default)]
pub struct MempoolConfig {
    /// Full API base for this node's network, e.g. `https://mempool.devnet.citrea.xyz/` or
    /// `https://mempool.space/testnet4/`. Unset disables the API entirely.
    pub host: Option<String>,
    /// Path of the recommended-fees endpoint, relative to `host`.
    pub endpoint: Option<String>,
    /// Whether to also submit raw transactions and packages to `host`. Off by default.
    pub broadcast_enabled: bool,
}

impl MempoolConfig {
    /// Reads `MEMPOOL_API_HOST`, `MEMPOOL_API_ENDPOINT` and `MEMPOOL_API_BROADCAST_ENABLED`.
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            host: read_optional("MEMPOOL_API_HOST")?,
            endpoint: read_optional("MEMPOOL_API_ENDPOINT")?,
            broadcast_enabled: read_optional_bool("MEMPOOL_API_BROADCAST_ENABLED")?
                .unwrap_or(false),
        })
    }
}
