//! The connections every actor is built from.

use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::identity::registered_keys::RegisteredKeys;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;

/// A node's connections to Bitcoin, its database and Citrea, and the keys registered on Citrea.
pub struct NodeServices<C: CitreaClientT> {
    pub config: BridgeConfig,
    pub rpc: ExtendedBitcoinRpc,
    pub db: Database,
    pub citrea_client: C,
    pub registered_keys: RegisteredKeys,
}

impl<C: CitreaClientT> NodeServices<C> {
    /// Connects to Bitcoin RPC (with the configured mempool backend), the database and Citrea,
    /// then loads the keys registered on Citrea. The Citrea client signs with the actor's Citrea
    /// key if it has one.
    pub async fn connect(config: BridgeConfig) -> Result<Self, BridgeError> {
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .wrap_err("Failed to connect to Bitcoin RPC")?
            .with_mempool(&config.mempool, config.protocol_paramset().network)?;
        let db = Database::new(&config).await?;
        let citrea_client = C::new(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            config
                .citrea_secret_key()
                .map(|key| key.private_key_signer()),
            config.citrea_request_timeout,
            config.citrea_max_fee_per_gas,
        )
        .await?;
        let registered_keys = RegisteredKeys::new(&citrea_client).await;

        Ok(Self {
            config,
            rpc,
            db,
            citrea_client,
            registered_keys,
        })
    }
}
