//! # Environment Variable Support For [`BridgeConfig`]

use super::{
    ActorRole, ActorSettings, BridgeConfig, SecurityCouncil, DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI,
};
use crate::config::{GrpcLimits, TelemetryConfig, TxSenderLimits};
use bitcoin::secp256k1::SecretKey;
use bitcoin::XOnlyPublicKey;
use bridge_circuit_host::sp1::Backend;
use clementine_config::env::{read_optional, read_required};
use clementine_config::{BitcoinRpcConfig, MempoolConfig, PostgresConfig};
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use std::time::Duration;

impl BridgeConfig {
    /// Loads the shared settings and the actor-specific settings for `actor`.
    pub fn from_env(actor: ActorRole) -> Result<Self, BridgeError> {
        let aggregator_verification_address =
            read_optional::<alloy::primitives::Address>("AGGREGATOR_VERIFICATION_ADDRESS")?;

        let security_council = read_required::<SecurityCouncil>("SECURITY_COUNCIL")?;
        let citrea_request_timeout =
            read_optional::<u64>("CITREA_REQUEST_TIMEOUT")?.map(Duration::from_secs);

        let secret_key = read_required::<SecretKey>("SECRET_KEY")?;
        let aggregator_xonly_pk = if actor == ActorRole::Aggregator {
            secret_key.x_only_public_key(&SECP).0
        } else {
            read_required::<XOnlyPublicKey>("AGGREGATOR_XONLY_PK")?
        };

        let protocol_paramset = super::protocol::paramset_for_env_network()?;
        let sp1_backend = Backend::from_env(protocol_paramset.network)
            .map_err(|err| BridgeError::ConfigError(err.to_string()))?;
        let config = BridgeConfig {
            protocol_paramset,
            finality_depth: read_required("FINALITY_DEPTH")?,
            host: read_required("HOST")?,
            port: read_required::<u16>("PORT")?,
            secret_key,
            actor: ActorSettings::from_env(actor)?,
            bitcoin_rpc: BitcoinRpcConfig::from_env()?,
            mempool: MempoolConfig::from_env()?,
            postgres: PostgresConfig::from_env()?,
            citrea_rpc_url: read_required("CITREA_RPC_URL")?,
            citrea_light_client_prover_url: read_required("CITREA_LIGHT_CLIENT_PROVER_URL")?,
            citrea_chain_id: read_required::<u32>("CITREA_CHAIN_ID")?,
            citrea_request_timeout,
            citrea_max_fee_per_gas: read_optional("CITREA_MAX_FEE_PER_GAS_WEI")?
                .unwrap_or(DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI),
            security_council,
            aggregator_verification_address,
            allowlist_keys: read_optional_keys("ALLOWLIST_KEYS")?,
            aggregator_xonly_pk,

            telemetry: if std::env::var_os("TELEMETRY_HOST").is_some() {
                Some(TelemetryConfig::from_env()?)
            } else {
                None
            },
            grpc: GrpcLimits::from_env()?,
            tx_sender_limits: TxSenderLimits::from_env()?,
            sp1_backend,

            #[cfg(test)]
            test_params: super::test::TestParams::default(),
        };

        tracing::debug!("BridgeConfig from env: {:?}", config);
        Ok(config)
    }
}

/// Reads a comma-separated list of x-only keys, which is empty if the variable is unset.
pub(super) fn read_optional_keys(name: &'static str) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
    let Some(keys) = read_optional::<String>(name)? else {
        return Ok(Vec::new());
    };
    keys.split(',')
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(|key| {
            key.parse()
                .map_err(|error| BridgeError::EnvVarMalformed(name, format!("{error:?}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use crate::config::{BridgeConfig, GrpcLimits};
    use crate::test::common::test_xonly_pk;
    use clementine_errors::BridgeError;

    #[test]
    #[serial_test::serial]
    fn get_config_from_env_vars() {
        let default_config = BridgeConfig {
            allowlist_keys: vec![test_xonly_pk(1), test_xonly_pk(2)],
            ..BridgeConfig::default_regtest_config()
        };

        std::env::set_var("NETWORK", "regtest");
        std::env::set_var("FINALITY_DEPTH", default_config.finality_depth.to_string());
        std::env::set_var("HOST", &default_config.host);
        std::env::set_var("PORT", default_config.port.to_string());
        std::env::set_var(
            "SECRET_KEY",
            default_config.secret_key.display_secret().to_string(),
        );
        std::env::set_var("BITCOIN_RPC_URL", &default_config.bitcoin_rpc.url);
        std::env::set_var(
            "BITCOIN_RPC_USER",
            default_config.bitcoin_rpc.user.expose_secret(),
        );
        std::env::set_var(
            "BITCOIN_RPC_PASSWORD",
            default_config.bitcoin_rpc.password.expose_secret(),
        );
        std::env::set_var("DB_HOST", default_config.postgres.host.clone());
        std::env::set_var("DB_PORT", default_config.postgres.port.to_string());
        std::env::set_var("DB_USER", default_config.postgres.user.expose_secret());
        std::env::set_var(
            "DB_PASSWORD",
            default_config.postgres.password.expose_secret(),
        );
        std::env::set_var("DB_NAME", &default_config.postgres.dbname);
        std::env::set_var("CITREA_RPC_URL", &default_config.citrea_rpc_url);
        std::env::set_var(
            "CITREA_LIGHT_CLIENT_PROVER_URL",
            &default_config.citrea_light_client_prover_url,
        );
        std::env::set_var(
            "CITREA_CHAIN_ID",
            default_config.citrea_chain_id.to_string(),
        );
        std::env::remove_var("CITREA_SECRET_KEY");
        std::env::set_var(
            "AGGREGATOR_XONLY_PK",
            default_config.aggregator_xonly_pk.to_string(),
        );
        let allowlist_keys = default_config
            .allowlist_keys
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        std::env::set_var(
            "ALLOWLIST_KEYS",
            format!(" {} ,", allowlist_keys.join(", ")),
        );

        std::env::set_var(
            "SECURITY_COUNCIL",
            default_config.security_council.to_string(),
        );

        std::env::set_var(
            "TELEMETRY_HOST",
            default_config.telemetry.as_ref().unwrap().host.clone(),
        );
        std::env::set_var(
            "TELEMETRY_PORT",
            default_config.telemetry.as_ref().unwrap().port.to_string(),
        );

        std::env::set_var(
            "TX_SENDER_FEE_RATE_HARD_CAP",
            default_config
                .tx_sender_limits
                .fee_rate_hard_cap
                .to_string(),
        );

        std::env::set_var(
            "TX_SENDER_MEMPOOL_FEE_RATE_MULTIPLIER",
            default_config
                .tx_sender_limits
                .mempool_fee_rate_multiplier
                .to_string(),
        );
        std::env::set_var(
            "TX_SENDER_MEMPOOL_FEE_RATE_OFFSET_SAT_KVB",
            default_config
                .tx_sender_limits
                .mempool_fee_rate_offset_sat_kvb
                .to_string(),
        );
        std::env::set_var(
            "TX_SENDER_CPFP_FEE_PAYER_BUMP_WAIT_TIME_SECONDS",
            default_config
                .tx_sender_limits
                .cpfp_fee_payer_bump_wait_time_seconds
                .to_string(),
        );
        std::env::set_var(
            "GRPC_MAX_MESSAGE_SIZE",
            default_config.grpc.max_message_size.to_string(),
        );
        std::env::set_var(
            "GRPC_TIMEOUT_SECS",
            default_config.grpc.timeout_secs.to_string(),
        );
        std::env::set_var(
            "GRPC_TCP_KEEPALIVE_SECS",
            default_config.grpc.tcp_keepalive_secs.to_string(),
        );
        std::env::set_var(
            "GRPC_REQ_CONCURRENCY_LIMIT",
            default_config.grpc.req_concurrency_limit.to_string(),
        );
        std::env::set_var(
            "GRPC_RATELIMIT_OTHER_PER_MIN",
            default_config.grpc.ratelimit_other_per_min.to_string(),
        );
        if let Some(ref aggregator_verification_address) =
            default_config.aggregator_verification_address
        {
            std::env::set_var(
                "AGGREGATOR_VERIFICATION_ADDRESS",
                aggregator_verification_address.to_string(),
            );
        }

        assert_eq!(
            super::BridgeConfig::from_env(crate::config::ActorRole::Signer).unwrap(),
            BridgeConfig {
                actor: crate::config::ActorSettings::Signer(Default::default()),
                ..default_config.clone()
            }
        );

        std::env::set_var("FINALITY_DEPTH", "0");
        assert!(matches!(
            BridgeConfig::from_env(crate::config::ActorRole::Signer),
            Err(BridgeError::EnvVarMalformed("FINALITY_DEPTH", _))
        ));
        std::env::set_var("FINALITY_DEPTH", "36");
        assert_eq!(
            BridgeConfig::from_env(crate::config::ActorRole::Signer)
                .unwrap()
                .finality_depth
                .get(),
            36
        );
        std::env::set_var("FINALITY_DEPTH", default_config.finality_depth.to_string());

        std::env::set_var("CITREA_SECRET_KEY", "not-a-key");
        let signer = BridgeConfig::from_env(crate::config::ActorRole::Signer).unwrap();
        assert!(signer
            .signer_config()
            .unwrap()
            .expected_active_operators
            .is_empty());
        std::env::remove_var("CITREA_SECRET_KEY");
        std::env::set_var(
            "EXPECTED_ACTIVE_OPERATORS",
            format!("{}, {}", test_xonly_pk(3), test_xonly_pk(4)),
        );
        let signer = BridgeConfig::from_env(crate::config::ActorRole::Signer).unwrap();
        assert_eq!(
            signer.signer_config().unwrap().expected_active_operators,
            [test_xonly_pk(3), test_xonly_pk(4)].into()
        );
        std::env::remove_var("EXPECTED_ACTIVE_OPERATORS");

        std::env::set_var("OPERATOR_WITHDRAWAL_FEE_SATS", "100000");
        std::env::set_var(
            "OPERATOR_FEE_COLLECTOR_ADDRESS",
            "bcrt1pvaua4gvvglk27al5trh337xz8l8zzhgzageky0xt0dgv64xee8tqwwvzmf",
        );
        std::env::set_var("AGGREGATOR_ENDPOINT", "http://127.0.0.1:17004");
        std::env::remove_var("HEADER_CHAIN_PROOF_PATH");
        let operator = BridgeConfig::from_env(crate::config::ActorRole::Operator)
            .unwrap()
            .operator_config()
            .unwrap()
            .clone();
        assert_eq!(
            operator
                .operator_fee_collector_address
                .assume_checked()
                .to_string(),
            "bcrt1pvaua4gvvglk27al5trh337xz8l8zzhgzageky0xt0dgv64xee8tqwwvzmf"
        );
        assert_eq!(operator.hcp, crate::config::HcpConfig::default());
        std::env::remove_var("OPERATOR_WITHDRAWAL_FEE_SATS");
        std::env::remove_var("OPERATOR_FEE_COLLECTOR_ADDRESS");
        std::env::remove_var("AGGREGATOR_ENDPOINT");
        std::env::remove_var("ALLOWLIST_KEYS");
        std::env::remove_var("NETWORK");
        std::env::remove_var("FINALITY_DEPTH");
    }

    #[test]
    #[serial_test::serial]
    fn malformed_optional_limits_are_rejected() {
        std::env::set_var("GRPC_REQ_CONCURRENCY_LIMIT", "not-a-number");
        assert!(matches!(
            GrpcLimits::from_env(),
            Err(BridgeError::EnvVarMalformed(
                "GRPC_REQ_CONCURRENCY_LIMIT",
                _
            ))
        ));
        std::env::remove_var("GRPC_REQ_CONCURRENCY_LIMIT");
    }
}
