//! # Configuration Options
//!
//! This module defines configuration options.
//!
//! This module is base for `cli` module and not dependent on it. Therefore,
//! this module can be used independently.
//!
//! Runtime configuration is loaded from environment variables. See [`env`].

use alloy::signers::{k256::ecdsa::SigningKey, local::PrivateKeySigner};
use bitcoin::secp256k1::SecretKey;
use bitcoin::XOnlyPublicKey;
use bridge_circuit_host::sp1::Backend;
use clementine_config::{BitcoinRpcConfig, FinalityDepth, MempoolConfig, PostgresConfig};
use clementine_errors::BridgeError;
use hkdf::Hkdf;
use protocol::ProtocolParamset;
use sha2::Sha256;
use std::str::FromStr;
use std::time::Duration;

pub mod actor;
pub mod env;
pub mod protocol;
mod security_council;

pub use security_council::SecurityCouncil;

pub use actor::{
    ActorRole, ActorSettings, AggregatorConfig, EntityEndpoint, HcpConfig, OperatorConfig,
    SignerConfig, WatchtowerConfig,
};

pub const TX_SENDER_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(400)
} else {
    Duration::from_secs(30)
};

const TX_SENDER_KEY_DOMAIN: &[u8] = b"clementine_tx_sender_v1";
const PAYOUT_WALLET_KEY_DOMAIN: &[u8] = b"clementine_payout_wallet_v1";

/// Default [`BridgeConfig::citrea_max_fee_per_gas`]: 0.1 gwei, 100 times Citrea's minimum base fee.
pub const DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI: u128 = 100_000_000;

#[cfg(test)]
mod test;
#[cfg(test)]
pub use test::{
    OperatorKickoffChallengeProofOverrideForTesting, TestParams,
    WatchtowerKickoffClaimProofOverrideForTesting,
};

/// A validated EVM signing key used for Citrea transactions.
#[derive(Clone, Eq, PartialEq)]
pub struct CitreaSecretKey(SigningKey);

impl CitreaSecretKey {
    pub(crate) fn private_key_signer(&self) -> PrivateKeySigner {
        self.0.clone().into()
    }

    pub(crate) fn address(&self) -> alloy::primitives::Address {
        self.private_key_signer().address()
    }
}

impl std::fmt::Debug for CitreaSecretKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CitreaSecretKey([REDACTED])")
    }
}

impl FromStr for CitreaSecretKey {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
            .map_err(|error| format!("invalid Citrea secret key hex: {error}"))?;
        SigningKey::from_slice(&bytes)
            .map(Self)
            .map_err(|error| format!("invalid Citrea secret key: {error}"))
    }
}

impl TryFrom<String> for CitreaSecretKey {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Configuration options for any Clementine target (tests, binaries etc.).
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Protocol paramset for the configured network.
    ///
    /// Binaries pick the embedded paramset from `NETWORK`. Tests use REGTEST_PARAMSET.
    /// See [`crate::cli::get_config`].
    pub protocol_paramset: &'static ProtocolParamset,
    /// Confirmations this node waits for before it treats a block as final, from
    /// `FINALITY_DEPTH`. Each node picks its own, below `max_confirmation_delay`.
    pub finality_depth: FinalityDepth,
    /// Host of the operator or the signer
    pub host: String,
    /// Port of the operator or the signer
    pub port: u16,
    /// Protocol actor secret key.
    pub secret_key: SecretKey,
    /// Configuration for the actor selected at startup.
    pub actor: ActorSettings,
    /// Bitcoin Core RPC connection.
    pub bitcoin_rpc: BitcoinRpcConfig,
    /// Optional mempool.space API for fee rates, the tip cross-check and a second broadcast path.
    pub mempool: MempoolConfig,
    /// PostgreSQL database connection.
    pub postgres: PostgresConfig,
    /// Citrea RPC URL.
    pub citrea_rpc_url: String,
    /// Citrea light client prover RPC URL.
    pub citrea_light_client_prover_url: String,
    /// Citrea's EVM Chain ID.
    pub citrea_chain_id: u32,
    /// Timeout in seconds for Citrea RPC calls.
    pub citrea_request_timeout: Option<Duration>,
    /// Highest max fee per gas, in wei, of Citrea transactions this node signs. Higher Citrea
    /// RPC fee estimates are lowered to it.
    pub citrea_max_fee_per_gas: u128,

    /// Security council used for deposits, garbled setup, and compatibility checks.
    /// Required for every actor; parsed via `SecurityCouncil::from_str`.
    pub security_council: SecurityCouncil,

    /// Keys admitted as this entity itself, such as `clementine-cli` keys. Callers authenticate
    /// over mutual TLS as a key (see [`crate::rpc::tls`]), and these keys may call every method,
    /// like [`Self::secret_key`].
    pub allowlist_keys: Vec<XOnlyPublicKey>,

    /// The aggregator's actor key. Entities admit it to protocol methods, and operators accept
    /// only it at `aggregator_endpoint`. The aggregator uses its own key instead of reading
    /// `AGGREGATOR_XONLY_PK`.
    pub aggregator_xonly_pk: XOnlyPublicKey,

    /// Telemetry configuration
    pub telemetry: Option<TelemetryConfig>,

    /// The ECDSA address of the citrea/aggregator that will sign the withdrawal params
    /// after manual verification of the optimistic payout and operator's withdrawal.
    /// Used for both an extra verification of aggregator's identity and to force citrea
    /// to check withdrawal params manually during some time after launch.
    pub aggregator_verification_address: Option<alloy::primitives::Address>,

    #[cfg(test)]
    pub test_params: test::TestParams,

    /// gRPC client/server limits
    pub grpc: GrpcLimits,

    /// Hard cap on tx sender fee rate (sat/vB).
    pub tx_sender_limits: TxSenderLimits,

    /// SP1 proving backend, from `SP1_PROVER`. Its Groth16 key is also the key that the
    /// garbled setup and the operator expect watchtower and operator proofs to use, so all
    /// actors of a deployment must agree on it.
    pub sp1_backend: Backend,
}

// Re-export types from clementine-config
pub use clementine_config::{GrpcLimits, TxSenderLimits};

fn actor_mismatch(expected: &str, actual: &ActorSettings) -> BridgeError {
    BridgeError::ConfigError(format!(
        "expected {expected} configuration, loaded {:?}",
        actual.actor()
    ))
}

impl BridgeConfig {
    /// Get the protocol paramset defined by the paramset name.
    pub fn protocol_paramset(&self) -> &'static ProtocolParamset {
        self.protocol_paramset
    }

    /// Returns the selected operator settings or an explicit actor mismatch.
    pub fn operator_config(&self) -> Result<&OperatorConfig, BridgeError> {
        match &self.actor {
            ActorSettings::Operator(config) => Ok(config),
            _ => Err(actor_mismatch("operator", &self.actor)),
        }
    }

    /// Returns the selected aggregator settings or an explicit actor mismatch.
    pub fn aggregator_config(&self) -> Result<&AggregatorConfig, BridgeError> {
        match &self.actor {
            ActorSettings::Aggregator(config) => Ok(config),
            _ => Err(actor_mismatch("aggregator", &self.actor)),
        }
    }

    /// Returns the selected signer settings or an explicit actor mismatch.
    pub fn signer_config(&self) -> Result<&SignerConfig, BridgeError> {
        match &self.actor {
            ActorSettings::Signer(config) => Ok(config),
            _ => Err(actor_mismatch("signer", &self.actor)),
        }
    }

    /// Returns the selected watchtower settings or an explicit actor mismatch.
    pub fn watchtower_config(&self) -> Result<&WatchtowerConfig, BridgeError> {
        match &self.actor {
            ActorSettings::Watchtower(config) => Ok(config),
            _ => Err(actor_mismatch("watchtower", &self.actor)),
        }
    }

    /// Returns header-chain prover settings for operators and watchtowers.
    pub fn hcp_config(&self) -> Result<HcpConfig, BridgeError> {
        match &self.actor {
            ActorSettings::Operator(config) => Ok(config.hcp.clone()),
            ActorSettings::Watchtower(config) => Ok(config.hcp.clone()),
            _ => Err(BridgeError::ConfigError(
                "header chain prover requires operator or watchtower configuration".to_string(),
            )),
        }
    }

    /// Returns a mutable operator section, creating default operator settings if needed.
    #[cfg(test)]
    pub fn operator_config_mut(&mut self) -> &mut OperatorConfig {
        if !matches!(self.actor, ActorSettings::Operator(_)) {
            self.actor = ActorSettings::Operator(OperatorConfig::default());
        }
        match &mut self.actor {
            ActorSettings::Operator(config) => config,
            _ => unreachable!("operator settings were just selected"),
        }
    }

    /// Returns this actor's optional Citrea transaction key.
    pub(crate) fn citrea_secret_key(&self) -> Option<&CitreaSecretKey> {
        match &self.actor {
            ActorSettings::Operator(config) => config.citrea_secret_key.as_ref(),
            ActorSettings::Aggregator(config) => Some(&config.citrea_secret_key),
            ActorSettings::Watchtower(config) => config.citrea_secret_key.as_ref(),
            ActorSettings::Signer(_) => None,
        }
    }

    /// Rejects a security council that does not match this actor's config.
    pub fn validate_security_council_matches_config(
        &self,
        security_council: &SecurityCouncil,
    ) -> Result<(), BridgeError> {
        if &self.security_council != security_council {
            return Err(BridgeError::ConfigError(format!(
                "security council does not match config: config={:?}, got={security_council:?}",
                self.security_council
            )));
        }
        Ok(())
    }

    /// Validates shared and actor-specific configuration for the selected command.
    pub fn validate_config(&self, actor: ActorRole) -> Result<(), BridgeError> {
        if self.actor.actor() != actor {
            return Err(actor_mismatch(&format!("{actor:?}"), &self.actor));
        }
        self.grpc.validate()?;
        self.protocol_paramset().validate()?;
        self.finality_depth.validate_for(self.protocol_paramset())?;

        self.actor.validate(
            self.secret_key
                .x_only_public_key(&clementine_primitives::SECP)
                .0,
            self.protocol_paramset(),
        )
    }

    /// Blocks after FreezeRound before PostChallenge is sent.
    ///
    /// Only watchtowers send PostChallenge, so other actors get the default.
    pub fn post_challenge_delay(&self) -> u16 {
        match &self.actor {
            ActorSettings::Watchtower(config) => {
                config.post_challenge_delay(self.protocol_paramset())
            }
            _ => WatchtowerConfig::default().post_challenge_delay(self.protocol_paramset()),
        }
    }

    /// Derives a deterministic, domain-separated Bitcoin signing key.
    fn derived_secret_key(&self, domain: &[u8]) -> SecretKey {
        let hkdf = Hkdf::<Sha256>::new(None, self.secret_key.as_ref());
        let mut derived_key = [0_u8; 32];
        hkdf.expand(domain, &mut derived_key)
            .expect("32-byte HKDF expansion must be valid");
        SecretKey::from_slice(&derived_key)
            .expect("HKDF output must form a valid secp256k1 secret key")
    }

    fn tx_sender_secret_key(&self) -> SecretKey {
        self.derived_secret_key(TX_SENDER_KEY_DOMAIN)
    }

    /// Returns the derived Taproot address that `TxSender` uses for CPFP fee-payer outputs.
    pub(crate) fn tx_sender_address(&self) -> bitcoin::Address {
        crate::actor::Actor::new(
            self.tx_sender_secret_key(),
            self.protocol_paramset().network,
        )
        .address
    }

    /// Returns the operator's domain-separated payout and reimbursement key.
    pub(crate) fn payout_wallet_secret_key(&self) -> SecretKey {
        self.derived_secret_key(PAYOUT_WALLET_KEY_DOMAIN)
    }

    /// Build a tx-sender standalone config from this bridge config.
    ///
    /// This keeps tx-sender wiring centralized in the config module, so core can
    /// run tx-sender using a single derived config object.
    ///
    /// The derived key is the only Bitcoin signing key available to tx-sender.
    /// Clementine must not provide [`tx_sender_types::RbfSigningInfo`] for inputs
    /// owned by `self.secret_key`; tx-sender can only re-sign inputs owned by the
    /// derived key.
    pub fn tx_sender_config(&self) -> clementine_tx_sender::config::TxSenderConfig {
        clementine_tx_sender::config::TxSenderConfig {
            network: self.protocol_paramset.network,
            secret_key: self.tx_sender_secret_key(),
            private_da_key: None,
            postgres: self.postgres.clone(),
            bitcoin_rpc: self.bitcoin_rpc.clone(),
            mempool: self.mempool.clone(),
            limits: self.tx_sender_limits.clone(),
            finality_depth: self.finality_depth,
            poll_delay_ms: TX_SENDER_POLL_DELAY.as_millis() as u64,
            wtxid_grind_test_mode: cfg!(test),
            jsonrpc: None,
        }
    }
}

// only needed for one test
#[cfg(test)]
impl PartialEq for BridgeConfig {
    fn eq(&self, other: &Self) -> bool {
        use secrecy::ExposeSecret;

        let all_eq = self.protocol_paramset == other.protocol_paramset
            && self.finality_depth == other.finality_depth
            && self.host == other.host
            && self.port == other.port
            && self.secret_key == other.secret_key
            && self.actor == other.actor
            && self.bitcoin_rpc.url == other.bitcoin_rpc.url
            && self.bitcoin_rpc.user.expose_secret() == other.bitcoin_rpc.user.expose_secret()
            && self.bitcoin_rpc.password.expose_secret()
                == other.bitcoin_rpc.password.expose_secret()
            && self.postgres.host == other.postgres.host
            && self.postgres.port == other.postgres.port
            && self.postgres.user.expose_secret() == other.postgres.user.expose_secret()
            && self.postgres.password.expose_secret() == other.postgres.password.expose_secret()
            && self.postgres.dbname == other.postgres.dbname
            && self.citrea_rpc_url == other.citrea_rpc_url
            && self.citrea_light_client_prover_url == other.citrea_light_client_prover_url
            && self.citrea_chain_id == other.citrea_chain_id
            && self.citrea_max_fee_per_gas == other.citrea_max_fee_per_gas
            && self.security_council == other.security_council
            && self.allowlist_keys == other.allowlist_keys
            && self.aggregator_xonly_pk == other.aggregator_xonly_pk
            && self.test_params == other.test_params
            && self.grpc == other.grpc
            && self.sp1_backend == other.sp1_backend;

        all_eq
    }
}

#[cfg(test)]
impl BridgeConfig {
    /// Finality depth of test nodes, below the regtest `max_confirmation_delay`.
    pub const DEFAULT_TEST_FINALITY_DEPTH: FinalityDepth = match FinalityDepth::new_const(5) {
        Some(depth) => depth,
        None => panic!("finality depth is at least 1"),
    };

    /// A local regtest config whose keys and passwords are public.
    pub fn default_regtest_config() -> Self {
        let secret_key =
            SecretKey::from_str("1111111111111111111111111111111111111111111111111111111111111111")
                .expect("known valid input");
        Self {
            protocol_paramset: Default::default(),
            finality_depth: Self::DEFAULT_TEST_FINALITY_DEPTH,
            host: "127.0.0.1".to_string(),
            port: 17000,

            secret_key,
            actor: ActorSettings::Operator(OperatorConfig::default()),

            bitcoin_rpc: BitcoinRpcConfig {
                url: "http://127.0.0.1:18443/wallet/admin".to_string(),
                user: "admin".to_string().into(),
                password: "admin".to_string().into(),
            },
            mempool: MempoolConfig::default(),
            postgres: PostgresConfig {
                host: "127.0.0.1".to_string(),
                port: 5432,
                user: "clementine".to_string().into(),
                password: "clementine".to_string().into(),
                dbname: "clementine".to_string(),
            },

            citrea_rpc_url: "".to_string(),
            citrea_light_client_prover_url: "".to_string(),
            citrea_chain_id: 5655,
            citrea_request_timeout: None,
            citrea_max_fee_per_gas: DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI,

            security_council: SecurityCouncil::new(
                vec![
                    XOnlyPublicKey::from_str(
                        "9ac20335eb38768d2052be1dbbc3c8f6178407458e51e6b4ad22f1d91758895b",
                    )
                    .expect("valid xonly"),
                    XOnlyPublicKey::from_str(
                        "5ab4689e400a4a160cf01cd44730845a54768df8547dcdf073d964f109f18c30",
                    )
                    .expect("valid xonly"),
                ],
                1,
            )
            .expect("valid security council"),

            allowlist_keys: Vec::new(),
            aggregator_xonly_pk: secret_key.x_only_public_key(&clementine_primitives::SECP).0,
            aggregator_verification_address: Some(
                alloy::primitives::Address::from_str("0x242fbec93465ce42b3d7c0e1901824a2697193fd")
                    .expect("valid address"),
            ),

            telemetry: Some(TelemetryConfig::default()),
            test_params: test::TestParams::default(),
            grpc: GrpcLimits::default(),
            tx_sender_limits: TxSenderLimits::default(),
            // CI jobs select the backend of a whole test run with `SP1_PROVER`.
            sp1_backend: Backend::from_env(bitcoin::Network::Regtest).expect("valid SP1_PROVER"),
        }
    }
}

// Re-export TelemetryConfig from clementine-config
pub use clementine_config::TelemetryConfig;

#[cfg(test)]
mod tests {
    use super::{
        ActorRole, ActorSettings, AggregatorConfig, BridgeConfig, EntityEndpoint, OperatorConfig,
        SignerConfig, WatchtowerConfig,
    };
    use crate::test::common::{
        test_citrea_secret_key, test_emergency_stop_encryption_public_key, test_xonly_pk,
    };
    use clementine_primitives::SECP;

    fn endpoint(byte: u8, port: u16) -> EntityEndpoint {
        EntityEndpoint {
            xonly_pk: test_xonly_pk(byte),
            url: format!("https://127.0.0.1:{port}"),
        }
    }

    #[test]
    fn derived_bitcoin_keys_are_deterministic_and_separated() {
        let config = BridgeConfig::default_regtest_config();
        let tx_sender_key = config.tx_sender_config().secret_key;
        let payout_key = config.payout_wallet_secret_key();

        assert_eq!(tx_sender_key, config.tx_sender_config().secret_key);
        assert_eq!(payout_key, config.payout_wallet_secret_key());
        assert_eq!(
            config.tx_sender_address(),
            crate::actor::Actor::new(tx_sender_key, config.protocol_paramset().network).address
        );
        assert_ne!(tx_sender_key, config.secret_key);
        assert_ne!(payout_key, config.secret_key);
        assert_ne!(payout_key, tx_sender_key);
    }

    #[test]
    fn validate_config() {
        let operator = |aggregator_endpoint, signer_endpoints| BridgeConfig {
            actor: ActorSettings::Operator(OperatorConfig {
                operator_withdrawal_fee_sats: bitcoin::Amount::from_sat(100_000),
                operator_fee_collector_address:
                    "bcrt1pvaua4gvvglk27al5trh337xz8l8zzhgzageky0xt0dgv64xee8tqwwvzmf"
                        .parse()
                        .expect("valid test address"),
                operator_collateral_funding_outpoint: Some(
                    "0000000000000000000000000000000000000000000000000000000000000000:0"
                        .parse()
                        .expect("valid test outpoint"),
                ),
                aggregator_endpoint,
                signer_endpoints,
                citrea_secret_key: None,
                hcp: crate::config::HcpConfig::default(),
                ..OperatorConfig::default()
            }),
            ..BridgeConfig::default_regtest_config()
        };
        let operator_config = operator(Some("http://127.0.0.1:17004".to_string()), vec![]);
        assert!(operator_config.validate_config(ActorRole::Operator).is_ok());

        let no_signature_peers_config = operator(None, vec![]);
        assert!(no_signature_peers_config
            .validate_config(ActorRole::Operator)
            .is_err());

        let signer_only_config = operator(Some(" ".to_string()), vec![endpoint(1, 17001)]);
        assert!(signer_only_config
            .validate_config(ActorRole::Operator)
            .is_ok());

        let mut own_key_signer = endpoint(1, 17001);
        own_key_signer.xonly_pk = operator_config.secret_key.x_only_public_key(&SECP).0;
        assert!(operator(None, vec![own_key_signer])
            .validate_config(ActorRole::Operator)
            .is_err());
    }

    #[test]
    fn watchtower_post_challenge_delay_confirms_before_challenge_timeout() {
        let watchtower = |post_challenge_delay| BridgeConfig {
            actor: ActorSettings::Watchtower(WatchtowerConfig {
                post_challenge_delay,
                ..WatchtowerConfig::default()
            }),
            ..BridgeConfig::default_regtest_config()
        };
        let paramset = BridgeConfig::default_regtest_config().protocol_paramset();
        let valid = |delay| {
            watchtower(delay)
                .validate_config(ActorRole::Watchtower)
                .is_ok()
        };
        let latest = paramset.challenge_timeout_timelock - paramset.max_confirmation_delay;

        assert_eq!(
            watchtower(None).post_challenge_delay(),
            paramset.default_post_challenge_delay()
        );
        assert_eq!(watchtower(Some(latest)).post_challenge_delay(), latest);
        assert!(valid(None));
        assert!(valid(Some(latest)));
        assert!(!valid(Some(latest + 1)));
    }

    #[test]
    fn signer_accepts_only_the_expected_active_operators() {
        let keys = |bytes: &[u8]| bytes.iter().copied().map(test_xonly_pk).collect::<Vec<_>>();
        assert!(SignerConfig::default()
            .validate_active_operators(&keys(&[1]))
            .is_ok());

        let pinned = SignerConfig {
            expected_active_operators: keys(&[1, 2]).into_iter().collect(),
        };
        assert!(pinned.validate_active_operators(&keys(&[2, 1])).is_ok());
        assert!(pinned.validate_active_operators(&keys(&[1])).is_err());
        assert!(pinned.validate_active_operators(&keys(&[1, 3])).is_err());
        assert!(pinned.validate_active_operators(&keys(&[1, 2, 3])).is_err());
        assert!(pinned.validate_active_operators(&keys(&[1, 2, 1])).is_err());
    }

    #[test]
    fn entity_endpoint_parses_pinned_key() {
        let key = test_xonly_pk(1);
        assert_eq!(
            format!(" {key}@https://127.0.0.1:17001 ").parse::<EntityEndpoint>(),
            Ok(endpoint(1, 17001))
        );
        assert!("https://127.0.0.1:17001".parse::<EntityEndpoint>().is_err());
        assert!("abcd@https://127.0.0.1:17001"
            .parse::<EntityEndpoint>()
            .is_err());
        assert!(format!("{key}@").parse::<EntityEndpoint>().is_err());
    }

    #[test]
    fn aggregator_rejects_shared_and_own_pinned_keys() {
        let aggregator = |signers, operators| BridgeConfig {
            actor: ActorSettings::Aggregator(AggregatorConfig {
                citrea_secret_key: test_citrea_secret_key(),
                signer_endpoints: signers,
                operator_endpoints: operators,
                watchtower_endpoints: vec![endpoint(3, 17003)],
                emergency_stop_encryption_public_key: test_emergency_stop_encryption_public_key(),
                deposit_concurrency: AggregatorConfig::DEFAULT_DEPOSIT_CONCURRENCY,
                deposit_operator_concurrency:
                    AggregatorConfig::DEFAULT_DEPOSIT_OPERATOR_CONCURRENCY,
            }),
            ..BridgeConfig::default_regtest_config()
        };
        let valid = |config: BridgeConfig| config.validate_config(ActorRole::Aggregator).is_ok();

        assert!(valid(aggregator(
            vec![endpoint(1, 17001)],
            vec![endpoint(2, 17002)]
        )));
        assert!(!valid(aggregator(
            vec![endpoint(1, 17001), endpoint(1, 17004)],
            vec![endpoint(2, 17002)]
        )));
        assert!(!valid(aggregator(
            vec![endpoint(1, 17001)],
            vec![endpoint(3, 17002)]
        )));

        let mut own_key_operator = endpoint(2, 17002);
        own_key_operator.xonly_pk = BridgeConfig::default_regtest_config()
            .secret_key
            .x_only_public_key(&SECP)
            .0;
        assert!(!valid(aggregator(
            vec![endpoint(1, 17001)],
            vec![own_key_operator]
        )));
    }
}
