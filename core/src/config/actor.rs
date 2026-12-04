//! Actor-specific configuration.

use super::protocol::ProtocolParamset;
use super::CitreaSecretKey;
use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, OutPoint, XOnlyPublicKey};
use clementine_config::env::{read_optional, read_required};
use clementine_errors::BridgeError;
use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::str::FromStr;

/// Header-chain prover settings used by operators and watchtowers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HcpConfig {
    /// Initial header chain proof receipt's file path.
    pub header_chain_proof_path: Option<PathBuf>,
}

impl HcpConfig {
    /// Reads HCP settings from environment variables, using defaults for omitted values.
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            header_chain_proof_path: read_optional::<String>("HEADER_CHAIN_PROOF_PATH")?
                .map(PathBuf::from),
        })
    }
}

/// An entity's gRPC endpoint and the x-only key it must present over TLS.
///
/// Configured as `xonly_pk@endpoint`, split at the first `@`, because the endpoint URL already
/// uses `:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityEndpoint {
    pub xonly_pk: XOnlyPublicKey,
    pub url: String,
}

impl FromStr for EntityEndpoint {
    type Err = String;

    fn from_str(entry: &str) -> Result<Self, Self::Err> {
        let (xonly_pk, url) = entry
            .split_once('@')
            .ok_or_else(|| format!("expected xonly_pk@endpoint, got {entry}"))?;
        let xonly_pk = xonly_pk
            .trim()
            .parse()
            .map_err(|e| format!("invalid x-only public key in {entry}: {e}"))?;
        let url = url.trim();
        if url.is_empty() {
            return Err(format!("missing endpoint in {entry}"));
        }
        Ok(Self {
            xonly_pk,
            url: url.to_owned(),
        })
    }
}

fn default_end_round_after_num_kickoffs() -> usize {
    1
}

/// Configuration used only by operators.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorConfig {
    /// Operator's fee for withdrawal, in satoshis.
    ///
    /// This is the minimum reward the operator accepts for a withdrawal. The
    /// operator pays the payout CPFP fee from its own funds and the
    /// profitability check does not subtract it, so this value must be
    /// substantially higher than any realistic payout fee.
    pub operator_withdrawal_fee_sats: Amount,
    /// Address that receives the operator's payout fee/change output.
    pub operator_fee_collector_address: Address<NetworkUnchecked>,
    /// Own operator's collateral funding outpoint. Generated automatically when omitted outside mainnet.
    pub operator_collateral_funding_outpoint: Option<OutPoint>,
    /// Aggregator endpoint used to fetch deposit signatures.
    pub aggregator_endpoint: Option<String>,
    /// Signer endpoints used as a fallback for deposit signatures.
    pub signer_endpoints: Vec<EntityEndpoint>,
    /// Optional EVM key for submitting completed garbled setups to Citrea.
    pub citrea_secret_key: Option<CitreaSecretKey>,
    /// Header-chain prover settings.
    pub hcp: HcpConfig,
    /// Number of kickoff spends after which the operator should end the current round.
    ///
    /// A value above the regular kickoffs per round makes the operator open a round's extended
    /// round once a kickoff request finds every regular kickoff connector taken. The round still
    /// ends once all of its kickoff connectors are spent.
    pub end_round_after_num_kickoffs: usize,
}

impl OperatorConfig {
    /// Whether a round opens its extended round when a kickoff request finds no free regular
    /// kickoff connector, which it does when more kickoffs are wanted before EndRound than a
    /// round has regular kickoff connectors.
    pub fn opens_extended_round(&self, paramset: &ProtocolParamset) -> bool {
        self.end_round_after_num_kickoffs > paramset.num_kickoffs_per_round
    }

    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            operator_withdrawal_fee_sats: Amount::from_sat(read_required::<u64>(
                "OPERATOR_WITHDRAWAL_FEE_SATS",
            )?),
            operator_fee_collector_address: read_required("OPERATOR_FEE_COLLECTOR_ADDRESS")?,
            operator_collateral_funding_outpoint: read_optional(
                "OPERATOR_COLLATERAL_FUNDING_OUTPOINT",
            )?,
            aggregator_endpoint: read_optional::<String>("AGGREGATOR_ENDPOINT")?
                .and_then(normalize_endpoint),
            signer_endpoints: read_optional_endpoints("SIGNER_ENDPOINTS")?,
            citrea_secret_key: read_optional("CITREA_SECRET_KEY")?,
            hcp: HcpConfig::from_env()?,
            end_round_after_num_kickoffs: read_optional::<usize>("END_ROUND_AFTER_NUM_KICKOFFS")?
                .unwrap_or_else(default_end_round_after_num_kickoffs),
        })
    }
}

impl Default for OperatorConfig {
    fn default() -> Self {
        Self {
            operator_withdrawal_fee_sats: Amount::from_sat(100_000),
            operator_fee_collector_address:
                "bcrt1pvaua4gvvglk27al5trh337xz8l8zzhgzageky0xt0dgv64xee8tqwwvzmf"
                    .parse()
                    .expect("valid default operator fee collector address"),
            operator_collateral_funding_outpoint: None,
            aggregator_endpoint: None,
            signer_endpoints: Vec::new(),
            citrea_secret_key: None,
            hcp: HcpConfig::default(),
            end_round_after_num_kickoffs: default_end_round_after_num_kickoffs(),
        }
    }
}

/// Configuration used only by aggregators.
#[derive(Debug, Clone, PartialEq)]
pub struct AggregatorConfig {
    /// EVM key used to submit Citrea transactions.
    pub citrea_secret_key: CitreaSecretKey,
    /// Signer endpoints.
    pub signer_endpoints: Vec<EntityEndpoint>,
    /// Operator endpoints.
    pub operator_endpoints: Vec<EntityEndpoint>,
    /// Watchtower endpoints.
    pub watchtower_endpoints: Vec<EntityEndpoint>,
    /// X25519 public key used to encrypt the emergency stop message.
    pub emergency_stop_encryption_public_key: [u8; 32],
    /// Accepted deposits the deposit worker signs at the same time.
    pub deposit_concurrency: NonZeroUsize,
    /// Operators whose reimbursement signatures one deposit collects at the same time.
    pub deposit_operator_concurrency: NonZeroUsize,
}

impl AggregatorConfig {
    pub const DEFAULT_DEPOSIT_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(2).unwrap();
    pub const DEFAULT_DEPOSIT_OPERATOR_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(10).unwrap();

    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            citrea_secret_key: read_required("CITREA_SECRET_KEY")?,
            signer_endpoints: read_required_endpoints("SIGNER_ENDPOINTS")?,
            operator_endpoints: read_required_endpoints("OPERATOR_ENDPOINTS")?,
            watchtower_endpoints: read_required_endpoints("WATCHTOWER_ENDPOINTS")?,
            deposit_concurrency: read_optional("DEPOSIT_CONCURRENCY")?
                .unwrap_or(Self::DEFAULT_DEPOSIT_CONCURRENCY),
            deposit_operator_concurrency: read_optional("DEPOSIT_OPERATOR_CONCURRENCY")?
                .unwrap_or(Self::DEFAULT_DEPOSIT_OPERATOR_CONCURRENCY),
            emergency_stop_encryption_public_key: {
                let key = read_required::<String>("EMERGENCY_STOP_ENCRYPTION_PUBLIC_KEY")?;
                let bytes = hex::decode(&key).map_err(|error| {
                    BridgeError::EnvVarMalformed(
                        "EMERGENCY_STOP_ENCRYPTION_PUBLIC_KEY",
                        error.to_string(),
                    )
                })?;
                bytes.try_into().map_err(|_| {
                    BridgeError::EnvVarMalformed(
                        "EMERGENCY_STOP_ENCRYPTION_PUBLIC_KEY",
                        "expected a 32-byte hexadecimal key".to_string(),
                    )
                })?
            },
        })
    }
}

/// Configuration used only by signers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerConfig {
    /// Active operator keys the signer expects ClementineActors to report, in any order.
    ///
    /// When set, the signer refuses to sign if the Citrea RPC reports another active operator
    /// set, so a hijacked RPC cannot change which operators deposits are signed for. When empty,
    /// the signer uses the set the RPC reports.
    pub expected_active_operators: BTreeSet<XOnlyPublicKey>,
}

impl SignerConfig {
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            expected_active_operators: super::env::read_optional_keys("EXPECTED_ACTIVE_OPERATORS")?
                .into_iter()
                .collect(),
        })
    }

    /// Rejects `active_operators` read from ClementineActors unless they are the
    /// [`Self::expected_active_operators`], in any order and each reported once.
    pub fn validate_active_operators(
        &self,
        active_operators: &[XOnlyPublicKey],
    ) -> Result<(), BridgeError> {
        if self.expected_active_operators.is_empty() {
            return Ok(());
        }
        let actual: BTreeSet<_> = active_operators.iter().copied().collect();
        if actual.len() != active_operators.len() || actual != self.expected_active_operators {
            return Err(BridgeError::ConfigError(format!(
                "ClementineActors active operators do not match config: config={:?}, got={active_operators:?}",
                self.expected_active_operators
            )));
        }
        Ok(())
    }
}

/// Configuration used only by watchtowers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WatchtowerConfig {
    /// Optional EVM key for submitting completed garbled setups to Citrea.
    pub citrea_secret_key: Option<CitreaSecretKey>,
    /// Header-chain prover settings.
    pub hcp: HcpConfig,
    /// Blocks after FreezeRound before the watchtower proves and sends PostChallenge. A later
    /// PostChallenge commits more total work, which a dishonest operator's chain must exceed.
    /// Off-chain: no script enforces it. Defaults to
    /// `challenge_timeout_timelock - max_confirmation_delay - proving_time`, see
    /// [`ProtocolParamset::default_post_challenge_delay`] and [`Self::post_challenge_delay`].
    pub post_challenge_delay: Option<u16>,
}

impl WatchtowerConfig {
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            citrea_secret_key: read_optional("CITREA_SECRET_KEY")?,
            hcp: HcpConfig::from_env()?,
            post_challenge_delay: read_optional("POST_CHALLENGE_DELAY")?,
        })
    }

    /// Blocks after FreezeRound before the watchtower sends PostChallenge.
    pub fn post_challenge_delay(&self, paramset: &ProtocolParamset) -> u16 {
        self.post_challenge_delay
            .unwrap_or_else(|| paramset.default_post_challenge_delay())
    }
}

/// Available actor types that can be run as services
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ActorRole {
    Signer,
    Operator,
    Aggregator,
    Watchtower,
}

impl std::fmt::Display for ActorRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Signer => "signer",
            Self::Operator => "operator",
            Self::Aggregator => "aggregator",
            Self::Watchtower => "watchtower",
        })
    }
}

/// The configuration for the actor selected by the CLI command.
#[derive(Debug, Clone, PartialEq)]
pub enum ActorSettings {
    Operator(OperatorConfig),
    Aggregator(AggregatorConfig),
    Signer(SignerConfig),
    Watchtower(WatchtowerConfig),
}

impl ActorSettings {
    pub fn from_env(actor: ActorRole) -> Result<Self, BridgeError> {
        Ok(match actor {
            ActorRole::Operator => Self::Operator(OperatorConfig::from_env()?),
            ActorRole::Aggregator => Self::Aggregator(AggregatorConfig::from_env()?),
            ActorRole::Signer => Self::Signer(SignerConfig::from_env()?),
            ActorRole::Watchtower => Self::Watchtower(WatchtowerConfig::from_env()?),
        })
    }

    pub fn actor(&self) -> ActorRole {
        match self {
            Self::Operator(_) => ActorRole::Operator,
            Self::Aggregator(_) => ActorRole::Aggregator,
            Self::Signer(_) => ActorRole::Signer,
            Self::Watchtower(_) => ActorRole::Watchtower,
        }
    }

    /// Validates the actor-specific settings of a node whose own key is `own_xonly_pk`.
    pub fn validate(
        &self,
        own_xonly_pk: XOnlyPublicKey,
        paramset: &ProtocolParamset,
    ) -> Result<(), BridgeError> {
        let actor = self.actor();
        let mut errors = Vec::new();

        match self {
            Self::Operator(config) => {
                if config.aggregator_endpoint.is_none() && config.signer_endpoints.is_empty() {
                    errors.push(
                        "operator requires aggregator_endpoint or at least one signer_endpoint entry to fetch deposit signatures"
                            .to_string(),
                    );
                }
                check_pinned_keys(
                    own_xonly_pk,
                    &[("signer", &config.signer_endpoints)],
                    &mut errors,
                );
            }
            Self::Aggregator(config) => {
                if config.signer_endpoints.is_empty() {
                    errors.push("signer_endpoints must not be empty".to_string());
                }
                if config.operator_endpoints.is_empty() {
                    errors.push("operator_endpoints must not be empty".to_string());
                }
                if config.watchtower_endpoints.is_empty() {
                    errors.push("watchtower_endpoints must not be empty".to_string());
                }
                check_pinned_keys(
                    own_xonly_pk,
                    &[
                        ("signer", &config.signer_endpoints),
                        ("operator", &config.operator_endpoints),
                        ("watchtower", &config.watchtower_endpoints),
                    ],
                    &mut errors,
                );
            }
            Self::Watchtower(config) => {
                // PostChallenge must confirm before ChallengeTimeout opens (C1 in
                // `docs/timelocks.md`). `max_confirmation_delay` covers the finality wait before
                // the deadline fires.
                let delay = u32::from(config.post_challenge_delay(paramset));
                if delay + u32::from(paramset.max_confirmation_delay)
                    > u32::from(paramset.challenge_timeout_timelock)
                {
                    errors.push(format!(
                        "post_challenge_delay {delay} plus max_confirmation_delay {} exceeds challenge_timeout_timelock {}",
                        paramset.max_confirmation_delay, paramset.challenge_timeout_timelock
                    ));
                }
            }
            Self::Signer(_) => {}
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(BridgeError::ConfigError(format!(
                "Invalid configuration for {actor:?}: {}",
                errors.join("; ")
            )))
        }
    }
}

/// Records an error for every endpoint pinned to `own_xonly_pk` and for every key pinned to more
/// than one endpoint, within one role or across `roles`. Each key must name one entity, because
/// nodes tell callers apart only by key and this node's own key is its owner
/// ([`CallerIdentity::Owner`](crate::rpc::access::CallerIdentity::Owner)).
fn check_pinned_keys(
    own_xonly_pk: XOnlyPublicKey,
    roles: &[(&str, &[EntityEndpoint])],
    errors: &mut Vec<String>,
) {
    let mut pinned = HashMap::new();
    for &(role, endpoints) in roles {
        for endpoint in endpoints {
            if endpoint.xonly_pk == own_xonly_pk {
                errors.push(format!(
                    "{role} endpoint {} is pinned to this node's own key",
                    endpoint.url
                ));
            }
            if let Some((other_role, other_url)) =
                pinned.insert(endpoint.xonly_pk, (role, &endpoint.url))
            {
                errors.push(format!(
                    "key {} is pinned to {other_role} endpoint {other_url} and {role} endpoint {}",
                    endpoint.xonly_pk, endpoint.url
                ));
            }
        }
    }
}

fn read_optional_endpoints(name: &'static str) -> Result<Vec<EntityEndpoint>, BridgeError> {
    Ok(read_optional::<String>(name)?
        .map(|value| parse_endpoints(name, &value))
        .transpose()?
        .unwrap_or_default())
}

fn normalize_endpoint(endpoint: String) -> Option<String> {
    let endpoint = endpoint.trim();
    (!endpoint.is_empty()).then(|| endpoint.to_owned())
}

fn read_required_endpoints(name: &'static str) -> Result<Vec<EntityEndpoint>, BridgeError> {
    let endpoints = parse_endpoints(name, &read_required::<String>(name)?)?;
    if endpoints.is_empty() {
        return Err(BridgeError::EnvVarMalformed(
            name,
            "expected at least one endpoint".to_string(),
        ));
    }
    Ok(endpoints)
}

/// Parses comma-separated `xonly_pk@endpoint` entries.
fn parse_endpoints(name: &'static str, value: &str) -> Result<Vec<EntityEndpoint>, BridgeError> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse()
                .map_err(|error| BridgeError::EnvVarMalformed(name, error))
        })
        .collect()
}
