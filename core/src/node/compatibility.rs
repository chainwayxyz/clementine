//! # Compatibility Module
//! This module contains the logic for checking compatibility between actors in the system.

use eyre::Context;
use semver::VersionReq;

use crate::config::BridgeConfig;
use crate::config::SecurityCouncil;
use crate::proto::CompatibilityParamsRpc;
use bitcoin::Network;
use clementine_errors::BridgeError;

/// Actor compatibility identity: network, security council, Citrea chain ID, and crate version.
///
/// Protocol paramsets are embedded per network, so this type does not carry the
/// paramset itself. A paramset change must bump crate semver so mixed binaries
/// fail this check.
#[derive(Clone, Debug)]
pub struct CompatibilityParams {
    pub network: Network,
    pub security_council: SecurityCouncil,
    pub citrea_chain_id: u32,
    pub clementine_version: String,
}

impl std::fmt::Display for CompatibilityParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CompatibilityParams {{\n  network: {},\n  security_council: {:?},\n  citrea_chain_id: {},\n  clementine_version: {}\n}}",
            self.network,
            self.security_council,
            self.citrea_chain_id,
            self.clementine_version,
        )
    }
}

impl CompatibilityParams {
    /// The parameters this build reports for `config`.
    pub fn from_config(config: &BridgeConfig) -> Self {
        CompatibilityParams {
            network: config.protocol_paramset.network,
            security_council: config.security_council.clone(),
            citrea_chain_id: config.citrea_chain_id,
            clementine_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Returns an error with reason if not compatible, otherwise returns Ok(())
    ///
    /// Network, security council, and Citrea chain ID must match exactly.
    /// Clementine versions use caret matching (`^`): different patch versions
    /// are allowed. Protocol-incompatible paramset changes must bump semver so
    /// this check rejects mixed binaries.
    pub fn is_compatible(&self, other: &CompatibilityParams) -> Result<(), BridgeError> {
        let mut reasons = Vec::new();
        if self.network != other.network {
            reasons.push(format!(
                "Network mismatch: self={}, other={}",
                self.network, other.network
            ));
        }
        if self.security_council != other.security_council {
            reasons.push(format!(
                "Security council mismatch: self={:?}, other={:?}",
                self.security_council, other.security_council
            ));
        }
        if self.citrea_chain_id != other.citrea_chain_id {
            reasons.push(format!(
                "Citrea chain ID mismatch: self={}, other={}",
                self.citrea_chain_id, other.citrea_chain_id
            ));
        }
        if std::env::var("DISABLE_VERSION_CHECK")
            .ok()
            .map(|x| x.to_lowercase())
            .filter(|x| x == "1" || x == "true" || x == "yes")
            .is_none()
        {
            let own_version =
                semver::Version::parse(&self.clementine_version).wrap_err(format!(
                    "Failed to parse own Clementine version {}",
                    self.clementine_version
                ))?;
            let other_version =
                semver::Version::parse(&other.clementine_version).wrap_err(format!(
                    "Failed to parse other Clementine version {}",
                    other.clementine_version
                ))?;
            let min_version = std::cmp::min(&own_version, &other_version);
            let max_version = std::cmp::max(&own_version, &other_version);
            let version_req =
            VersionReq::parse(&format!("^{min_version}")).wrap_err(format!(
                "Failed to parse version requirement for Clementine version mismatch: self={own_version:?}, other={other_version:?}",
            ))?;
            if !version_req.matches(max_version) {
                reasons.push(format!(
                    "Clementine version mismatch: self={own_version:?}, other={other_version:?}",
                ));
            }
        } else {
            tracing::warn!("Version check is disabled");
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(BridgeError::ClementineNotCompatible(reasons.join(", ")))
        }
    }

    /// Compares against several identified peers, reporting every incompatible one.
    pub fn is_compatible_with_all(
        &self,
        others: Vec<(String, CompatibilityParams)>,
    ) -> Result<(), BridgeError> {
        let mut reasons = Vec::new();
        for (id, params) in others {
            if let Err(e) = self.is_compatible(&params) {
                reasons.push(format!("{id}: {e}"));
            }
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(BridgeError::ClementineNotCompatible(reasons.join(", ")))
        }
    }
}

impl TryFrom<CompatibilityParams> for CompatibilityParamsRpc {
    type Error = eyre::Report;

    fn try_from(params: CompatibilityParams) -> Result<Self, Self::Error> {
        Ok(CompatibilityParamsRpc {
            network: params.network.to_string(),
            security_council: Some(params.security_council.into()),
            citrea_chain_id: params.citrea_chain_id,
            clementine_version: params.clementine_version,
        })
    }
}

impl TryFrom<CompatibilityParamsRpc> for CompatibilityParams {
    type Error = eyre::Report;

    fn try_from(params: CompatibilityParamsRpc) -> Result<Self, Self::Error> {
        let network = params
            .network
            .parse::<Network>()
            .wrap_err("Failed to parse network")?;
        Ok(CompatibilityParams {
            network,
            security_council: params
                .security_council
                .ok_or_else(|| eyre::eyre!("security council is required"))?
                .try_into()
                .wrap_err("Failed to parse security council")?,
            citrea_chain_id: params.citrea_chain_id,
            clementine_version: params.clementine_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        proto::{entity_data_with_id::DataResult, Empty},
        test::common::{
            citrea::MockCitreaClient, create_actors, create_regtest_rpc,
            create_test_config_with_thread_name,
        },
    };
    use bitcoin::XOnlyPublicKey;
    use std::str::FromStr;

    #[test]
    fn test_params_from_config() {
        let config = BridgeConfig::default_regtest_config();

        let params = CompatibilityParams::from_config(&config);

        assert_eq!(params.network, config.protocol_paramset.network);
        assert_eq!(params.security_council, config.security_council);
        assert_eq!(params.citrea_chain_id, config.citrea_chain_id);
        assert_eq!(
            params.clementine_version,
            env!("CARGO_PKG_VERSION").to_string()
        );
    }

    #[test]
    fn test_is_compatible_with_all_success() {
        let own = CompatibilityParams::from_config(&BridgeConfig::default_regtest_config());

        let others = vec![
            ("aggregator".to_string(), own.clone()),
            ("signer".to_string(), own.clone()),
        ];
        assert!(own.is_compatible_with_all(others).is_ok());
    }

    #[test]
    fn test_is_compatible_with_all_failure() {
        let own = CompatibilityParams::from_config(&BridgeConfig::default_regtest_config());

        let mut other = own.clone();
        other.citrea_chain_id += 1;
        other.security_council = create_test_security_council_different();

        let result = own.is_compatible_with_all(vec![("signer-1".to_string(), other)]);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("signer-1:"));
        assert!(msg.contains("Citrea chain ID mismatch"));
        assert!(msg.contains("Security council mismatch"));
    }

    #[tokio::test]
    async fn test_get_compatibility_data_from_entities() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let actors = create_actors::<MockCitreaClient>(&config).await;
        let mut aggregator = actors.get_aggregator();
        let entity_comp_data = aggregator
            .get_compatibility_data_from_entities(Empty {})
            .await
            .unwrap()
            .into_inner();

        tracing::info!("Entity compatibility data: {:?}", entity_comp_data);

        let mut errors = Vec::new();
        for entity in entity_comp_data.entities_compatibility_data {
            let data = entity.data_result.unwrap();
            match data {
                DataResult::Data(_) => {}
                DataResult::Error(err) => {
                    errors.push(format!(
                        "Entity {:?} returned an error: {:?}",
                        entity.entity_id.unwrap(),
                        err
                    ));
                }
            }
        }
        if !errors.is_empty() {
            panic!("Errors: {}", errors.join(", "));
        }
    }

    fn create_test_security_council() -> SecurityCouncil {
        SecurityCouncil::new(
            vec![
                XOnlyPublicKey::from_str(
                    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                )
                .unwrap(),
                XOnlyPublicKey::from_str(
                    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                )
                .unwrap(),
            ],
            1,
        )
        .unwrap()
    }

    fn create_test_security_council_different() -> SecurityCouncil {
        SecurityCouncil::new(
            vec![
                XOnlyPublicKey::from_str(
                    "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                )
                .unwrap(),
                XOnlyPublicKey::from_str(
                    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                )
                .unwrap(),
            ],
            2,
        )
        .unwrap()
    }

    fn create_test_compatibility_params(version: &str) -> CompatibilityParams {
        CompatibilityParams {
            network: Network::Regtest,
            security_council: create_test_security_council(),
            citrea_chain_id: 1234,
            clementine_version: version.to_string(),
        }
    }

    #[test]
    fn test_compatible_identical_params() {
        let params1 = create_test_compatibility_params("1.2.3");
        let params2 = create_test_compatibility_params("1.2.3");

        assert!(params1.is_compatible(&params2).is_ok());
    }

    #[test]
    fn test_compatible_different_patch_versions() {
        let params1 = create_test_compatibility_params("1.2.3");
        let params2 = create_test_compatibility_params("1.2.5");

        assert!(params1.is_compatible(&params2).is_ok());
    }

    #[test]
    fn test_incompatible_different_citrea_chain_id() {
        let params1 = create_test_compatibility_params("1.2.3");
        let mut params2 = create_test_compatibility_params("1.2.3");
        params2.citrea_chain_id = 5678;

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Citrea chain ID mismatch"));
    }

    #[test]
    fn test_incompatible_different_network() {
        let params1 = create_test_compatibility_params("1.2.3");
        let mut params2 = create_test_compatibility_params("1.2.3");
        params2.network = Network::Testnet4;

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Network mismatch"));
    }

    #[test]
    fn test_incompatible_different_security_council() {
        let params1 = create_test_compatibility_params("1.2.3");
        let mut params2 = create_test_compatibility_params("1.2.3");
        params2.security_council = create_test_security_council_different();

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Security council mismatch"));
    }

    #[test]
    fn test_incompatible_multiple_reasons() {
        let params1 = create_test_compatibility_params("1.2.3");
        let mut params2 = create_test_compatibility_params("2.0.0");
        params2.citrea_chain_id = 5678;
        params2.security_council = create_test_security_council_different();

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Security council mismatch"));
        assert!(err_msg.contains("Citrea chain ID mismatch"));
        assert!(err_msg.contains("Clementine version mismatch"));
    }

    #[test]
    fn test_invalid_version_format_self() {
        let params1 = create_test_compatibility_params("invalid-version");
        let params2 = create_test_compatibility_params("1.2.3");

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_version_format_other() {
        let params1 = create_test_compatibility_params("1.2.3");
        let params2 = create_test_compatibility_params("not-a-version");

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
    }

    #[test]
    fn test_version_with_build_metadata() {
        let params1 = create_test_compatibility_params("1.2.3+build123");
        let params2 = create_test_compatibility_params("1.2.5+build456");

        // Build metadata should be ignored, and patch versions can differ
        assert!(params1.is_compatible(&params2).is_ok());
    }

    #[test]
    fn test_compatibility_params_to_rpc_conversion() {
        let params = create_test_compatibility_params("1.2.3");

        let rpc_params: CompatibilityParamsRpc = params.clone().try_into().unwrap();

        assert_eq!(rpc_params.citrea_chain_id, 1234);
        assert_eq!(rpc_params.clementine_version, params.clementine_version);
        assert!(!rpc_params.network.is_empty());
        assert!(rpc_params.security_council.is_some());
    }

    #[test]
    fn test_compatibility_params_rpc_parsing() {
        let params = create_test_compatibility_params("1.2.3");

        let rpc_params: CompatibilityParamsRpc = params.clone().try_into().unwrap();
        let params_back: CompatibilityParams = rpc_params.try_into().unwrap();

        assert_eq!(params.network, params_back.network);
        assert_eq!(params.security_council, params_back.security_council);
        assert_eq!(params.citrea_chain_id, params_back.citrea_chain_id);
        assert_eq!(params.clementine_version, params_back.clementine_version);
    }

    #[test]
    fn test_version_compatibility_rules() {
        // Create two sets of compatible params
        let params1 = create_test_compatibility_params("1.2.3");
        let params2 = create_test_compatibility_params("1.2.5");
        let params3 = create_test_compatibility_params("1.3.7");
        let params4 = create_test_compatibility_params("2.0.1");

        // Test the is_compatible method on the params
        let result = params1.is_compatible(&params2);
        assert!(result.is_ok());
        let result = params1.is_compatible(&params3);
        assert!(result.is_ok());
        let result = params1.is_compatible(&params4);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Clementine version mismatch"));

        let params5 = create_test_compatibility_params("0.6.8");
        let params6 = create_test_compatibility_params("0.6.7");
        let params7 = create_test_compatibility_params("0.7.0");

        let result = params5.is_compatible(&params6);
        assert!(result.is_ok());
        let result = params5.is_compatible(&params7);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Clementine version mismatch"));
    }

    #[test]
    fn test_chain_id_and_version_mismatch_both_reported() {
        let params1 = create_test_compatibility_params("1.2.3");
        let mut params2 = create_test_compatibility_params("2.0.0");
        params2.citrea_chain_id = 9999;

        let result = params1.is_compatible(&params2);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Citrea chain ID mismatch"));
        assert!(err_msg.contains("Clementine version mismatch"));
    }
}
