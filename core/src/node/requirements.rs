//! Startup checks of the configuration against the connected Bitcoin node.

use crate::config::BridgeConfig;
use crate::header_chain::HeaderChainProver;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;

/// Check general requirements for the configuration irrespective of the network.
pub async fn check_general_requirements(config: &BridgeConfig) -> Result<(), BridgeError> {
    // check genesis state hash
    let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
        .await
        .wrap_err("Failed to connect to Bitcoin RPC while checking general requirements")?;

    let genesis_chain_state = HeaderChainProver::get_chain_state_from_height(
        &rpc,
        config.protocol_paramset().genesis_height.into(),
        config.protocol_paramset().network,
    )
    .await
    .wrap_err("Failed to get genesis chain state while checking general requirements")?;

    let mut reasons = Vec::new();

    if let Err(e) = rpc.ensure_bitcoin_core_v31_or_newer().await {
        reasons.push(format!("Bitcoin Core v31.0+ is required: {e}"));
    }
    if let Err(e) = rpc.ensure_required_indexes_available().await {
        reasons.push(format!(
            "Bitcoin Core txindex and txospenderindex are required: {e}"
        ));
    }

    if genesis_chain_state.to_hash() != config.protocol_paramset().genesis_chain_state_hash {
        reasons.push(format!(
            "Genesis chain state hash mismatch, state hash generated from Bitcoin RPC ({}) does not match value in config ({})",
            hex::encode(genesis_chain_state.to_hash()),
            hex::encode(config.protocol_paramset().genesis_chain_state_hash)
        ));
    }

    if let Err(error) = config
        .finality_depth
        .validate_for(config.protocol_paramset())
    {
        reasons.push(error.to_string());
    }

    // With SP1's `profiling` feature, this makes SP1 write a Gecko profile of guest execution.
    if std::env::var_os("TRACE_FILE").is_some() {
        reasons.push("TRACE_FILE is set, which enables SP1's instruction profiler".to_string());
    }

    if !reasons.is_empty() {
        return Err(BridgeError::ConfigError(format!(
            "Invalid configuration due to: {}",
            reasons.join(" - ")
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_general_requirements;
    use crate::config::protocol::REGTEST_PARAMSET;

    #[tokio::test]
    async fn test_check_general_requirements_ok() {
        use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};

        let mut config = create_test_config_with_thread_name().await;
        // Point config to an isolated regtest bitcoind
        let _regtest = create_regtest_rpc(&mut config).await;

        // Should pass with proper paramset and node
        check_general_requirements(&config)
            .await
            .expect("general requirements should pass on regtest");
    }

    #[tokio::test]
    async fn test_check_general_requirements_multiple_errors() {
        use crate::test::common::{create_regtest_rpc, create_test_config_with_thread_name};

        // Paramset that intentionally violates multiple constraints to aggregate errors
        pub const BAD_PARAMSET: crate::config::protocol::ProtocolParamset =
            crate::config::protocol::ProtocolParamset {
                // Force hash mismatch
                genesis_chain_state_hash: [1u8; 32],
                ..REGTEST_PARAMSET
            };

        let mut config = create_test_config_with_thread_name().await;
        // Use regtest node but set wrong/invalid paramset values to trigger multiple errors
        let _regtest = create_regtest_rpc(&mut config).await;
        config.protocol_paramset = &BAD_PARAMSET;
        // Leaves no time to confirm a transaction
        config.finality_depth =
            clementine_config::FinalityDepth::new(u32::from(BAD_PARAMSET.max_confirmation_delay))
                .unwrap();

        let res = check_general_requirements(&config).await;
        assert!(res.is_err());
        let err = format!("{}", res.unwrap_err());
        assert!(
            err.contains("Genesis chain state hash"),
            "unexpected error: {err}"
        );
        assert!(err.contains("Finality depth"), "unexpected error: {err}");
    }
}
