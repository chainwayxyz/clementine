//! Note to developer: Guard the new integration test files with the
//! `#[cfg(feature = "integration-tests")]` attribute (see #testing-clementine
//! in [`super`]).

mod bitcoin_rpc;
pub mod common;
#[cfg(feature = "integration-tests")]
mod deposit_and_withdraw_e2e_mock;
#[cfg(feature = "integration-tests")]
mod deposit_signing_benchmark;
#[cfg(feature = "integration-tests")]
mod reorg;

mod rpc;

#[cfg(feature = "integration-tests")]
mod rpc_auth;
#[cfg(feature = "integration-tests")]
mod taproot;

#[cfg(feature = "integration-tests")]
mod withdraw;

mod sign;

#[cfg(feature = "integration-tests")]
mod citrea_e2e_tests;

#[cfg(feature = "integration-tests")]
mod txsender;

/// Citrea image for e2e tests.
pub const CITREA_E2E_DOCKER_IMAGE: &str =
    "chainwayxyz/citrea-test:0c2e39c32cd91726f3ef30b7f79df66cb620dbf7";

pub const E2E_BITCOIN_DOCKER_IMAGE: &str = "bitcoin/bitcoin:32.1";

/// Bitcoin node config for E2E tests: the indexes and RPC access Clementine needs, plus
/// `extra_args`.
pub fn e2e_bitcoin_config(extra_args: Vec<&'static str>) -> citrea_e2e::config::BitcoinConfig {
    let mut args = vec![
        "-txindex=1",
        "-txospenderindex=1",
        "-fallbackfee=0.000001",
        "-rpcallowip=0.0.0.0/0",
        // Core 32 serves 16 RPC clients by default. The test actors keep more connections open,
        // and the extra clients wait until Core drops an idle one after 30 s.
        "-rpcmaxconnections=512",
        // The datadir is temporary, so wallets need not wait for disk syncs.
        "-unsafesqlitesync=1",
    ];
    args.extend(extra_args);
    citrea_e2e::config::BitcoinConfig {
        extra_args: args,
        docker_image: Some(E2E_BITCOIN_DOCKER_IMAGE.to_string()),
        ..Default::default()
    }
}

/// Runs an e2e test case with Citrea and Bitcoin Core in Docker.
#[cfg(feature = "integration-tests")]
pub fn e2e_citrea_config(
    config: citrea_e2e::config::TestCaseConfig,
) -> citrea_e2e::config::TestCaseConfig {
    static INIT_CITREA_IMAGE: std::sync::Once = std::sync::Once::new();
    INIT_CITREA_IMAGE.call_once(|| {
        if !std::env::var("CITREA_DOCKER_IMAGE").is_ok_and(|value| !value.is_empty()) {
            std::env::set_var("CITREA_DOCKER_IMAGE", CITREA_E2E_DOCKER_IMAGE);
        }
    });
    citrea_e2e::config::TestCaseConfig {
        docker: citrea_e2e::config::TestCaseDockerConfig {
            bitcoin: true,
            citrea: true,
        },
        ..config
    }
}
