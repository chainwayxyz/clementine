pub use clementine_config::{
    GarblingParams, ProtocolParamset, BLOCKS_PER_DAY, BLOCKS_PER_HALF_DAY, BLOCKS_PER_HOUR,
    BRIDGE_VERSION, CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN, DEVNET_PARAMSET, MAINNET_PARAMSET,
    REGTEST_PARAMSET, TESTNET4_PARAMSET, VSSS_BLOCK_SIZE,
};

pub fn paramset_for_env_network(
) -> Result<&'static ProtocolParamset, clementine_errors::BridgeError> {
    let name = clementine_config::env::read_required::<String>("NETWORK")?;
    ProtocolParamset::from_network_name(&name)
}
