#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitcoinNetwork {
    Regtest,
    Signet,
    Testnet4,
    Mainnet,
}

pub const BITCOIN_NETWORK: BitcoinNetwork = {
    match option_env!("BITCOIN_NETWORK") {
        Some(network) if matches!(network.as_bytes(), b"regtest") => BitcoinNetwork::Regtest,
        Some(network) if matches!(network.as_bytes(), b"signet") => BitcoinNetwork::Signet,
        Some(network) if matches!(network.as_bytes(), b"testnet4") => BitcoinNetwork::Testnet4,
        Some(network) if matches!(network.as_bytes(), b"mainnet") => BitcoinNetwork::Mainnet,
        None => BitcoinNetwork::Mainnet,
        _ => panic!("Unsupported BITCOIN_NETWORK environment variable"),
    }
};

pub fn is_mainnet() -> bool {
    matches!(BITCOIN_NETWORK, BitcoinNetwork::Mainnet)
}
