//! SP1 program keys.

/// The key of an SP1 program: the digest of its verifying key, eight KoalaBear field elements.
/// SP1 encodes it in two ways, because its two verifiers work over different fields.
/// `scripts/build_sp1_guests.py` generates both from the ELFs, so no code converts between them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramKey {
    /// `vk.hash_u32()`: the eight field elements as words. Recursion (`verify_sp1_proof`)
    /// takes this form.
    pub recursion: [u32; 8],
    /// `vk.bytes32()`: the eight words packed into one big-endian BN254 scalar,
    /// `sum(recursion[i] << (31 * (7 - i)))`. Groth16 proofs take this form as a public input.
    pub groth16: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::ProgramKey;
    use crate::common::{
        constants::{
            MAINNET_HEADER_CHAIN_PROGRAM_KEY, REGTEST_HEADER_CHAIN_PROGRAM_KEY,
            SIGNET_HEADER_CHAIN_PROGRAM_KEY, TESTNET4_HEADER_CHAIN_PROGRAM_KEY,
        },
        light_client::{
            MAINNET_LIGHT_CLIENT_PROGRAM_KEY, REGTEST_LIGHT_CLIENT_PROGRAM_KEY,
            SIGNET_LIGHT_CLIENT_PROGRAM_KEY, TESTNET4_LIGHT_CLIENT_PROGRAM_KEY,
        },
    };
    use crate::operator_kickoff_challenge::{
        MAINNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY, REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
        SIGNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY, TESTNET4_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
    };
    use crypto_bigint::{Encoding, U256};

    include!("../generated/operator_kickoff_challenge_program_keys.rs");

    #[test]
    fn generated_key_encodings_agree() {
        for key in [
            MAINNET_HEADER_CHAIN_PROGRAM_KEY,
            TESTNET4_HEADER_CHAIN_PROGRAM_KEY,
            SIGNET_HEADER_CHAIN_PROGRAM_KEY,
            REGTEST_HEADER_CHAIN_PROGRAM_KEY,
            MAINNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
            TESTNET4_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
            SIGNET_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
            REGTEST_WATCHTOWER_KICKOFF_CLAIM_PROGRAM_KEY,
            MAINNET_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
            TESTNET4_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
            SIGNET_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
            REGTEST_OPERATOR_KICKOFF_CHALLENGE_PROGRAM_KEY,
            MAINNET_LIGHT_CLIENT_PROGRAM_KEY,
            TESTNET4_LIGHT_CLIENT_PROGRAM_KEY,
            SIGNET_LIGHT_CLIENT_PROGRAM_KEY,
            REGTEST_LIGHT_CLIENT_PROGRAM_KEY,
        ] {
            // Each word is a canonical KoalaBear element, below 2^31 - 2^24 + 1.
            assert!(key.recursion.iter().all(|word| *word < 0x7f00_0001));
            let packed = key.recursion.iter().fold(U256::ZERO, |packed, word| {
                packed.shl_vartime(31) | U256::from_u32(*word)
            });
            assert_eq!(packed.to_be_bytes(), key.groth16);
        }
    }
}
