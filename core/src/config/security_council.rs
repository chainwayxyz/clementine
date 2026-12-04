//! The security council: an m-of-n multisig that can unlock a deposit to create a
//! replacement deposit.

use std::io::{self, Read, Write};

use bitcoin::XOnlyPublicKey;

/// Maximum number of council keys, equal to `MAX_SECURITY_COUNCIL` in `ClementineActors.sol`.
pub const MAX_SECURITY_COUNCIL_SIZE: usize = 100;

/// Data structure to represent the security council that can unlock the deposit using an m-of-n multisig to create a replacement deposit.
///
/// Only [`SecurityCouncil::new`] constructs it, so every value has distinct keys and
/// `1 <= threshold <= pks.len()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityCouncil {
    pks: Vec<XOnlyPublicKey>,
    threshold: u32,
}

impl SecurityCouncil {
    /// Creates a security council, rejecting an empty or too large key set, a repeated key, or a
    /// threshold outside `1..=pks.len()`.
    pub fn new(pks: Vec<XOnlyPublicKey>, threshold: u32) -> eyre::Result<Self> {
        if pks.is_empty() {
            return Err(eyre::eyre!("No public keys provided"));
        }

        if pks.len() > MAX_SECURITY_COUNCIL_SIZE {
            return Err(eyre::eyre!(
                "Security council has {} keys, above the maximum of {MAX_SECURITY_COUNCIL_SIZE}",
                pks.len()
            ));
        }

        // A zero threshold makes the multisig script satisfiable with no signatures at all, which
        // would leave the security council leaf of every deposit address spendable by anyone.
        if threshold == 0 {
            return Err(eyre::eyre!("Threshold cannot be zero"));
        }

        if threshold > pks.len() as u32 {
            return Err(eyre::eyre!(
                "Threshold cannot be greater than number of public keys"
            ));
        }

        // Each key gets its own CHECKSIG slot, and the script has no CODESEPARATOR, so one
        // signature can fill every slot of a repeated key. A 2-of-2 of [pk, pk] would be
        // spendable by that key alone.
        let mut ordered: Vec<&XOnlyPublicKey> = pks.iter().collect();
        ordered.sort_unstable();
        if let Some(duplicate) = ordered.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(eyre::eyre!(
                "Duplicate security council member: {}",
                duplicate[0]
            ));
        }

        Ok(SecurityCouncil { pks, threshold })
    }

    /// Returns the council keys in multisig script order.
    pub fn pks(&self) -> &[XOnlyPublicKey] {
        &self.pks
    }

    /// Returns the number of council signatures required to spend.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }
}

impl borsh::BorshSerialize for SecurityCouncil {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.threshold.serialize(writer)?;
        self.pks
            .iter()
            .map(XOnlyPublicKey::serialize)
            .collect::<Vec<_>>()
            .serialize(writer)
    }
}

impl borsh::BorshDeserialize for SecurityCouncil {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        let threshold = u32::deserialize_reader(reader)?;
        // Same wire format as `Vec<[u8; 32]>`, but a peer-sent length is checked before any key
        // is read.
        let len = u32::deserialize_reader(reader)? as usize;
        if len > MAX_SECURITY_COUNCIL_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Security council has {len} keys, above the maximum of {MAX_SECURITY_COUNCIL_SIZE}"
                ),
            ));
        }
        let pks = (0..len)
            .map(|_| {
                let bytes = <[u8; 32]>::deserialize_reader(reader)?;
                XOnlyPublicKey::from_slice(&bytes)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Self::new(pks, threshold)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
    }
}

impl std::str::FromStr for SecurityCouncil {
    type Err = eyre::Report;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split(':');
        let threshold_str = parts
            .next()
            .ok_or_else(|| eyre::eyre!("Missing threshold"))?;
        let pks_str = parts
            .next()
            .ok_or_else(|| eyre::eyre!("Missing public keys"))?;

        if parts.next().is_some() {
            return Err(eyre::eyre!("Too many parts in security council string"));
        }

        let threshold = threshold_str
            .parse::<u32>()
            .map_err(|e| eyre::eyre!("Invalid threshold: {}", e))?;

        let pks: Result<Vec<XOnlyPublicKey>, _> = pks_str
            .split(',')
            .map(|pk_str| {
                let bytes = hex::decode(pk_str)
                    .map_err(|e| eyre::eyre!("Invalid hex in public key: {}", e))?;
                XOnlyPublicKey::from_slice(&bytes)
                    .map_err(|e| eyre::eyre!("Invalid public key: {}", e))
            })
            .collect();

        SecurityCouncil::new(pks?, threshold)
    }
}

impl serde::Serialize for SecurityCouncil {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for SecurityCouncil {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for SecurityCouncil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:", self.threshold)?;
        let pks_str = self
            .pks
            .iter()
            .map(|pk| hex::encode(pk.serialize()))
            .collect::<Vec<_>>()
            .join(",");
        write!(f, "{pks_str}")
    }
}

#[cfg(test)]
mod tests {
    use super::{SecurityCouncil, MAX_SECURITY_COUNCIL_SIZE};
    use bitcoin::secp256k1::XOnlyPublicKey;
    use std::str::FromStr;

    #[test]
    fn test_security_council_from_str() {
        // Create some test public keys
        let pk1 = XOnlyPublicKey::from_slice(&[1; 32]).unwrap();
        let pk2 = XOnlyPublicKey::from_slice(&[2; 32]).unwrap();

        // Test valid input
        let input = format!(
            "2:{},{}",
            hex::encode(pk1.serialize()),
            hex::encode(pk2.serialize())
        );
        let council = SecurityCouncil::from_str(&input).unwrap();
        assert_eq!(council.threshold, 2);
        assert_eq!(council.pks.len(), 2);
        assert_eq!(council.pks[0], pk1);
        assert_eq!(council.pks[1], pk2);

        // Test invalid threshold
        let input = format!(
            "3:{},{}",
            hex::encode(pk1.serialize()),
            hex::encode(pk2.serialize())
        );
        assert!(SecurityCouncil::from_str(&input).is_err());

        // Test invalid hex
        let input = "2:invalid,pk2";
        assert!(SecurityCouncil::from_str(input).is_err());

        // Test missing parts
        assert!(SecurityCouncil::from_str("2").is_err());
        assert!(SecurityCouncil::from_str(":").is_err());

        // Test too many parts
        let input = format!(
            "2:{},{}:extra",
            hex::encode(pk1.serialize()),
            hex::encode(pk2.serialize())
        );
        assert!(SecurityCouncil::from_str(&input).is_err());

        // Test empty public keys
        assert!(SecurityCouncil::from_str("2:").is_err());

        // A zero threshold would make the council leaf spendable with empty signatures.
        let input = format!("0:{}", hex::encode(pk1.serialize()));
        assert!(SecurityCouncil::from_str(&input).is_err());

        // A repeated key would let one signature satisfy every slot of that key.
        let input = format!(
            "2:{},{},{}",
            hex::encode(pk1.serialize()),
            hex::encode(pk2.serialize()),
            hex::encode(pk1.serialize())
        );
        assert!(SecurityCouncil::from_str(&input).is_err());
    }

    #[test]
    fn test_security_council_round_trip() {
        // Create some test public keys
        let pk1 = XOnlyPublicKey::from_slice(&[1; 32]).unwrap();
        let pk2 = XOnlyPublicKey::from_slice(&[2; 32]).unwrap();

        let original = SecurityCouncil::new(vec![pk1, pk2], 2).unwrap();

        let string = original.to_string();
        let parsed = SecurityCouncil::from_str(&string).unwrap();

        assert_eq!(original, parsed);

        let bytes = borsh::to_vec(&original).unwrap();
        assert_eq!(
            borsh::from_slice::<SecurityCouncil>(&bytes).unwrap(),
            original
        );
    }

    #[test]
    fn borsh_rejects_council_above_maximum_size_before_reading_keys() {
        let mut bytes = borsh::to_vec(&1u32).unwrap();
        bytes.extend(borsh::to_vec(&(MAX_SECURITY_COUNCIL_SIZE as u32 + 1)).unwrap());

        let err = borsh::from_slice::<SecurityCouncil>(&bytes).unwrap_err();
        assert!(err.to_string().contains("above the maximum"), "{err}");
    }
}
