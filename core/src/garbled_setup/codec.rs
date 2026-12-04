//! Borsh field adapters for foreign types used in setup messages.
//!
//! Each submodule provides `serialize`/`deserialize` functions compatible with
//! `#[borsh(serialize_with = ..., deserialize_with = ...)]` so that protocol
//! structs can derive Borsh directly instead of mirroring every type into a
//! hand-written wire struct.
//!
//! Deserializers validate their input (key parsing, length checks) and report
//! failures as `io::Error`, which Borsh surfaces as a deserialization error.

use std::io::{self, Read, Write};

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{schnorr, Message, PublicKey, XOnlyPublicKey};
use bitcoin::{OutPoint, Txid};
use borsh::{BorshDeserialize, BorshSerialize};

fn invalid_data(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// Arkworks types as length-prefixed compressed canonical bytes.
pub mod canonical {
    use super::*;

    /// Writes `value` straight to `writer`, so a large value is not also held as bytes.
    pub fn serialize<T: CanonicalSerialize, W: Write>(value: &T, writer: &mut W) -> io::Result<()> {
        let len = u32::try_from(value.compressed_size())
            .map_err(|_| invalid_data("canonical value is longer than u32::MAX bytes"))?;
        BorshSerialize::serialize(&len, writer)?;
        value.serialize_compressed(writer).map_err(invalid_data)
    }

    /// Reads `value` straight from `reader`, limited to its length prefix, so a large value is
    /// not also held as bytes.
    pub fn deserialize<T: CanonicalDeserialize, R: Read>(reader: &mut R) -> io::Result<T> {
        let len = u32::deserialize_reader(reader)?;
        let mut bytes = reader.take(u64::from(len));
        let value = T::deserialize_compressed(&mut bytes).map_err(invalid_data)?;
        if bytes.limit() != 0 {
            return Err(invalid_data("trailing bytes in canonical value"));
        }
        Ok(value)
    }
}

/// `usize` as a checked `u32`.
pub mod usize_as_u32 {
    use super::*;

    pub fn serialize<W: Write>(value: &usize, writer: &mut W) -> io::Result<()> {
        let value = u32::try_from(*value)
            .map_err(|_| invalid_data(format!("value {value} does not fit in u32")))?;
        BorshSerialize::serialize(&value, writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<usize> {
        let value: u32 = BorshDeserialize::deserialize_reader(reader)?;
        Ok(value as usize)
    }
}

/// Compressed secp256k1 public keys (33 bytes).
pub mod public_key {
    use super::*;

    pub fn serialize<W: Write>(value: &PublicKey, writer: &mut W) -> io::Result<()> {
        BorshSerialize::serialize(&value.serialize(), writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<PublicKey> {
        let bytes: [u8; 33] = BorshDeserialize::deserialize_reader(reader)?;
        PublicKey::from_slice(&bytes).map_err(invalid_data)
    }
}

/// BIP-340 x-only public keys (32 bytes).
pub mod xonly_public_key {
    use super::*;

    pub fn serialize<W: Write>(value: &XOnlyPublicKey, writer: &mut W) -> io::Result<()> {
        BorshSerialize::serialize(&value.serialize(), writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<XOnlyPublicKey> {
        let bytes: [u8; 32] = BorshDeserialize::deserialize_reader(reader)?;
        XOnlyPublicKey::from_slice(&bytes).map_err(invalid_data)
    }
}

/// BIP-340 Schnorr signatures (64 bytes).
pub mod schnorr_signature {
    use super::*;

    pub fn serialize<W: Write>(value: &schnorr::Signature, writer: &mut W) -> io::Result<()> {
        BorshSerialize::serialize(&value.serialize(), writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<schnorr::Signature> {
        let bytes: [u8; 64] = BorshDeserialize::deserialize_reader(reader)?;
        schnorr::Signature::from_slice(&bytes).map_err(invalid_data)
    }
}

/// Ordered signing messages as 32-byte digests.
pub mod message_digests {
    use super::*;

    pub fn serialize<W: Write>(values: &[Message], writer: &mut W) -> io::Result<()> {
        let digests = values
            .iter()
            .map(|message| *AsRef::<[u8; 32]>::as_ref(message))
            .collect::<Vec<_>>();
        BorshSerialize::serialize(&digests, writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<Vec<Message>> {
        let digests = Vec::<[u8; 32]>::deserialize_reader(reader)?;
        Ok(digests.into_iter().map(Message::from_digest).collect())
    }
}

/// Bitcoin outpoints as `(txid bytes, vout)`.
pub mod outpoint {
    use super::*;

    pub fn serialize<W: Write>(value: &OutPoint, writer: &mut W) -> io::Result<()> {
        txid::serialize(&value.txid, writer)?;
        BorshSerialize::serialize(&value.vout, writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<OutPoint> {
        let txid = txid::deserialize(reader)?;
        let vout: u32 = BorshDeserialize::deserialize_reader(reader)?;
        Ok(OutPoint { txid, vout })
    }
}

/// Bitcoin transaction ids as 32 raw bytes.
pub mod txid {
    use super::*;

    pub fn serialize<W: Write>(value: &Txid, writer: &mut W) -> io::Result<()> {
        BorshSerialize::serialize(&value.to_byte_array(), writer)
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> io::Result<Txid> {
        let bytes: [u8; 32] = BorshDeserialize::deserialize_reader(reader)?;
        Ok(Txid::from_byte_array(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_values_are_length_prefixed_bytes_without_trailing_data() {
        let value = vec![1u64, 2, 3];
        let mut encoded = Vec::new();
        canonical::serialize(&value, &mut encoded).unwrap();
        let mut blob = Vec::new();
        value.serialize_compressed(&mut blob).unwrap();
        assert_eq!(encoded, borsh::to_vec(&blob).unwrap());
        assert_eq!(
            canonical::deserialize::<Vec<u64>, _>(&mut encoded.as_slice()).unwrap(),
            value
        );

        blob.push(0);
        let trailing = borsh::to_vec(&blob).unwrap();
        assert!(canonical::deserialize::<Vec<u64>, _>(&mut trailing.as_slice()).is_err());
    }
}
