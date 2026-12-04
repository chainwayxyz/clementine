//! One Argo instance, derived from a 32-byte seed.

use super::mapper::Mapper;
use super::statement::{Secret, Statement};
use crate::encryption::Key;
use ::argo::garble::groth16_verifier::{self, Garbling, Label, Table};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ripemd::{Digest as _, Ripemd160};
use sha2::{Digest as _, Sha256};

/// The seed of one instance. Opening an instance reveals its seed.
pub type InstanceSeed = [u8; 32];

/// A garbled instance with its secrets.
pub(crate) struct Instance {
    pub secret: Secret,
    pub table: Table<0>,
    /// The label pairs of all proof bits, in flat bit order.
    pub label_pairs: Vec<[Label; 2]>,
}

impl Instance {
    /// Garbles a verifier for `stmt`. Argo derives the secret, the labels and the table from
    /// `seed` with ChaCha20, so the evaluator can rebuild the same instance on any platform.
    pub fn from_seed(stmt: &Statement, seed: &InstanceSeed) -> Self {
        let Garbling {
            table,
            secret,
            input_mac_key,
        } = groth16_verifier::garble(stmt.verifier_key(), *seed)
            .expect("Statement::new rejects the keys that garble rejects");
        Self {
            secret,
            table,
            label_pairs: input_mac_key.label_pairs(),
        }
    }

    /// The published form of this instance, with its labels encrypted under `share_keys`
    /// (see [`Mapper::encrypt`]).
    pub fn publish(self, share_keys: &[Key]) -> HiddenInstance {
        let mut table = Vec::with_capacity(self.table.compressed_size());
        self.table
            .serialize_compressed(&mut table)
            .expect("serializing into a Vec cannot fail");
        HiddenInstance {
            table,
            mapper: Mapper::encrypt(&self.label_pairs, share_keys),
            disprove_hash: disprove_hash(&self.secret),
        }
    }
}

/// What the garbler publishes for a hidden instance. The evaluator keeps it until Assert.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct HiddenInstance {
    /// The compressed canonical serialization of the garbled table.
    pub table: Vec<u8>,
    pub mapper: Mapper,
    pub disprove_hash: [u8; 20],
}

impl HiddenInstance {
    /// SHA-256 of the canonical serialization. The garbler commits to this for every instance.
    pub fn commitment(&self) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(self.compressed_size());
        self.serialize_compressed(&mut bytes)
            .expect("serializing into a Vec cannot fail");
        Sha256::digest(bytes).into()
    }

    /// The garbled table, if the bytes are exactly one table with the shape that garbling
    /// produces.
    pub(crate) fn garbled_table(&self) -> Option<Table<0>> {
        let mut bytes = self.table.as_slice();
        let table = Table::deserialize_compressed(&mut bytes).ok()?;
        (bytes.is_empty() && table.has_garbled_shape()).then_some(table)
    }
}

/// The 32-byte preimage that a Disprove leaf reveals: SHA-256 of the 32 little-endian bytes of
/// the secret.
pub fn disprove_preimage(secret: &Secret) -> [u8; 32] {
    Sha256::digest(secret.into_bigint().to_bytes_le()).into()
}

/// HASH160 (RIPEMD-160 of SHA-256) of [`disprove_preimage`], as the Disprove leaf checks it.
pub fn disprove_hash(secret: &Secret) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(disprove_preimage(secret))).into()
}
