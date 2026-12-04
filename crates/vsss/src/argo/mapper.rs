//! Links VSSS shares to Argo labels.
//!
//! In instance `i`, entry `(r, v)` encrypts the labels of the [`ROW_BITS`] bits of row `r` for
//! value `v` under `key_from_fr(P[r][v](i + 1))`. After Assert the evaluator can compute the
//! share of the revealed value only, so it decrypts exactly the labels of the revealed bits.

use super::{POLYNOMIAL_COUNT, ROW_BITS, ROW_COUNT, ROW_VALUES, polynomial_index};
use crate::encryption::{Ciphertext, Key, Nonce};
use ::argo::garble::groth16_verifier::Label;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Bytes of one entry: one label per bit of the row.
const ENTRY_BYTES: usize = ROW_BITS * size_of::<Label>();

/// The encrypted labels of one instance, one ciphertext per [`polynomial_index`].
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Mapper(Vec<Ciphertext>);

impl Mapper {
    /// Encrypts, for every `(r, v)`, the labels that `v` selects for the bits of row `r`, under
    /// `share_keys[polynomial_index(r, v)]`.
    pub(crate) fn encrypt(label_pairs: &[[Label; 2]], share_keys: &[Key]) -> Self {
        let entries = (0..ROW_COUNT)
            .flat_map(|row| (0..ROW_VALUES as u8).map(move |value| (row, value)))
            .map(|(row, value)| {
                let labels: Vec<u8> = (0..ROW_BITS)
                    .flat_map(|bit| {
                        label_pairs[row * ROW_BITS + bit][usize::from((value >> bit) & 1)]
                    })
                    .collect();
                share_keys[polynomial_index(row, value)].encrypt(&nonce(row, value), &labels)
            })
            .collect();
        Self(entries)
    }

    /// Whether the mapper has one entry of [`ENTRY_BYTES`] bytes per polynomial, as
    /// [`Mapper::encrypt`] makes it.
    pub(crate) fn has_encrypted_shape(&self) -> bool {
        self.0.len() == POLYNOMIAL_COUNT && self.0.iter().all(|ct| ct.0.len() == ENTRY_BYTES)
    }

    /// Decrypts the labels of row `row` for value `value` with `share_key`. `None` if the entry
    /// is missing or has the wrong length.
    pub(crate) fn decrypt(
        &self,
        row: usize,
        value: u8,
        share_key: &Key,
    ) -> Option<[Label; ROW_BITS]> {
        if row >= ROW_COUNT || usize::from(value) >= ROW_VALUES {
            return None;
        }
        let ciphertext = self.0.get(polynomial_index(row, value))?;
        if ciphertext.0.len() != ENTRY_BYTES {
            return None;
        }
        let bytes = share_key.decrypt(&nonce(row, value), ciphertext);
        bytes.as_chunks().0.try_into().ok()
    }
}

fn nonce(row: usize, value: u8) -> Nonce {
    Nonce::new().push_usize(row).push(u16::from(value))
}
