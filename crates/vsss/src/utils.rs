//! Core VSSS utilities: key derivation and polynomial interpolation helpers.

use crate::gsv_vsss::lagrange_interpolate_whole_polynomial;
use ark_secp256k1::Fr;
use ark_serialize::CanonicalSerialize;

pub use crate::encryption::Key;

/// Construct a [`Key`] from an [`ark_secp256k1::Fr`] scalar: SHA-256 of its canonical
/// serialization.
pub fn key_from_fr(fr: &Fr) -> Key {
    let mut bytes = Vec::new();
    fr.serialize_compressed(&mut bytes)
        .expect("Fr serialization is infallible");
    Key::from_bytes(&bytes)
}

/// A collection of known polynomial evaluation points together with helpers
/// for Lagrange-interpolating missing values.
///
/// Points are stored as `(index, value)` pairs where `index` is the integer
/// evaluation point (1-indexed; index 0 is reserved for the adaptor opening).
#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    ark_serialize::CanonicalSerialize,
    ark_serialize::CanonicalDeserialize,
)]
pub struct KnownPoints {
    pub points: Vec<(usize, Fr)>,
}

impl KnownPoints {
    /// Create a new [`KnownPoints`] pre-populated with the given points.
    pub fn new(points: Vec<(usize, Fr)>) -> Self {
        Self { points }
    }

    /// Create an empty [`KnownPoints`].
    pub fn empty() -> Self {
        Self { points: Vec::new() }
    }

    /// Add a single known evaluation point.
    pub fn add(&mut self, index: usize, value: Fr) {
        self.points.push((index, value));
    }

    /// Reconstruct polynomial values at the requested `missing_indices` using
    /// Lagrange interpolation, given `value_at_zero` = P(0) (the adaptor opening).
    ///
    /// Returns a `Vec<Fr>` in the same order as `missing_indices`.
    pub fn reveal_all(&self, value_at_zero: Fr, missing_indices: &[usize]) -> Vec<Fr> {
        let mut known: Vec<(usize, Fr)> = Vec::with_capacity(self.points.len() + 1);
        known.push((0, value_at_zero));
        known.extend_from_slice(&self.points);
        lagrange_interpolate_whole_polynomial(&known, missing_indices)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gsv_vsss::Polynomial;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    #[test]
    fn test_known_points_reveal_all() {
        for seed in 0..10 {
            let mut rng = StdRng::seed_from_u64(seed);
            let degree = rng.gen_range(2..=10);
            let num_shares = degree + 1 + rng.gen_range(3..=10);
            let poly = Polynomial::<Fr>::rand(&mut rng, degree);

            // shares from 0 to num_shares
            let all_shares = poly.shares(num_shares);
            let value_at_zero = all_shares[0].1;

            let mut known = KnownPoints::empty();
            let mut indices: Vec<usize> = (1..num_shares).collect();
            // simple shuffle
            for i in 0..indices.len() {
                let swap_idx = rng.gen_range(0..indices.len());
                indices.swap(i, swap_idx);
            }
            let known_indices = &indices[..degree];
            for &idx in known_indices {
                known.add(idx, all_shares[idx].1);
            }

            let missing_indices: Vec<usize> = indices[degree..].to_vec();
            let revealed = known.reveal_all(value_at_zero, &missing_indices);

            assert_eq!(revealed.len(), missing_indices.len());
            for (r, &missing_idx) in revealed.iter().zip(missing_indices.iter()) {
                assert_eq!(*r, all_shares[missing_idx].1);
            }
        }
    }
}
