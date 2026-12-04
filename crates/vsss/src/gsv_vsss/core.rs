use std::ops::{Add, Mul};

use ark_ec::{PrimeGroup, scalar_mul::BatchMulPreprocessing};
use ark_ff::{BigInteger, Field, One, PrimeField, UniformRand, Zero};
use ark_secp256k1::{Fr, Projective};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::Rng;
use serde::{Deserialize, Serialize};

use super::ark_serialization::Canonical;

/// Returns the representation of number with given le bits as minimum number of additions/subtractions with powers of two.
pub fn neg_pos_sum_of_powers_of_two(bits: Vec<bool>) -> Vec<i8> {
    let mut len = bits.len();
    let mut res = vec![0i8; len + 1];
    let mut l: i32 = -1;
    for i in 0..len {
        if !bits[i] {
            l = -1;
        } else if i == len - 1 || !bits[i + 1] {
            if l == -1 {
                res[i] = 1;
            } else {
                res[i + 1] = 1;
                res[l as usize] = -1;
            }
        } else if l == -1 {
            l = i as i32;
        }
    }

    while len > 0 && res[len] == 0 {
        res.pop();
        len -= 1;
    }

    res
}

pub struct Secp256k1 {
    pub generator: BatchMulPreprocessing<Projective>,
}

impl Default for Secp256k1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Secp256k1 {
    pub fn new() -> Self {
        // 181*176*3 is roughly the number of generator multiplications we do
        Self {
            generator: BatchMulPreprocessing::new(Projective::generator(), 181 * 176 * 3),
        }
    }

    // Replacement of BatchMulPreprocessing::batch_mul, which (1) uses rayon parallelization
    // and (2) converts the result to an affine point instead of a projective point.
    pub fn generator_batch_mul(&self, scalars: &[Fr]) -> Vec<Projective> {
        scalars.iter().map(|e| self.windowed_mul(e)).collect()
    }

    // copied from ark-ec/src/scalar_mul/mod.rs because it's not public
    fn windowed_mul(&self, scalar: &Fr) -> Projective {
        let outerc = self
            .generator
            .max_scalar_size
            .div_ceil(self.generator.window);
        let modulus_size = Fr::MODULUS_BIT_SIZE as usize;
        let scalar_val = scalar.into_bigint().to_bits_le();

        let mut res = Projective::from(self.generator.table[0][0]);
        for outer in 0..outerc {
            let mut inner = 0usize;
            for i in 0..self.generator.window {
                if outer * self.generator.window + i < modulus_size
                    && scalar_val[outer * self.generator.window + i]
                {
                    inner |= 1 << i;
                }
            }
            res += &self.generator.table[outer][inner];
        }
        res
    }
}

fn precalculated_factorials_and_inverses(n: usize) -> (Vec<Fr>, Vec<Fr>, Vec<Fr>) {
    let factorial: Vec<Fr> = std::iter::once(Fr::one())
        .chain((1..n).scan(Fr::one(), |state, i| {
            *state *= Fr::from(i as u64);
            Some(*state)
        }))
        .collect();

    // inv_fact[i] = 1 / factorial[i]
    let inv_factorial: Vec<Fr> = (0..n)
        .rev()
        .scan(
            factorial[n - 1]
                .inverse()
                .expect("This is guaranteed to be non-zero"),
            |cur_state, i| {
                let ith_value = *cur_state;
                *cur_state *= Fr::from(i as u64);
                Some(ith_value)
            },
        )
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let inv: Vec<Fr> = (0..n)
        .map(|i| {
            if i == 0 {
                Fr::zero() // This should never be used
            } else {
                inv_factorial[i] * factorial[i - 1]
            }
        })
        .collect();

    (factorial, inv_factorial, inv)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Polynomial<T>(Vec<T>);

impl<T: CanonicalSerialize + CanonicalDeserialize> Polynomial<T> {
    pub fn to_canonical(self) -> Polynomial<Canonical<T>> {
        Polynomial(self.0.into_iter().map(Canonical).collect())
    }
}

impl<T: CanonicalSerialize + CanonicalDeserialize + Clone> Polynomial<Canonical<T>> {
    pub fn from_canonical(&self) -> Polynomial<T> {
        Polynomial(self.0.iter().map(|x| x.0.clone()).collect())
    }
}

impl<T> Polynomial<T>
where
    for<'a> T:
        Add<T, Output = T> + Mul<&'a Fr, Output = T> + std::ops::Sub<Output = T> + Clone + Zero,
{
    #[cfg(test)]
    // naive lagrange interpolation, used for testing
    fn eval_at(&self, x: usize) -> T {
        if x < self.0.len() {
            return self.0[x].clone();
        }

        let x_fr = Fr::from(x as u32);
        self.0
            .iter()
            .enumerate()
            .fold(T::zero(), |result, (i, y_i)| {
                let x_i = Fr::from(i as u64);
                // Compute L_i(x)
                let (num, denum) = self.0.iter().enumerate().filter(|(j, _)| *j != i).fold(
                    (Fr::one(), Fr::one()),
                    |(num, denum), (j, _)| {
                        let x_j = Fr::from(j as u64);
                        (num * (x_fr - x_j), denum * (x_i - x_j))
                    },
                );

                // calculate li = num / denum = num * denum^{-1}
                let denum_inv = denum.inverse().expect("x_i - x_j must be nonzero");
                let li = num * denum_inv;

                result + y_i.clone() * &li
            })
    }

    /// Evaluates the function at smallest consecutive integer points bigger than the degree.
    /// Functions similar to [`lagrange_interpolate_whole_polynomial`].
    fn eval_at_suffix_points<const USE_TABLES: bool>(&self, n_points: usize) -> Vec<T> {
        let n_known = self.0.len();
        let n = n_known + n_points;
        let (factorial, inv_factorial, inv) = precalculated_factorials_and_inverses(n);

        // For x, calculates the multiplication of (x - i) for all i in known_points (known_points = 0..=degree)
        // returns the inverse of the multiplication result, if its one of the known points
        let get_coeff = |x: usize| {
            if x < n_known {
                //inverse
                let mut result = inv_factorial[x] * inv_factorial[n_known - 1 - x];
                if (n_known - x).is_multiple_of(2) {
                    result *= -Fr::one();
                }
                result
            } else {
                factorial[x] * inv_factorial[x - n_known]
            }
        };

        let lagrange_basis_polynomial_coeffs: Vec<Fr> = (0..n).map(&get_coeff).collect();
        let mut result = vec![T::zero(); n_points];

        for i in 0..n_known {
            let mut table = vec![];
            if USE_TABLES {
                table.push(self.0[i].clone());
                for j in 1..(Fr::MODULUS_BIT_SIZE + 1) as usize {
                    table.push(table[j - 1].clone() + table[j - 1].clone());
                }
            }

            for j in 0..n_points {
                let scalar = lagrange_basis_polynomial_coeffs[n_known + j]
                    * lagrange_basis_polynomial_coeffs[i]
                    * inv[j + n_known - i];

                result[j] = result[j].clone()
                    + if !USE_TABLES {
                        self.0[i].clone() * &scalar
                    } else {
                        let mut sum = T::zero();
                        for (bit_i, bit_value) in
                            neg_pos_sum_of_powers_of_two(scalar.into_bigint().to_bits_le())
                                .into_iter()
                                .enumerate()
                        {
                            if bit_value == 1 {
                                sum = sum + table[bit_i].clone();
                            } else if bit_value == -1 {
                                sum = sum - table[bit_i].clone();
                            }
                        }
                        sum
                    };
            }
        }
        result
    }

    /// Construct a polynomial from a list of point values evaluated at the
    /// consecutive integer indices `0, 1, ..., degree`. The length of `points`
    /// determines the degree (`degree = points.len() - 1`).
    pub fn new(points: Vec<T>) -> Self {
        Self(points)
    }
}

impl Polynomial<Fr> {
    // Generate with points with Fr coordinates in the range [0, degree] for efficient commitment
    pub fn rand(mut rand: impl Rng, degree: usize) -> Self {
        Self((0..degree + 1).map(|_| Fr::rand(&mut rand)).collect())
    }

    pub fn coefficient_commits(&self, secp: &Secp256k1) -> PolynomialCommits<Projective> {
        PolynomialCommits(Polynomial(secp.generator_batch_mul(&self.0)))
    }

    pub fn shares(&self, num_shares: usize) -> Vec<(usize, Fr)> {
        let n_known = self.0.len();
        let suffix_points = self.eval_at_suffix_points::<false>(num_shares - n_known);
        (0..num_shares)
            .map(|i| {
                if i < n_known {
                    (i, self.0[i])
                } else {
                    (i, suffix_points[i - n_known])
                }
            })
            .collect()
    }

    pub fn share_commits(&self, secp: &Secp256k1, num_shares: usize) -> ShareCommits<Projective> {
        let shares = self
            .shares(num_shares)
            .into_iter()
            .map(|(_, share)| share)
            .collect::<Vec<_>>();
        let commits = secp.generator_batch_mul(&shares);
        ShareCommits(commits)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolynomialCommits<T>(Polynomial<T>);

impl<T: CanonicalSerialize + CanonicalDeserialize> PolynomialCommits<T> {
    pub fn to_canonical(self) -> PolynomialCommits<Canonical<T>> {
        PolynomialCommits(self.0.to_canonical())
    }
}

impl<T: CanonicalSerialize + CanonicalDeserialize + Clone> PolynomialCommits<Canonical<T>> {
    pub fn from_canonical(&self) -> PolynomialCommits<T> {
        PolynomialCommits(self.0.from_canonical())
    }
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    ark_serialize::CanonicalSerialize,
    ark_serialize::CanonicalDeserialize,
)]
pub struct ShareCommits<
    T: ark_serialize::CanonicalSerialize
        + ark_serialize::CanonicalDeserialize
        + ark_serialize::Valid
        + Sync,
>(pub Vec<T>);

impl<T: CanonicalSerialize + CanonicalDeserialize> ShareCommits<T> {
    pub fn to_canonical(self) -> ShareCommits<Canonical<T>> {
        ShareCommits(self.0.into_iter().map(Canonical).collect())
    }
}

impl<T: CanonicalSerialize + CanonicalDeserialize + Clone> ShareCommits<Canonical<T>> {
    pub fn from_canonical(&self) -> ShareCommits<T> {
        ShareCommits(self.0.iter().map(|x| x.0.clone()).collect())
    }
}

impl ShareCommits<Projective> {
    pub fn verify(&self, polynomial_commits: &PolynomialCommits<Projective>) -> Result<(), String> {
        let n_known = polynomial_commits.0.0.len();
        if n_known == 0 {
            return Err("Polynomial commitments must not be empty".to_string());
        }
        let n_unknown = self.0.len().checked_sub(n_known).ok_or_else(|| {
            format!(
                "Share commitment count ({}) is smaller than polynomial commitment count ({n_known})",
                self.0.len()
            )
        })?;
        let unknown_points = polynomial_commits
            .0
            .eval_at_suffix_points::<true>(n_unknown);
        for (i, share_commit) in self.0.iter().enumerate() {
            let recomputed_share_commit = if i < n_known {
                polynomial_commits.0.0[i]
            } else {
                unknown_points[i - n_known]
            };
            if share_commit != &recomputed_share_commit {
                return Err("Share commit verification failed".to_owned());
            }
        }
        Ok(())
    }

    /// Verify that this [`ShareCommits`] is internally self-consistent, given
    /// the degree of the underlying polynomial.
    ///
    /// The first `degree + 1` committed points are treated as the polynomial
    /// coefficient commitments (`G * coeff[i]` for `i in 0..=degree`). A
    /// [`PolynomialCommits`] is constructed from them and used to verify that
    /// the remaining committed points are consistent via Lagrange interpolation.
    pub fn verify_self_consistence(&self, degree: usize) -> Result<(), String> {
        let coefficient_count = degree
            .checked_add(1)
            .ok_or_else(|| "Polynomial degree overflow".to_string())?;
        if self.0.len() < coefficient_count {
            return Err(format!(
                "Share commitment count ({}) is smaller than required coefficient count ({coefficient_count})",
                self.0.len()
            ));
        }

        let poly = Polynomial::new(self.0[..coefficient_count].to_vec());
        let poly_commits = PolynomialCommits(poly);
        self.verify(&poly_commits)
    }

    pub fn verify_shares(&self, secp: &Secp256k1, shares: &[(usize, Fr)]) -> Result<(), String> {
        let mut indices = shares.iter().map(|(i, _)| *i).collect::<Vec<_>>();
        indices.sort_unstable();
        if indices.windows(2).any(|arr| arr[0] == arr[1]) {
            return Err("Duplicate share index found".to_owned());
        }

        let (indices, shares): (Vec<_>, Vec<_>) = shares.iter().copied().unzip();
        let recomputed_commits = secp.generator_batch_mul(&shares);
        for (index, recomputed_commit) in indices.iter().zip(recomputed_commits) {
            let share_commit = self
                .0
                .get(*index)
                .ok_or("Share index out of bounds".to_owned())?;

            if *share_commit != recomputed_commit {
                return Err("Share verification failed".to_owned());
            }
        }

        Ok(())
    }
}

/// Returns the values of the polynomial defined by known_points at missing_points, in the given order.
/// Assumes that points in the two sets are disjoint and their union is set of natural numbers smaller than < n (including 0) for n = len(known_points) + len(missing_points).
/// Uses the fact that the number of missing points will be small compared to the known ones to evaluate polynomials with factorials
/// so, assuming field inversion and multiplication complexity are I and M, total complexity is O(I + len(missing_points) * n * M).
pub fn lagrange_interpolate_whole_polynomial(
    known_points: &[(usize, Fr)],
    missing_points: &[usize],
) -> Vec<Fr> {
    assert!(!known_points.is_empty() || !missing_points.is_empty());

    let n = known_points.len() + missing_points.len();
    let (factorial, inv_factorial, inv) = precalculated_factorials_and_inverses(n);

    // For x, calculates the multiplication of (x - i) for all i in known_points (known_points = 0..n \ missing_points)
    // returns the inverse of the multiplication result, based on the parameter
    let get_coeff = |x: usize, is_inverse: bool| {
        // corner case checks for 0 and n - 1 are not needed since inv_factorial[0] = factorial[0] = 1
        let mut result: Fr = if is_inverse {
            inv_factorial[x] * inv_factorial[n - 1 - x]
        } else {
            factorial[x] * factorial[n - 1 - x]
        };
        if (n - x).is_multiple_of(2) {
            result *= -Fr::one();
        }
        for i in missing_points {
            if *i == x {
                continue;
            };
            result *= if is_inverse {
                Fr::from(x as i64 - *i as i64)
            } else if *i < x {
                inv[x - *i]
            } else {
                -inv[*i - x]
            }
        }
        result
    };

    let lagrange_basis_polynomial_coeffs: Vec<(usize, Fr)> = known_points
        .iter()
        .map(|(x, y)| (*x, get_coeff(*x, true) * y))
        .collect();

    missing_points
        .iter()
        .map(|x| {
            let all_differences = get_coeff(*x, false);
            lagrange_basis_polynomial_coeffs
                .iter()
                .fold(Fr::zero(), |result, (i, coeff_i)| {
                    let ith_diff_inv: Fr = if i < x { inv[x - i] } else { -inv[i - x] };
                    result + ith_diff_inv * all_differences * *coeff_i
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, time::Instant};

    use ark_ec::ScalarMul;
    use rand::{SeedableRng, seq::index::sample};
    use rand_chacha::ChaCha20Rng;

    use super::*;

    #[test]
    fn test_commit_verification() {
        let polynomial_degree = 3;

        let secp = Secp256k1::new();

        let polynomial = Polynomial::rand(rand::thread_rng(), polynomial_degree);

        let num_shares = polynomial_degree + 1;
        let poly_commits = polynomial.coefficient_commits(&secp);
        let share_commits = polynomial.share_commits(&secp, num_shares);

        share_commits.verify(&poly_commits).unwrap();

        let shares = polynomial.shares(num_shares);
        share_commits.verify_shares(&secp, &shares).unwrap();
    }

    #[test]
    fn malformed_share_commitments_return_errors() {
        let empty = ShareCommits::<Projective>(Vec::new());
        assert!(empty.verify_self_consistence(1).is_err());

        let empty_polynomial = PolynomialCommits(Polynomial::new(Vec::<Projective>::new()));
        assert!(empty.verify(&empty_polynomial).is_err());

        let polynomial = PolynomialCommits(Polynomial::new(vec![Projective::generator()]));
        assert!(empty.verify(&polynomial).is_err());
    }

    #[test]
    fn test_batch_mul() {
        let time_start = Instant::now();
        let secp = Secp256k1::new();
        println!(
            "secp256k1 precalculation time: {:?}",
            Instant::now() - time_start
        );

        let approx_size = secp.generator.table.iter().map(|x| x.len()).sum::<usize>()
            * std::mem::size_of::<<Projective as ScalarMul>::MulBase>();
        println!("approx_size: {:?}", approx_size);

        let coeffs = (0..174)
            .map(|_| Fr::rand(&mut rand::thread_rng()))
            .collect::<Vec<_>>();

        let time_start = Instant::now();
        let vals_batched = secp.generator_batch_mul(&coeffs);
        println!("batch_mul time: {:?}", Instant::now() - time_start);

        let generator = Projective::generator();
        let time_start = Instant::now();
        let vals_unbatched = coeffs.iter().map(|c| generator * c).collect::<Vec<_>>();
        println!("unbatched time: {:?}", Instant::now() - time_start);

        assert_eq!(vals_batched, vals_unbatched);
    }

    #[test]
    fn test_interpolation() {
        for (n_revealed, n_hidden) in [(5usize, 2usize), (100, 10), (175, 7)] {
            // Assumes one of the revealed ones is 0, as it will be in application, includes it in the n_revealed ones
            let n_total = n_revealed + n_hidden;
            let mut seed_rng = ChaCha20Rng::seed_from_u64(42);
            let hidden_points = sample(&mut seed_rng, n_total, n_hidden)
                .into_vec()
                .into_iter()
                .map(|x| x + 1)
                .collect::<Vec<_>>();
            let polynomial = Polynomial::rand(seed_rng, n_revealed - 1);
            let points = polynomial.shares(n_total);

            let aux_set: HashSet<_> = hidden_points.iter().copied().collect();
            let known_points: Vec<(usize, Fr)> = points
                .clone()
                .into_iter()
                .filter(|(x, _)| !aux_set.contains(x))
                .collect();
            let answer = lagrange_interpolate_whole_polynomial(&known_points, &hidden_points);

            for (x, y) in hidden_points.into_iter().zip(answer) {
                assert_eq!(points[x].1, y);
                assert_eq!(polynomial.eval_at(x), y);
            }
        }
    }

    #[test]
    fn test_suffix_interpolation() {
        for (n_revealed, n_hidden) in [(5usize, 2usize), (100, 10), (175, 7)] {
            // Assumes one of the revealed ones is 0, as it will be in application, includes it in the n_revealed ones
            let n_total = n_revealed + n_hidden;
            let seed_rng = ChaCha20Rng::seed_from_u64(42);
            let polynomial = Polynomial::rand(seed_rng, n_revealed - 1);
            let points = polynomial.shares(n_total);
            let answer = polynomial.eval_at_suffix_points::<false>(n_hidden);
            for (x, y) in (n_revealed..n_total).zip(answer) {
                assert_eq!(points[x].1, y);
                assert_eq!(polynomial.eval_at(x), y);
            }
        }
    }
}
