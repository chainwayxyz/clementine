//! The garbler's secrets: the instance seeds and the VSSS polynomials.

use super::instance::{HiddenInstance, Instance, InstanceSeed};
use super::statement::Statement;
use super::{
    Commitment, OpenedInstance, POLYNOMIAL_COUNT, ROW_COUNT, ROW_VALUES, Response, map_on_threads,
    opened_ids, polynomial_index,
};
use crate::encryption::Key;
use crate::gsv_vsss::{Polynomial, Secp256k1, ShareCommits};
use crate::utils::key_from_fr;
use ark_ec::CurveGroup;
use ark_secp256k1::{Fr, Projective};
use rand::RngCore;
use rayon::prelude::*;

/// Everything the garbler needs to commit, open, and reveal adaptor secrets. It is derived from
/// one RNG, so the garbler can regenerate it from a seed instead of storing it.
pub struct GarblerSecrets {
    /// The degree of every polynomial: the number of opened instances.
    opened_count: usize,
    seeds: Vec<InstanceSeed>,
    /// `shares[polynomial_index(r, v)][x] = P[r][v](x)` for `x` in `0..=N`.
    shares: Vec<Vec<Fr>>,
}

impl GarblerSecrets {
    /// Samples `opened_count + hidden_count` instance seeds, then one polynomial of degree
    /// `opened_count` for every row value.
    pub fn new(opened_count: usize, hidden_count: usize, rng: &mut impl RngCore) -> Self {
        let instance_count = opened_count + hidden_count;
        let seeds = (0..instance_count)
            .map(|_| {
                let mut seed = InstanceSeed::default();
                rng.fill_bytes(&mut seed);
                seed
            })
            .collect();
        let polynomials: Vec<_> = (0..POLYNOMIAL_COUNT)
            .map(|_| Polynomial::rand(&mut *rng, opened_count))
            .collect();
        let shares = polynomials
            .par_iter()
            .map(|polynomial| {
                polynomial
                    .shares(instance_count + 1)
                    .into_iter()
                    .map(|(_, share)| share)
                    .collect()
            })
            .collect();
        Self {
            opened_count,
            seeds,
            shares,
        }
    }

    /// The adaptor secret `P[row][value](0)`.
    pub fn adaptor_secret(&self, row: usize, value: u8) -> Option<Fr> {
        (row < ROW_COUNT && usize::from(value) < ROW_VALUES)
            .then(|| self.shares[polynomial_index(row, value)][0])
    }

    /// Commits to every share and to every instance, in parallel. This garbles all instances.
    pub fn commit(&self, stmt: &Statement) -> Commitment {
        let secp = Secp256k1::new();
        Commitment {
            share_commits: map_on_threads(self.shares.len(), |polynomial| {
                let commits = secp.generator_batch_mul(&self.shares[polynomial]);
                ShareCommits(Projective::normalize_batch(&commits))
            }),
            instance_commitments: map_on_threads(self.seeds.len(), |id| {
                self.hidden_instance(stmt, id).commitment()
            }),
        }
    }

    /// Opens every instance that is not in `hidden_ids` and publishes the hidden ones.
    pub fn open(&self, stmt: &Statement, hidden_ids: &[usize]) -> Result<Response, String> {
        let opened_ids = opened_ids(self.seeds.len(), hidden_ids)?;
        if opened_ids.len() != self.opened_count {
            return Err(format!(
                "expected {} hidden ids, got {}",
                self.seeds.len() - self.opened_count,
                hidden_ids.len()
            ));
        }
        Ok(Response {
            opened: opened_ids
                .iter()
                .map(|&id| OpenedInstance {
                    seed: self.seeds[id],
                    shares: self.instance_shares(id),
                })
                .collect(),
            hidden: map_on_threads(hidden_ids.len(), |i| {
                self.hidden_instance(stmt, hidden_ids[i])
            }),
        })
    }

    /// `P[r][v](id + 1)` for every polynomial.
    fn instance_shares(&self, id: usize) -> Vec<Fr> {
        self.shares.iter().map(|shares| shares[id + 1]).collect()
    }

    fn hidden_instance(&self, stmt: &Statement, id: usize) -> HiddenInstance {
        let share_keys: Vec<Key> = self.instance_shares(id).iter().map(key_from_fr).collect();
        Instance::from_seed(stmt, &self.seeds[id]).publish(&share_keys)
    }
}
