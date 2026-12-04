//! The evaluator: checks the garbler's commitment and response, keeps the hidden instances, and
//! recovers an Argo secret after Assert.

use super::instance::{HiddenInstance, Instance, disprove_hash};
use super::statement::{PROOF_BITS, Secret, Statement};
use super::{
    Commitment, OpenedInstance, POLYNOMIAL_COUNT, ROW_COUNT, Response, ScriptData, map_on_threads,
    opened_ids, polynomial_index, proof_bits,
};
use crate::encryption::Key;
use crate::gsv_vsss::ShareCommits;
use crate::utils::{KnownPoints, key_from_fr};
use ::argo::garble::groth16_verifier::{self, InputMac};
use ark_ec::{PrimeGroup, VariableBaseMSM};
use ark_secp256k1::{Affine, Fr, Projective};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{CryptoRng, RngCore};
use std::collections::HashSet;

/// The evaluator's state between setup and Assert.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct EvaluatorData {
    /// The hidden instances with their ids, in id order.
    pub(crate) hidden: Vec<(usize, HiddenInstance)>,
    /// `known_points[polynomial_index(r, v)]` holds `(i + 1, P[r][v](i + 1))` for every opened `i`.
    known_points: Vec<KnownPoints>,
}

impl Commitment {
    /// Checks the shape for `instance_count` instances.
    fn check_shape(&self, instance_count: usize) -> Result<(), String> {
        if self.instance_commitments.len() != instance_count {
            return Err(format!(
                "expected {instance_count} instance commitments, got {}",
                self.instance_commitments.len()
            ));
        }
        if self.share_commits.len() != POLYNOMIAL_COUNT {
            return Err(format!(
                "expected {POLYNOMIAL_COUNT} share commitments, got {}",
                self.share_commits.len()
            ));
        }
        for (polynomial, commits) in self.share_commits.iter().enumerate() {
            if commits.0.len() != instance_count + 1 {
                return Err(format!(
                    "polynomial {polynomial} must have {} share commitments, got {}",
                    instance_count + 1,
                    commits.0.len()
                ));
            }
        }
        Ok(())
    }

    /// Checks that the share commitments of every polynomial lie on one polynomial of degree
    /// `opened_ids.len()`, and that the shares of every opened instance match their commitments.
    /// The shape and the share counts must already be checked.
    ///
    /// It checks one random combination `D[x] = sum_p w[p] * C[p][x]` of all polynomials, with
    /// 128-bit weights `w = high * 2^64 + low` from `rng`: `D` must lie on a polynomial of degree
    /// `opened_ids.len()`, and `D[id + 1]` must be `(sum_p w[p] * s[p]) * G` for the shares `s`
    /// of every opened `id`. Every check is linear in the commitments. So if one polynomial or
    /// share is wrong, `D` passes with probability at most `2^-128`, as the garbler fixed them
    /// before `w` was drawn.
    fn verify_shares(
        &self,
        opened_ids: &[usize],
        opened: &[OpenedInstance],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(), String> {
        let (low, high): (Vec<u64>, Vec<u64>) = (0..POLYNOMIAL_COUNT)
            .map(|_| (rng.next_u64(), rng.next_u64()))
            .unzip();
        let weights: Vec<Fr> = low
            .iter()
            .zip(&high)
            .map(|(&low, &high)| Fr::from((u128::from(high) << 64) | u128::from(low)))
            .collect();
        // Two 64-bit MSMs: arkworks starts new thread pools for every MSM with wider scalars.
        let combined = ShareCommits(map_on_threads(self.instance_commitments.len() + 1, |x| {
            let points: Vec<Affine> = self
                .share_commits
                .iter()
                .map(|commits| commits.0[x])
                .collect();
            Projective::msm_u64(&points, &high).mul_bigint([0, 1])
                + Projective::msm_u64(&points, &low)
        }));
        let degree = opened_ids.len();
        combined.verify_self_consistence(degree).map_err(|err| {
            format!("share commitments do not lie on polynomials of degree {degree}: {err}")
        })?;
        for (&id, opened) in opened_ids.iter().zip(opened) {
            let share: Fr = weights
                .iter()
                .zip(&opened.shares)
                .map(|(weight, share)| *weight * share)
                .sum();
            if combined.0[id + 1] != Projective::generator() * share {
                return Err(format!(
                    "opened instance {id} shares do not match their commitments"
                ));
            }
        }
        Ok(())
    }
}

impl EvaluatorData {
    /// Checks the garbler's `commitment` and its `response` to `hidden_ids`:
    ///
    /// - every share commitment lies on a polynomial of degree `N - K`;
    /// - every opened share matches its commitment;
    /// - every opened instance, rebuilt from its seed and shares, matches its commitment;
    /// - every hidden instance matches its commitment and has a well-formed table and mapper;
    /// - no two hidden tables share a gid.
    ///
    /// The first two checks combine all polynomials with random weights from `rng`.
    ///
    /// Returns the evaluator state and the script data.
    pub fn verify(
        stmt: &Statement,
        commitment: &Commitment,
        hidden_ids: &[usize],
        response: Response,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, ScriptData), String> {
        let instance_count = commitment.instance_commitments.len();
        let opened_ids = opened_ids(instance_count, hidden_ids)?;
        commitment.check_shape(instance_count)?;
        if response.opened.len() != opened_ids.len() || response.hidden.len() != hidden_ids.len() {
            return Err(format!(
                "expected {} opened and {} hidden instances, got {} and {}",
                opened_ids.len(),
                hidden_ids.len(),
                response.opened.len(),
                response.hidden.len()
            ));
        }
        for (&id, opened) in opened_ids.iter().zip(&response.opened) {
            if opened.shares.len() != POLYNOMIAL_COUNT {
                return Err(format!(
                    "opened instance {id} must have {POLYNOMIAL_COUNT} shares, got {}",
                    opened.shares.len()
                ));
            }
        }
        commitment.verify_shares(&opened_ids, &response.opened, rng)?;

        // Parse and hash the hidden instances in parallel, then report the first failure in
        // hidden-id order.
        let hidden_checks = map_on_threads(hidden_ids.len(), |i| {
            let instance = &response.hidden[i];
            (
                instance.garbled_table().map(|table| table.gid()),
                instance.mapper.has_encrypted_shape(),
                instance.commitment() == commitment.instance_commitments[hidden_ids[i]],
            )
        });
        let mut gids = HashSet::new();
        for (&id, (gid, has_encrypted_shape, matches_commitment)) in
            hidden_ids.iter().zip(hidden_checks)
        {
            let Some(gid) = gid else {
                return Err(format!("hidden instance {id} has a malformed table"));
            };
            if !gids.insert(gid) {
                return Err(format!(
                    "hidden instance {id} reuses the gid of another hidden instance"
                ));
            }
            if !has_encrypted_shape {
                return Err(format!("hidden instance {id} has a malformed mapper"));
            }
            if !matches_commitment {
                return Err(format!(
                    "hidden instance {id} does not match its commitment"
                ));
            }
        }

        let rebuilt_matches = map_on_threads(opened_ids.len(), |i| {
            let opened = &response.opened[i];
            let share_keys: Vec<Key> = opened.shares.iter().map(key_from_fr).collect();
            let rebuilt = Instance::from_seed(stmt, &opened.seed).publish(&share_keys);
            rebuilt.commitment() == commitment.instance_commitments[opened_ids[i]]
        });
        if let Some(i) = rebuilt_matches.iter().position(|matches| !matches) {
            return Err(format!(
                "opened instance {} does not match its commitment",
                opened_ids[i]
            ));
        }

        let known_points = (0..POLYNOMIAL_COUNT)
            .map(|polynomial| {
                KnownPoints::new(
                    opened_ids
                        .iter()
                        .zip(&response.opened)
                        .map(|(&id, opened)| (id + 1, opened.shares[polynomial]))
                        .collect(),
                )
            })
            .collect();
        let script_data = ScriptData::new(commitment, &response);
        let hidden = hidden_ids.iter().copied().zip(response.hidden).collect();
        Ok((
            Self {
                hidden,
                known_points,
            },
            script_data,
        ))
    }

    /// Tries to get an Argo secret from the proof that Assert revealed.
    ///
    /// `row_values[r]` is the value the garbler signed for row `r`, and `row_secrets[r]` is the
    /// adaptor secret `P[r][row_values[r]](0)` extracted from that signature. For each hidden
    /// instance this interpolates its shares, decrypts the labels, and evaluates the table
    /// against `stmt`. It returns the position of the first hidden instance (in hidden-id order)
    /// whose secret matches its disprove hash, and that secret.
    ///
    /// A valid proof gives `None`. Each hidden instance is tried on its own: the garbler made
    /// them, so a malformed one gives no secret and the next one is tried.
    pub fn recover_key(
        &self,
        stmt: &Statement,
        row_values: &[u8],
        row_secrets: &[Fr],
    ) -> Option<(usize, Secret)> {
        let bits = proof_bits(row_values)?;
        if row_secrets.len() != ROW_COUNT {
            return None;
        }
        let hidden_points: Vec<usize> = self.hidden.iter().map(|(id, _)| id + 1).collect();
        // hidden_shares[r][j] = P[r][row_values[r]](hidden id j + 1)
        let hidden_shares: Vec<Vec<Fr>> = row_values
            .iter()
            .zip(row_secrets)
            .enumerate()
            .map(|(row, (&value, &secret))| {
                self.known_points[polynomial_index(row, value)].reveal_all(secret, &hidden_points)
            })
            .collect();

        self.hidden
            .iter()
            .enumerate()
            .find_map(|(position, (_, instance))| {
                let table = instance.garbled_table()?;
                let mut labels = Vec::with_capacity(PROOF_BITS);
                for (row, &value) in row_values.iter().enumerate() {
                    let share_key = key_from_fr(&hidden_shares[row][position]);
                    labels.extend(instance.mapper.decrypt(row, value, &share_key)?);
                }
                let input_mac = InputMac::from_labels(&labels).ok()?;
                let secret = groth16_verifier::evaluate(
                    stmt.verifier_key(),
                    &table,
                    bits.input_bits(),
                    &input_mac,
                )?;
                (disprove_hash(&secret) == instance.disprove_hash).then_some((position, secret))
            })
    }
}
