//! Cut-and-choose and VSSS over Argo garblings.
//!
//! The garbler makes `N` Argo instances and one VSSS polynomial `P[r][v]` of degree `N - K` for
//! each row `r` and row value `v` of the flat proof bits ([`ProofBits::to_flat`], [`ROW_BITS`]
//! bits per row). `P[r][v](0)` is the adaptor secret that the garbler reveals when it signs row
//! `r` with value `v`. `P[r][v](i + 1)` is the key under which instance `i` encrypts the labels of
//! row `r` for value `v` (see [`Mapper`]).
//!
//! The evaluator keeps `K` instances hidden and checks the other `N - K` completely. From the
//! revealed `P[r][v](0)` and the opened shares it interpolates the hidden shares, decrypts the
//! labels of the revealed bits, and evaluates every hidden instance. An invalid proof releases the
//! Argo secret of an honest hidden instance; its [`disprove_hash`] is part of the instance
//! commitment.
//!
//! Message flow: the garbler sends a [`Commitment`], the evaluator picks the hidden ids, the
//! garbler sends a [`Response`], and the evaluator checks it with [`EvaluatorData::verify`].

mod evaluator;
mod garbler;
mod instance;
mod mapper;
mod statement;
#[cfg(test)]
mod tests;

use crate::gsv_vsss::ShareCommits;
use ark_ec::AffineRepr;
use ark_secp256k1::{Affine, Fr, Projective};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
};
use rayon::prelude::*;

pub use evaluator::EvaluatorData;
pub use garbler::GarblerSecrets;
pub use instance::{HiddenInstance, InstanceSeed, disprove_hash, disprove_preimage};
pub use mapper::Mapper;
pub use statement::{PROOF_BITS, ProofBits, Secret, Statement};

/// Argo package and deterministic seed-expansion format.
pub const ARTIFACT_FORMAT_VERSION: u16 = 3;

/// Proof bits per row. Each row is one Assert adaptor signature.
pub const ROW_BITS: usize = 4;
/// Rows of the flat proof bits.
pub const ROW_COUNT: usize = PROOF_BITS / ROW_BITS;
/// Values one row can take.
pub const ROW_VALUES: usize = 1 << ROW_BITS;
/// VSSS polynomials: one per row and row value.
pub(crate) const POLYNOMIAL_COUNT: usize = ROW_COUNT * ROW_VALUES;

const _: () = assert!(PROOF_BITS.is_multiple_of(ROW_BITS));

/// Index of the polynomial `P[row][value]`.
pub(crate) fn polynomial_index(row: usize, value: u8) -> usize {
    row * ROW_VALUES + usize::from(value)
}

/// The value of each row: its [`ROW_BITS`] flat proof bits as a little-endian integer.
pub fn row_values(bits: &ProofBits) -> Vec<u8> {
    bits.to_flat()
        .chunks(ROW_BITS)
        .map(|row| {
            row.iter()
                .rev()
                .fold(0, |value, &bit| (value << 1) | u8::from(bit))
        })
        .collect()
}

/// Inverse of [`row_values`]. `None` unless there are [`ROW_COUNT`] values below [`ROW_VALUES`].
pub fn proof_bits(row_values: &[u8]) -> Option<ProofBits> {
    if row_values.len() != ROW_COUNT || row_values.iter().any(|&v| usize::from(v) >= ROW_VALUES) {
        return None;
    }
    let bits: Vec<bool> = row_values
        .iter()
        .flat_map(|&value| (0..ROW_BITS).map(move |bit| (value >> bit) & 1 == 1))
        .collect();
    ProofBits::from_flat(&bits)
}

/// The garbler's first message.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize)]
pub struct Commitment {
    /// `share_commits[polynomial_index(r, v)].0[x] = P[r][v](x) * G` for `x` in `0..=N`.
    pub share_commits: Vec<ShareCommits<Affine>>,
    /// [`HiddenInstance::commitment`] of every instance.
    pub instance_commitments: Vec<[u8; 32]>,
}

impl Valid for Commitment {
    fn check(&self) -> Result<(), SerializationError> {
        self.share_commits.check()
    }
}

/// Reads the derived encoding, but decodes the share commitments in parallel: decompressing a
/// point takes a square root, and a commitment has about 1.5 million points.
impl CanonicalDeserialize for Commitment {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: Compress,
        validate: Validate,
    ) -> Result<Self, SerializationError> {
        let point_size = Affine::generator().serialized_size(compress);
        let polynomial_count = u64::deserialize_with_mode(&mut reader, compress, validate)?;
        let mut encoded_polynomials = Vec::new();
        for _ in 0..polynomial_count {
            let point_count = u64::deserialize_with_mode(&mut reader, compress, validate)?;
            let byte_count = point_count
                .checked_mul(point_size as u64)
                .ok_or(SerializationError::InvalidData)?;
            let mut bytes = Vec::new();
            (&mut reader).take(byte_count).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != byte_count {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            encoded_polynomials.push(bytes);
        }
        let share_commits = encoded_polynomials
            .par_iter()
            .map(|bytes| {
                bytes
                    .chunks_exact(point_size)
                    .map(|point| Affine::deserialize_with_mode(point, compress, validate))
                    .collect::<Result<_, _>>()
                    .map(ShareCommits)
            })
            .collect::<Result<_, _>>()?;
        let instance_commitments = Vec::deserialize_with_mode(&mut reader, compress, validate)?;
        Ok(Self {
            share_commits,
            instance_commitments,
        })
    }
}

/// An opened instance: its seed and its shares `P[r][v](i + 1)`, by [`polynomial_index`].
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct OpenedInstance {
    pub seed: InstanceSeed,
    pub shares: Vec<Fr>,
}

/// The garbler's answer to the hidden ids.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Response {
    /// The instances that are not hidden, in increasing id order.
    pub opened: Vec<OpenedInstance>,
    /// The hidden instances, in hidden-id order.
    pub hidden: Vec<HiddenInstance>,
}

/// The public data that the challenge-path scripts use. Both parties compute it with
/// [`ScriptData::new`] from the same commitment and response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptData {
    /// `adaptor_points[r][v] = P[r][v](0) * G`.
    pub adaptor_points: Vec<Vec<Projective>>,
    /// The [`disprove_hash`] of each hidden instance, in hidden-id order.
    pub disprove_hashes: Vec<[u8; 20]>,
}

impl ScriptData {
    /// Reads the script data from a commitment and its response. It does not verify them; the
    /// evaluator gets it only from [`EvaluatorData::verify`].
    pub fn new(commitment: &Commitment, response: &Response) -> Self {
        Self {
            adaptor_points: commitment
                .share_commits
                .chunks(ROW_VALUES)
                .map(|row| {
                    row.iter()
                        .filter_map(|commits| commits.0.first().map(|point| point.into_group()))
                        .collect()
                })
                .collect(),
            disprove_hashes: response
                .hidden
                .iter()
                .map(|instance| instance.disprove_hash)
                .collect(),
        }
    }
}

/// Maps `work` over `0..count` on as many threads as rayon has, and returns the results in order.
///
/// Use it instead of rayon when `work` calls arkworks code that uses rayon itself (garbling,
/// batch scalar multiplication, MSM). A rayon worker that waits inside that code runs other jobs
/// on its own stack, so such jobs pile up on one thread and overflow its stack. These threads are
/// not rayon workers: each runs one `work` at a time.
pub(crate) fn map_on_threads<T: Send>(count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let chunk_len = count.div_ceil(rayon::current_num_threads()).max(1);
    let work = &work;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..count)
            .step_by(chunk_len)
            .map(|start| {
                scope.spawn(move || {
                    (start..count.min(start + chunk_len))
                        .map(work)
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// Checks that `hidden_ids` are sorted, unique and below `instance_count`, and returns the other
/// ids in increasing order.
pub(crate) fn opened_ids(
    instance_count: usize,
    hidden_ids: &[usize],
) -> Result<Vec<usize>, String> {
    if !hidden_ids.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err("hidden ids must be sorted and unique".to_string());
    }
    if hidden_ids.last().is_some_and(|&id| id >= instance_count) {
        return Err(format!("hidden ids must be below {instance_count}"));
    }
    Ok((0..instance_count)
        .filter(|id| hidden_ids.binary_search(id).is_err())
        .collect())
}
