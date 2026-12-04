//! Step 0 measurements for the Argo challenge path: one instance at full size, and the VSSS work
//! for `N = 181`, `K = 7` from a sample of polynomials.

use argo::garble::groth16_verifier::{
    InputBits, Label, PublicInput, Table, VerifierKey, evaluate, garble,
};
use ark_bn254::{Bn254, Fr as BnFr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_groth16::Groth16;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_relations::lc;
use ark_secp256k1::Fr;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::time::{Duration, Instant};
use vsss::argo::{ProofBits, ROW_BITS, ROW_COUNT, ROW_VALUES};
use vsss::{KnownPoints, Polynomial, Secp256k1, ShareCommits, key_from_fr};

const N: usize = 181;
const K: usize = 7;
const POLYNOMIALS: usize = ROW_COUNT * ROW_VALUES;
const SAMPLE_POLYNOMIALS: usize = 64;

#[derive(Clone)]
struct MulAdd {
    a: Option<BnFr>,
    b: Option<BnFr>,
}

impl ConstraintSynthesizer<BnFr> for MulAdd {
    fn generate_constraints(self, cs: ConstraintSystemRef<BnFr>) -> Result<(), SynthesisError> {
        let a = cs.new_witness_variable(|| self.a.ok_or(SynthesisError::AssignmentMissing))?;
        let b = cs.new_witness_variable(|| self.b.ok_or(SynthesisError::AssignmentMissing))?;
        let c = cs.new_input_variable(|| {
            Ok(self.a.ok_or(SynthesisError::AssignmentMissing)?
                * self.b.ok_or(SynthesisError::AssignmentMissing)?)
        })?;
        let d = cs.new_input_variable(|| {
            Ok(self.a.ok_or(SynthesisError::AssignmentMissing)?
                + self.b.ok_or(SynthesisError::AssignmentMissing)?)
        })?;
        cs.enforce_r1cs_constraint(|| lc!() + a, || lc!() + b, || lc!() + c)?;
        cs.enforce_r1cs_constraint(|| lc!() + a + b, || lc!() + Variable::One, || lc!() + d)?;
        Ok(())
    }
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

fn mib(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn main() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let (a, b) = (BnFr::from(3u64), BnFr::from(11u64));
    let (pk, vk) =
        Groth16::<Bn254>::circuit_specific_setup(MulAdd { a: None, b: None }, &mut rng).unwrap();
    let circuit = MulAdd {
        a: Some(a),
        b: Some(b),
    };
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng).unwrap();
    let verifier_key = VerifierKey::<0>::from_groth16(
        &vk,
        &[PublicInput::Constant(a * b), PublicInput::Constant(a + b)],
    )
    .unwrap();

    println!("== One Argo instance ==");
    let (garbling, t_garble) = timed(|| garble(&verifier_key, [7; 32]).unwrap());
    let mut table_bytes = Vec::new();
    garbling
        .table
        .serialize_compressed(&mut table_bytes)
        .unwrap();
    let (table, t_parse) = timed(|| {
        let table = Table::<0>::deserialize_compressed(table_bytes.as_slice()).unwrap();
        assert!(table.has_garbled_shape());
        table
    });
    let mapper_bytes = POLYNOMIALS * ROW_BITS * size_of::<Label>();
    println!("garble: {t_garble:?}, parse + shape check: {t_parse:?}");
    println!(
        "|T| = {:.2} MiB, mapper = {:.2} MiB",
        mib(table_bytes.len()),
        mib(mapper_bytes)
    );

    let input_bits = |bits: &ProofBits| InputBits::<0>::new(bits.to_flat().to_vec()).unwrap();
    let eval = |bits: &InputBits<0>| {
        timed(|| {
            let input_mac = garbling.input_mac_key.encode_bits(bits);
            evaluate(&verifier_key, &table, bits, &input_mac)
        })
    };
    let (none, t_eval_valid) = eval(&input_bits(&ProofBits::from_proof(&proof)));
    assert!(none.is_none());
    let mut wrong_proof = proof.clone();
    wrong_proof.a = (G1Projective::from(proof.a) + G1Affine::generator()).into_affine();
    let (released, t_eval_wrong) = eval(&input_bits(&ProofBits::from_proof(&wrong_proof)));
    assert_eq!(released, Some(garbling.secret));
    let mut off_curve = ProofBits::from_proof(&proof).to_flat().to_vec();
    off_curve[0] ^= true;
    let (released, t_eval_off_curve) = eval(&InputBits::new(off_curve).unwrap());
    assert_eq!(released, Some(garbling.secret));
    println!(
        "eval: valid proof {t_eval_valid:?}, wrong proof {t_eval_wrong:?}, off-curve proof \
         {t_eval_off_curve:?}"
    );

    println!("== VSSS, N = {N}, K = {K}, {POLYNOMIALS} polynomials (from {SAMPLE_POLYNOMIALS}) ==");
    let scale = |d: Duration| d * (POLYNOMIALS / SAMPLE_POLYNOMIALS) as u32;
    let secp = Secp256k1::new();
    let (shares, t_shares) = timed(|| {
        (0..SAMPLE_POLYNOMIALS)
            .map(|_| {
                Polynomial::<Fr>::rand(&mut rng, N - K)
                    .shares(N + 1)
                    .into_iter()
                    .map(|(_, share)| share)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    });
    let (commits, t_commit) = timed(|| {
        shares
            .iter()
            .map(|s| ShareCommits(secp.generator_batch_mul(s)))
            .collect::<Vec<_>>()
    });
    let ((), t_consistency) = timed(|| {
        for commit in &commits {
            commit.verify_self_consistence(N - K).unwrap();
        }
    });
    let (_, t_mapper_keys) = timed(|| {
        shares
            .iter()
            .flat_map(|s| s.iter().map(key_from_fr))
            .count()
    });
    let known = KnownPoints::new((1..=N - K).map(|x| (x, shares[0][x])).collect());
    let hidden: Vec<usize> = (N - K + 1..=N).collect();
    let (_, t_interpolate) = timed(|| known.reveal_all(shares[0][0], &hidden));
    let commitment_bytes = commits.compressed_size() / SAMPLE_POLYNOMIALS * POLYNOMIALS;
    println!(
        "garbler: shares {:?}, share commitments {:?}, share keys {:?}",
        scale(t_shares),
        scale(t_commit),
        scale(t_mapper_keys)
    );
    println!(
        "evaluator: consistency check {:?}, opened-share check ~ share commitments x {}/{}",
        scale(t_consistency),
        N - K,
        N + 1
    );
    println!(
        "Disprove: interpolation for {ROW_COUNT} rows {:?}, plus {K} x (parse + eval)",
        t_interpolate * ROW_COUNT as u32
    );

    println!("== Totals ==");
    let instance_bytes = table_bytes.len() + mapper_bytes;
    println!(
        "OperatorGarbledCommitment ~ {:.1} MiB",
        mib(commitment_bytes + N * 32)
    );
    println!(
        "OperatorGarbledResponse ~ {:.1} MiB ({} opened x {POLYNOMIALS} shares + {K} hidden instances)",
        mib((N - K) * (32 + POLYNOMIALS * 32) + K * instance_bytes),
        N - K
    );
    println!(
        "evaluator data ~ {:.1} MiB",
        mib(POLYNOMIALS * (N - K) * 40 + K * instance_bytes)
    );
    println!(
        "operator garbling ({N} + {K} instances) ~ {:?}",
        t_garble * (N + K) as u32
    );
    println!(
        "watchtower rebuild ({} opened instances) ~ {:?}",
        N - K,
        t_garble * (N - K) as u32
    );
}
