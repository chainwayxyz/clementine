//! Cut-and-choose over Argo on a small Groth16 circuit, with 2 opened and 2 hidden instances.

use super::instance::Instance;
use super::*;
use crate::gsv_vsss::Secp256k1;
use ark_bn254::{Bn254, Fr as BnFr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_groth16::{Groth16, Proof};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_relations::lc;
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const OPENED: usize = 2;
const HIDDEN_IDS: [usize; 2] = [1, 2];

/// Knowledge of `a, b` with `ab = c` and `a + b = d` for public `(c, d)`.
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

struct Fixture {
    stmt: Statement,
    vk: ark_groth16::VerifyingKey<Bn254>,
    public_inputs: [BnFr; 2],
    proof: Proof<Bn254>,
    /// A valid proof for other public inputs.
    other_statement_proof: Proof<Bn254>,
    secrets: GarblerSecrets,
    commitment: Commitment,
    response: Response,
    evaluator: EvaluatorData,
    script_data: ScriptData,
}

/// One setup shared by all tests.
fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let (pk, vk) =
            Groth16::<Bn254>::circuit_specific_setup(MulAdd { a: None, b: None }, &mut rng)
                .unwrap();
        let mut prove = |a: u64, b: u64| {
            let (a, b) = (BnFr::from(a), BnFr::from(b));
            let circuit = MulAdd {
                a: Some(a),
                b: Some(b),
            };
            let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng).unwrap();
            let public_inputs = [a * b, a + b];
            assert!(Groth16::<Bn254>::verify(&vk, &public_inputs, &proof).unwrap());
            (proof, public_inputs)
        };
        let (proof, public_inputs) = prove(3, 11);
        let (other_statement_proof, _) = prove(5, 7);
        let stmt = Statement::new(&vk, &public_inputs).unwrap();

        let secrets = GarblerSecrets::new(OPENED, HIDDEN_IDS.len(), &mut rng);
        let commitment = secrets.commit(&stmt);
        let response = secrets.open(&stmt, &HIDDEN_IDS).unwrap();
        let (evaluator, script_data) =
            EvaluatorData::verify(&stmt, &commitment, &HIDDEN_IDS, response.clone(), &mut rng)
                .unwrap();
        Fixture {
            stmt,
            vk,
            public_inputs,
            proof,
            other_statement_proof,
            secrets,
            commitment,
            response,
            evaluator,
            script_data,
        }
    })
}

/// The row values of `bits` and the adaptor secrets that signing them reveals.
fn assert_rows(bits: &ProofBits) -> (Vec<u8>, Vec<Fr>) {
    let values = row_values(bits);
    let secrets = values
        .iter()
        .enumerate()
        .map(|(row, &value)| fixture().secrets.adaptor_secret(row, value).unwrap())
        .collect();
    (values, secrets)
}

/// The honest proof with `A` moved by the generator: on the curve, but it does not verify.
fn wrong_proof() -> ProofBits {
    let mut proof = fixture().proof.clone();
    proof.a = (G1Projective::from(proof.a) + G1Affine::generator()).into_affine();
    ProofBits::from_proof(&proof)
}

#[test]
fn row_values_round_trip() {
    let bits = ProofBits::from_proof(&fixture().proof);
    let values = row_values(&bits);
    assert_eq!(values.len(), ROW_COUNT);
    assert_eq!(proof_bits(&values), Some(bits));
    assert_eq!(proof_bits(&values[1..]), None);
    let mut out_of_range = values;
    out_of_range[0] = ROW_VALUES as u8;
    assert_eq!(proof_bits(&out_of_range), None);
}

#[test]
fn both_parties_get_the_same_script_data() {
    let f = fixture();
    assert_eq!(ScriptData::new(&f.commitment, &f.response), f.script_data);
    assert_eq!(f.script_data.disprove_hashes.len(), HIDDEN_IDS.len());
    let secp = Secp256k1::new();
    let secret = f.secrets.adaptor_secret(7, 3).unwrap();
    assert_eq!(
        f.script_data.adaptor_points[7][3],
        secp.generator_batch_mul(&[secret])[0]
    );
}

#[test]
fn valid_proof_releases_no_key() {
    let f = fixture();
    let (values, secrets) = assert_rows(&ProofBits::from_proof(&f.proof));
    assert_eq!(f.evaluator.recover_key(&f.stmt, &values, &secrets), None);
}

#[test]
fn invalid_proof_releases_a_key_that_matches_its_disprove_hash() {
    let f = fixture();
    let mut off_curve = ProofBits::from_proof(&f.proof).to_flat().to_vec();
    off_curve[0] ^= true;
    let off_curve = ProofBits::from_flat(&off_curve).unwrap();
    let identity_a = Proof {
        a: G1Affine::identity(),
        ..f.proof.clone()
    };

    for bits in [
        wrong_proof(),
        off_curve,
        ProofBits::from_proof(&f.other_statement_proof),
        ProofBits::from_proof(&identity_a),
    ] {
        let (values, secrets) = assert_rows(&bits);
        let (position, key) = f.evaluator.recover_key(&f.stmt, &values, &secrets).unwrap();
        assert_eq!(position, 0);
        assert_eq!(disprove_hash(&key), f.script_data.disprove_hashes[0]);
    }
}

#[test]
fn malformed_hidden_instance_does_not_stop_the_others() {
    let f = fixture();
    let (values, secrets) = assert_rows(&wrong_proof());

    let mut other_seed = Vec::new();
    Instance::from_seed(&f.stmt, &[9; 32])
        .table
        .serialize_compressed(&mut other_seed)
        .unwrap();
    let honest = &f.evaluator.hidden[0].1.table;
    let mut trailing = honest.clone();
    trailing.push(0);
    let tables = [
        other_seed,
        vec![0u8; 1024],
        honest[..honest.len() - 1].to_vec(),
        trailing,
    ];

    for table in tables {
        let mut evaluator = f.evaluator.clone();
        evaluator.hidden[0].1.table = table;
        let (position, key) = evaluator.recover_key(&f.stmt, &values, &secrets).unwrap();
        assert_eq!(position, 1);
        assert_eq!(disprove_hash(&key), f.script_data.disprove_hashes[1]);
    }
}

#[test]
fn tampered_response_fails_verify() {
    let f = fixture();
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let mut verify = |response: Response| {
        EvaluatorData::verify(&f.stmt, &f.commitment, &HIDDEN_IDS, response, &mut rng).unwrap_err()
    };

    let mut response = f.response.clone();
    response.opened[0].shares[5] += Fr::from(1u64);
    assert!(verify(response).contains("opened instance 0 shares do not match"));

    let mut response = f.response.clone();
    response.opened[1].seed[0] ^= 1;
    assert!(verify(response).contains("opened instance 3 does not match"));

    let mut response = f.response.clone();
    response.hidden[0].disprove_hash[0] ^= 1;
    assert!(verify(response).contains("hidden instance 1 does not match"));

    let mut response = f.response.clone();
    response.hidden[0].table = vec![0u8; 1024];
    assert!(verify(response).contains("malformed table"));

    let mut response = f.response.clone();
    response.hidden[1] = response.hidden[0].clone();
    assert!(verify(response).contains("hidden instance 2 reuses the gid"));

    let err = EvaluatorData::verify(
        &f.stmt,
        &f.commitment,
        &[2, 1],
        f.response.clone(),
        &mut ChaCha20Rng::seed_from_u64(2),
    );
    assert!(err.is_err());
}

#[test]
fn commitment_above_degree_n_minus_k_fails_verify() {
    let f = fixture();
    let mut commitment = f.commitment.clone();
    // No opened share covers a hidden point, so only the degree check can reject it.
    let hidden_point = HIDDEN_IDS[1] + 1;
    let point = &mut commitment.share_commits[0].0[hidden_point];
    *point = (*point + Affine::generator()).into_affine();

    let err = EvaluatorData::verify(
        &f.stmt,
        &commitment,
        &HIDDEN_IDS,
        f.response.clone(),
        &mut ChaCha20Rng::seed_from_u64(2),
    )
    .unwrap_err();
    assert!(err.contains("do not lie on polynomials of degree"), "{err}");
}

#[test]
fn commitment_round_trips_and_rejects_truncation() {
    let f = fixture();
    let mut bytes = Vec::new();
    f.commitment.serialize_compressed(&mut bytes).unwrap();
    assert_eq!(
        Commitment::deserialize_compressed(&bytes[..]).unwrap(),
        f.commitment
    );
    // Inside the first polynomial's share commitments, then inside the instance commitments.
    for len in [100, bytes.len() - 1] {
        assert!(Commitment::deserialize_compressed(&bytes[..len]).is_err());
    }
}

#[test]
fn randomized_valid_proof_releases_no_key() {
    let f = fixture();
    let mut rng = ChaCha20Rng::seed_from_u64(991);
    let randomized = Groth16::<Bn254>::rerandomize_proof(&f.vk, &f.proof, &mut rng);
    assert_ne!(randomized, f.proof);
    assert!(Groth16::<Bn254>::verify(&f.vk, &f.public_inputs, &randomized).unwrap());
    let (values, secrets) = assert_rows(&ProofBits::from_proof(&randomized));
    assert_eq!(f.evaluator.recover_key(&f.stmt, &values, &secrets), None);
}

#[test]
fn disprove_preimage_hashes_the_little_endian_secret() {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&[4, 3, 2, 1]);
    assert_eq!(
        disprove_preimage(&Secret::from(0x0102_0304u64)),
        <[u8; 32]>::from(Sha256::digest(bytes))
    );
}

#[test]
fn statement_rejects_the_wrong_number_of_public_inputs() {
    let f = fixture();
    assert!(Statement::new(&f.vk, &f.public_inputs[..1]).is_err());
    assert!(Statement::new(&f.vk, &[f.public_inputs[0]; 3]).is_err());
}
