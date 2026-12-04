use ark_bn254::{Bn254, Fr};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Valid,
};
use borsh::{BorshDeserialize, BorshSerialize};

type G1 = ark_bn254::G1Affine;
type G2 = ark_bn254::G2Affine;

/// SP1's Groth16 key, `sp1_verifier::GROTH16_VK_BYTES`, as an ark-groth16 prepared key.
pub static PREPARED_VK: &[u8] = include_bytes!("bin/prepared_vk.bin");
/// The development key of `bridge_circuit_host::dev_groth16`, as an ark-groth16 prepared key.
pub static TEST_PREPARED_VK: &[u8] = include_bytes!("bin/test_prepared_vk.bin");

/// The key a Groth16 proof of an SP1 program verifies under. Both keys take the same five
/// public inputs, [`groth16_public_inputs`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub enum Groth16VerificationKey {
    #[default]
    Production,
    /// For SP1 mock proving, which produces no Groth16 proofs. Never allowed on mainnet.
    DevForTesting,
}

impl Groth16VerificationKey {
    const fn prepared_vk(self) -> &'static [u8] {
        match self {
            Self::Production => PREPARED_VK,
            Self::DevForTesting => TEST_PREPARED_VK,
        }
    }

    pub fn is_allowed_on(self, network: bitcoin::Network) -> bool {
        self == Self::Production || network != bitcoin::Network::Bitcoin
    }

    pub fn verifying_key(self) -> Result<VerifyingKey<Bn254>, SerializationError> {
        Ok(PreparedVerifyingKey::<Bn254>::deserialize_uncompressed(self.prepared_vk())?.vk)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct CircuitGroth16Proof {
    a: G1,
    b: G2,
    c: G1,
}

impl CircuitGroth16Proof {
    pub fn new(a: G1, b: G2, c: G1) -> Self {
        Self { a, b, c }
    }

    pub fn a(&self) -> &G1 {
        &self.a
    }

    pub fn b(&self) -> &G2 {
        &self.b
    }

    pub fn c(&self) -> &G1 {
        &self.c
    }

    /// Decodes SP1's (Gnark's) uncompressed encoding of the points.
    pub fn from_seal(seal: &[u8; 256]) -> Result<Self, SerializationError> {
        fn fq(bytes: &[u8]) -> Result<ark_bn254::Fq, SerializationError> {
            let value = ark_bn254::Fq::from_be_bytes_mod_order(bytes);
            if value.into_bigint().to_bytes_be() != bytes {
                return Err(SerializationError::InvalidData);
            }
            Ok(value)
        }
        let a = G1::new_unchecked(fq(&seal[0..32])?, fq(&seal[32..64])?);
        let b = G2::new_unchecked(
            ark_bn254::Fq2::new(fq(&seal[96..128])?, fq(&seal[64..96])?),
            ark_bn254::Fq2::new(fq(&seal[160..192])?, fq(&seal[128..160])?),
        );
        let c = G1::new_unchecked(fq(&seal[192..224])?, fq(&seal[224..256])?);
        a.check()?;
        b.check()?;
        c.check()?;
        Ok(Self::new(a, b, c))
    }

    /// Encodes the points as [`Self::from_seal`] decodes them.
    pub fn to_seal(&self) -> [u8; 256] {
        let coordinates = [
            self.a.x,
            self.a.y,
            self.b.x.c1,
            self.b.x.c0,
            self.b.y.c1,
            self.b.y.c0,
            self.c.x,
            self.c.y,
        ];
        let mut seal = [0u8; 256];
        for (chunk, coordinate) in seal.as_chunks_mut::<32>().0.iter_mut().zip(coordinates) {
            chunk.copy_from_slice(&coordinate.into_bigint().to_bytes_be());
        }
        seal
    }

    pub fn from_compressed(compressed: &[u8; 128]) -> Result<Self, SerializationError> {
        let a = G1::deserialize_compressed(&compressed[0..32])?;
        let b = G2::deserialize_compressed(&compressed[32..96])?;
        let c = G1::deserialize_compressed(&compressed[96..128])?;

        Ok(Self::new(a, b, c))
    }

    pub fn to_compressed(&self) -> Result<[u8; 128], SerializationError> {
        let mut a_compressed = [0u8; 32];
        let mut b_compressed = [0u8; 64];
        let mut c_compressed = [0u8; 32];

        G1::serialize_with_mode(&self.a, &mut a_compressed[..], Compress::Yes)?;
        G2::serialize_with_mode(&self.b, &mut b_compressed[..], Compress::Yes)?;
        G1::serialize_with_mode(&self.c, &mut c_compressed[..], Compress::Yes)?;

        let mut compressed = [0u8; 128];
        compressed[0..32].copy_from_slice(&a_compressed);
        compressed[32..96].copy_from_slice(&b_compressed);
        compressed[96..128].copy_from_slice(&c_compressed);

        Ok(compressed)
    }
}

impl From<CircuitGroth16Proof> for Proof<Bn254> {
    fn from(g16_seal: CircuitGroth16Proof) -> Self {
        Self {
            a: g16_seal.a,
            b: g16_seal.b,
            c: g16_seal.c,
        }
    }
}

pub fn fix_groth16_public_inputs(
    mut vk: VerifyingKey<Bn254>,
    public_inputs: Vec<Fr>,
    fixed_input_indices: &[usize],
) -> Result<(VerifyingKey<Bn254>, Vec<Fr>), String> {
    if vk.gamma_abc_g1.len() != public_inputs.len() + 1 {
        return Err(format!(
            "verifying key gamma_abc_g1 length {} does not match public input length {}",
            vk.gamma_abc_g1.len(),
            public_inputs.len()
        ));
    }
    let fixed_input_indices = fixed_input_indices
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(out_of_range) = fixed_input_indices
        .iter()
        .find(|idx| **idx >= public_inputs.len())
    {
        return Err(format!(
            "fixed input index {out_of_range} exceeds public input length {}",
            public_inputs.len()
        ));
    }
    let mut fixed_gamma = vk.gamma_abc_g1[0].into_group();
    let mut adjusted_gamma = Vec::with_capacity(vk.gamma_abc_g1.len());
    let mut remaining_public_inputs = Vec::new();
    adjusted_gamma.push(vk.gamma_abc_g1[0]);
    for (idx, (gamma, input)) in vk
        .gamma_abc_g1
        .iter()
        .skip(1)
        .zip(public_inputs)
        .enumerate()
    {
        if fixed_input_indices.contains(&idx) {
            fixed_gamma += gamma.mul_bigint(input.into_bigint());
        } else {
            adjusted_gamma.push(*gamma);
            remaining_public_inputs.push(input);
        }
    }
    adjusted_gamma[0] = fixed_gamma.into_affine();
    vk.gamma_abc_g1 = adjusted_gamma;

    Ok((vk, remaining_public_inputs))
}

/// Verify a Groth16 proof against an explicit verifying key and public inputs.
pub fn verify_groth16_with_public_inputs(
    proof: &CircuitGroth16Proof,
    verifying_key: &VerifyingKey<Bn254>,
    public_inputs: &[Fr],
) -> bool {
    if verifying_key.gamma_abc_g1.len() != public_inputs.len() + 1 {
        return false;
    }
    let prepared_vk = ark_groth16::prepare_verifying_key(verifying_key);
    let ark_proof: Proof<Bn254> = (*proof).into();

    ark_groth16::Groth16::<Bn254>::verify_proof(&prepared_vk, &ark_proof, public_inputs)
        .unwrap_or(false)
}

/// Verifies a compressed Groth16 proof that `program`, a Groth16 program key, ran successfully
/// with public values `journal`.
pub fn verify_sp1_groth16(
    compressed_proof: &[u8; 128],
    program: &[u8; 32],
    journal: &[u8],
    verification_key: Groth16VerificationKey,
) -> bool {
    let Ok(proof) = CircuitGroth16Proof::from_compressed(compressed_proof) else {
        return false;
    };
    let public_inputs = public_input_bytes(program, journal);
    match verification_key {
        // SP1's verifier runs on the guest's BN254 precompiles; arkworks would not.
        Groth16VerificationKey::Production => sp1_verifier::Groth16Verifier::verify_gnark_proof(
            &proof.to_seal(),
            &public_inputs,
            &sp1_verifier::GROTH16_VK_BYTES,
        )
        .is_ok(),
        Groth16VerificationKey::DevForTesting => {
            let Ok(prepared_vk) =
                PreparedVerifyingKey::<Bn254>::deserialize_uncompressed(TEST_PREPARED_VK)
            else {
                return false;
            };
            ark_groth16::Groth16::<Bn254>::verify_proof(
                &prepared_vk,
                &proof.into(),
                &public_inputs.map(|input| Fr::from_be_bytes_mod_order(&input)),
            )
            .unwrap_or(false)
        }
    }
}

/// SP1's Groth16 public inputs for a successful run of `program` with public values `journal`.
/// SP1 proofs also commit to a nonce, which Clementine's provers leave at zero.
pub fn groth16_public_inputs(program: &[u8; 32], journal: &[u8]) -> Vec<Fr> {
    public_input_bytes(program, journal)
        .iter()
        .map(|input| Fr::from_be_bytes_mod_order(input))
        .collect()
}

/// The program key, the SHA-256 public values digest, the exit code, the root of SP1's
/// recursion keys and the proof nonce.
fn public_input_bytes(program: &[u8; 32], journal: &[u8]) -> [[u8; 32]; 5] {
    [
        *program,
        sp1_verifier::hash_public_inputs(journal),
        [0; 32],
        *sp1_verifier::VK_ROOT_BYTES,
        [0; 32],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::AffineRepr;

    fn synthetic_vk(input_count: usize) -> VerifyingKey<Bn254> {
        let g1 = G1::generator();
        let g2 = G2::generator();
        VerifyingKey {
            alpha_g1: g1,
            beta_g2: g2,
            gamma_g2: g2,
            delta_g2: g2,
            gamma_abc_g1: (0..=input_count)
                .map(|idx| {
                    g1.mul_bigint(Fr::from((idx + 1) as u64).into_bigint())
                        .into_affine()
                })
                .collect(),
        }
    }

    #[test]
    fn fixes_non_contiguous_public_inputs_into_gamma_abc_zero() {
        let vk = synthetic_vk(5);
        let inputs = vec![
            Fr::from(2u64),
            Fr::from(3u64),
            Fr::from(5u64),
            Fr::from(7u64),
            Fr::from(11u64),
        ];
        let expected_zero = (vk.gamma_abc_g1[0].into_group()
            + vk.gamma_abc_g1[1].mul_bigint(inputs[0].into_bigint())
            + vk.gamma_abc_g1[2].mul_bigint(inputs[1].into_bigint())
            + vk.gamma_abc_g1[5].mul_bigint(inputs[4].into_bigint()))
        .into_affine();

        let (fixed_vk, remaining) =
            fix_groth16_public_inputs(vk.clone(), inputs.clone(), &[0, 1, 4]).unwrap();

        assert_eq!(fixed_vk.gamma_abc_g1.len(), 3);
        assert_eq!(fixed_vk.gamma_abc_g1[0], expected_zero);
        assert_eq!(fixed_vk.gamma_abc_g1[1], vk.gamma_abc_g1[3]);
        assert_eq!(fixed_vk.gamma_abc_g1[2], vk.gamma_abc_g1[4]);
        assert_eq!(remaining, vec![inputs[2], inputs[3]]);
    }

    #[test]
    fn rejects_vk_public_input_length_mismatch() {
        let err =
            fix_groth16_public_inputs(synthetic_vk(2), vec![Fr::from(1u64)], &[0]).unwrap_err();
        assert!(err.contains("does not match public input length"));
    }

    #[test]
    fn seal_encoding_roundtrips_and_rejects_invalid_points() {
        let proof = CircuitGroth16Proof::new(
            G1::generator(),
            G2::generator()
                .mul_bigint(Fr::from(7u64).into_bigint())
                .into_affine(),
            G1::generator()
                .mul_bigint(Fr::from(11u64).into_bigint())
                .into_affine(),
        );
        let seal = proof.to_seal();
        let decoded = CircuitGroth16Proof::from_seal(&seal).unwrap();
        assert_eq!(
            (decoded.a, decoded.b, decoded.c),
            (proof.a, proof.b, proof.c)
        );

        let mut off_curve = seal;
        off_curve[63] ^= 1;
        assert!(CircuitGroth16Proof::from_seal(&off_curve).is_err());
        assert!(CircuitGroth16Proof::from_seal(&[0xff; 256]).is_err());
    }

    /// `PREPARED_VK` is SP1's Groth16 key, converted with the `ark` feature of `sp1-verifier`,
    /// which uses arkworks 0.5, and prepared with this crate's arkworks.
    #[test]
    fn production_prepared_vk_matches_sp1_groth16_vk() {
        use ark_serialize_05::CanonicalSerialize as _;

        let sp1_vk = sp1_verifier::load_ark_groth16_verifying_key_from_bytes(
            &sp1_verifier::GROTH16_VK_BYTES,
        )
        .unwrap();
        let mut sp1_vk_bytes = Vec::new();
        sp1_vk.serialize_uncompressed(&mut sp1_vk_bytes).unwrap();
        let vk = VerifyingKey::<Bn254>::deserialize_uncompressed(&*sp1_vk_bytes).unwrap();
        assert_eq!(
            vk.gamma_abc_g1.len(),
            6,
            "SP1 Groth16 has five public inputs"
        );

        let mut expected = Vec::new();
        ark_groth16::prepare_verifying_key(&vk)
            .serialize_uncompressed(&mut expected)
            .unwrap();
        assert!(
            expected == PREPARED_VK,
            "PREPARED_VK is not SP1's Groth16 key"
        );
    }
}
