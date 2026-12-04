//! Development Groth16 proofs for SP1 mock proving, which produces no Groth16 proofs.
//!
//! They take SP1's public inputs but prove nothing about execution. Their key,
//! [`Groth16VerificationKey::DevForTesting`], is never accepted on mainnet.
//!
//! [`Groth16VerificationKey::DevForTesting`]: circuits_lib::common::groth16::Groth16VerificationKey

use std::sync::OnceLock;

use ark_bn254::{Bn254, Fr};
use ark_ff::Zero;
use ark_groth16::{Groth16, ProvingKey};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use circuits_lib::common::groth16::{groth16_public_inputs, CircuitGroth16Proof};
use eyre::{eyre, Result};
use rand::{rngs::StdRng, SeedableRng};

const PUBLIC_INPUT_COUNT: usize = 5;
const SETUP_RNG_SEED: [u8; 32] = [0x43; 32];
const PROOF_RNG_SEED: [u8; 32] = [0x16; 32];

static DEV_GROTH16_PROVING_KEY: OnceLock<ProvingKey<Bn254>> = OnceLock::new();

#[derive(Clone)]
struct FivePublicInputDummyCircuit {
    public_inputs: [Option<Fr>; PUBLIC_INPUT_COUNT],
}

impl ConstraintSynthesizer<Fr> for FivePublicInputDummyCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for public_input in self.public_inputs {
            let _ =
                cs.new_input_variable(|| public_input.ok_or(SynthesisError::AssignmentMissing))?;
        }

        cs.enforce_r1cs_constraint(
            || ark_relations::lc!(),
            || ark_relations::lc!(),
            || ark_relations::lc!(),
        )?;

        Ok(())
    }
}

fn dev_groth16_proving_key() -> &'static ProvingKey<Bn254> {
    DEV_GROTH16_PROVING_KEY.get_or_init(|| {
        let mut rng = StdRng::from_seed(SETUP_RNG_SEED);
        Groth16::<Bn254>::generate_random_parameters_with_reduction(
            FivePublicInputDummyCircuit {
                public_inputs: [Some(Fr::zero()); PUBLIC_INPUT_COUNT],
            },
            &mut rng,
        )
        .expect("fixed dummy Groth16 circuit setup must succeed")
    })
}

/// A development proof that `program` ran with public values `journal`.
pub fn prove(program: &[u8; 32], journal: &[u8]) -> Result<CircuitGroth16Proof> {
    let public_inputs: [Fr; PUBLIC_INPUT_COUNT] = groth16_public_inputs(program, journal)
        .try_into()
        .map_err(|_| eyre!("SP1 Groth16 proofs have five public inputs"))?;
    let mut rng = StdRng::from_seed(PROOF_RNG_SEED);
    let proof = Groth16::<Bn254>::create_random_proof_with_reduction(
        FivePublicInputDummyCircuit {
            public_inputs: public_inputs.map(Some),
        },
        dev_groth16_proving_key(),
        &mut rng,
    )
    .map_err(|err| eyre!("failed to create dev dummy Groth16 proof: {err}"))?;
    Ok(CircuitGroth16Proof::new(proof.a, proof.b, proof.c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_serialize::CanonicalSerialize;
    use circuits_lib::common::groth16::{
        verify_sp1_groth16, Groth16VerificationKey, TEST_PREPARED_VK,
    };

    #[test]
    fn dev_prepared_verifying_key_matches_circuit_fixture() {
        let mut bytes = Vec::new();
        ark_groth16::prepare_verifying_key(&dev_groth16_proving_key().vk)
            .serialize_uncompressed(&mut bytes)
            .unwrap();
        assert!(bytes == TEST_PREPARED_VK);
    }

    #[test]
    fn dev_proof_verifies_only_for_its_program_and_journal() {
        let program = [7; 32];
        let proof = prove(&program, b"journal")
            .unwrap()
            .to_compressed()
            .unwrap();
        let verify = |program: &[u8; 32], journal: &[u8], key| {
            verify_sp1_groth16(&proof, program, journal, key)
        };

        assert!(verify(
            &program,
            b"journal",
            Groth16VerificationKey::DevForTesting
        ));
        assert!(!verify(
            &program,
            b"other",
            Groth16VerificationKey::DevForTesting
        ));
        assert!(!verify(
            &[8; 32],
            b"journal",
            Groth16VerificationKey::DevForTesting
        ));
        assert!(!verify(
            &program,
            b"journal",
            Groth16VerificationKey::Production
        ));
    }
}
