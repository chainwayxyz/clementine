//! Final operator-proof randomization, independent of all setup randomness.

use ark_bn254::Bn254;
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, VerifyingKey};
use circuits_lib::common::groth16::CircuitGroth16Proof;
use clementine_errors::BridgeError;
use rand::{CryptoRng, RngCore};

/// Uses stock Arkworks, whose two nonzero factors give statistical (not exact)
/// history independence. Rejection depends only on the fixed finite-point domain,
/// never on the garbling. The caller verifies and persists the result before use.
///
/// `proof` must be in the prime-order subgroups, as `CircuitGroth16Proof::from_compressed`
/// ensures, and its validity checked first: scaling a `B` outside G2 by `r1` can erase the
/// off-subgroup part and make an invalid proof valid.
pub(super) fn rerandomize_operator_proof(
    vk: &VerifyingKey<Bn254>,
    proof: CircuitGroth16Proof,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<CircuitGroth16Proof, BridgeError> {
    if proof.a().is_zero() || vk.delta_g2.is_zero() {
        return Err(eyre::eyre!("operator proof A and verifying-key delta must be nonzero").into());
    }
    let proof = proof.into();
    loop {
        let randomized = Groth16::<Bn254>::rerandomize_proof(vk, &proof, rng);
        if !randomized.b.is_zero() && !randomized.c.is_zero() {
            return Ok(CircuitGroth16Proof::new(
                randomized.a,
                randomized.b,
                randomized.c,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Fr, G1Affine, G2Affine};
    use ark_ec::CurveGroup;
    use ark_ff::UniformRand;
    use circuits_lib::common::groth16::{
        fix_groth16_public_inputs, verify_groth16_with_public_inputs,
    };
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn randomization_preserves_full_and_fixed_statements_and_codec() {
        let mut rng = StdRng::seed_from_u64(917);
        let proof = CircuitGroth16Proof::new(
            G1Affine::rand(&mut rng),
            G2Affine::rand(&mut rng),
            G1Affine::rand(&mut rng),
        );
        let ic = G1Affine::rand(&mut rng);
        let input = Fr::from(17u64);
        let delta = G2Affine::rand(&mut rng);
        let vk = VerifyingKey::<Bn254> {
            alpha_g1: *proof.a(),
            beta_g2: *proof.b(),
            gamma_g2: delta,
            delta_g2: delta,
            gamma_abc_g1: vec![(-proof.c().into_group() - ic * input).into_affine(), ic],
        };
        let (fixed, inputs) = fix_groth16_public_inputs(vk.clone(), vec![input], &[0]).unwrap();
        assert!(verify_groth16_with_public_inputs(&proof, &vk, &[input]));
        let randomized = rerandomize_operator_proof(&fixed, proof, &mut rng).unwrap();
        assert_ne!(
            randomized.to_compressed().unwrap(),
            proof.to_compressed().unwrap()
        );
        let decoded =
            CircuitGroth16Proof::from_compressed(&randomized.to_compressed().unwrap()).unwrap();
        assert!(verify_groth16_with_public_inputs(&decoded, &vk, &[input]));
        assert!(verify_groth16_with_public_inputs(&decoded, &fixed, &inputs));

        let invalid = CircuitGroth16Proof::new(
            *proof.a(),
            *proof.b(),
            (proof.c().into_group() + G1Affine::generator()).into_affine(),
        );
        let randomized = rerandomize_operator_proof(&fixed, invalid, &mut rng).unwrap();
        assert!(!verify_groth16_with_public_inputs(
            &randomized,
            &fixed,
            &inputs
        ));
        let infinity = CircuitGroth16Proof::new(G1Affine::identity(), *proof.b(), *proof.c());
        assert!(rerandomize_operator_proof(&fixed, infinity, &mut rng).is_err());
        let mut zero_delta = fixed;
        zero_delta.delta_g2 = G2Affine::identity();
        assert!(rerandomize_operator_proof(&zero_delta, proof, &mut rng).is_err());
    }
}
