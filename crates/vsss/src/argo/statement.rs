//! The statement that every instance garbles a verifier for, and the proof bits that Assert signs.

use ::argo::garble::groth16_verifier::{self, InputBits, PublicInput, VerifierKey};
use ::argo::utils::error::VerifierKeyError;
use ark_bn254::{Bn254, Fr};
use ark_groth16::{Proof, VerifyingKey};

pub use ::argo::garble::groth16_verifier::Secret;

/// Proof bits that Assert signs. The statement fixes every public input, so these are the bits
/// of `A`, `B` and `C` only.
pub const PROOF_BITS: usize = InputBits::<0>::LEN;

/// A Groth16 verifying key with its public inputs folded in.
#[derive(Clone, Debug, PartialEq)]
pub struct Statement(VerifierKey<0>);

impl Statement {
    /// Fixes `public_inputs`, one per public input of `vk`. Rejects a key whose folded pairing
    /// constant is degenerate.
    pub fn new(vk: &VerifyingKey<Bn254>, public_inputs: &[Fr]) -> Result<Self, VerifierKeyError> {
        let inputs: Vec<_> = public_inputs
            .iter()
            .copied()
            .map(PublicInput::Constant)
            .collect();
        VerifierKey::from_groth16(vk, &inputs).map(Self)
    }

    pub(crate) fn verifier_key(&self) -> &VerifierKey<0> {
        &self.0
    }
}

/// The flat proof bits: `A.x, A.y, B.x.c0, B.x.c1, B.y.c0, B.y.c1, C.x, C.y`, each coordinate
/// least significant bit first. They need not encode points or canonical coordinates; Argo
/// reveals the secret if they don't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofBits(InputBits<0>);

impl ProofBits {
    /// An identity point becomes the coordinates (0, 0), which Argo treats as invalid.
    pub fn from_proof(proof: &Proof<Bn254>) -> Self {
        let input = groth16_verifier::Input::<0> {
            A: proof.a.into(),
            B: proof.b.into(),
            C: proof.c.into(),
            x: [],
        };
        Self(InputBits::from(&input))
    }

    /// `None` unless there are [`PROOF_BITS`] bits.
    pub fn from_flat(bits: &[bool]) -> Option<Self> {
        InputBits::new(bits.to_vec()).ok().map(Self)
    }

    pub fn to_flat(&self) -> &[bool] {
        self.0.bits()
    }

    pub(crate) fn input_bits(&self) -> &InputBits<0> {
        &self.0
    }
}
