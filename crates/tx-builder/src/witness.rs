use bitcoin::taproot;
use bitcoin::Witness;

use clementine_errors::WitnessError;

pub trait WitnessCodec {
    type EncodeInput;

    fn encode_witness(&self, input: &Self::EncodeInput) -> Result<Witness, WitnessError>;
}

pub type KeySpendInput = taproot::Signature;
pub type RawWitnessInput = Vec<Vec<u8>>;
/// One signature slot per key of a signature-only leaf, in key order.
pub type SignaturesInput = Vec<Option<taproot::Signature>>;
pub type AdaptorSignaturesInput = Vec<taproot::Signature>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreimageRevealInput {
    pub signature: taproot::Signature,
    pub preimage: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinternitzCommitInput {
    pub signature: taproot::Signature,
    pub stack_items: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessInput {
    KeySpend(KeySpendInput),
    RawWitness(RawWitnessInput),
    Signatures(SignaturesInput),
    AdaptorSignatures(AdaptorSignaturesInput),
    WinternitzCommit(WinternitzCommitInput),
    PreimageReveal(PreimageRevealInput),
}

impl WitnessInput {
    pub fn kind_name(&self) -> &'static str {
        match self {
            WitnessInput::KeySpend(_) => "KeySpend",
            WitnessInput::RawWitness(_) => "RawWitness",
            WitnessInput::Signatures(_) => "Signatures",
            WitnessInput::AdaptorSignatures(_) => "AdaptorSignatures",
            WitnessInput::WinternitzCommit(_) => "WinternitzCommit",
            WitnessInput::PreimageReveal(_) => "PreimageReveal",
        }
    }
}
