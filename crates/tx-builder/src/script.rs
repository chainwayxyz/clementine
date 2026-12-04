use bitcoin::{taproot, ScriptBuf, Witness, XOnlyPublicKey};

use crate::witness::{WitnessCodec, WitnessInput};
use clementine_errors::WitnessError;

/// A concrete leaf script that can be serialized into a tapscript leaf.
pub trait SpendableScript {
    fn to_script_buf(&self) -> ScriptBuf;
}

/// A concrete heterogeneous tapscript leaf used at runtime.
#[derive(Debug, Clone)]
pub enum ScriptLeaf {
    CheckSig(crate::scripts::CheckSig),
    Timelock(crate::scripts::TimelockScript),
    Multisig(crate::scripts::Multisig),
    AdaptorSignatures(crate::scripts::AdaptorSignatures),

    WinternitzCommit(crate::scripts::WinternitzCommit),
    PreimageReveal(crate::scripts::PreimageRevealScript),
    Inscription(crate::scripts::InscriptionScript),
}

/// The keys whose Schnorr signatures are the whole witness of a spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureKeys {
    /// Keys in witness slot order.
    pub keys: Vec<XOnlyPublicKey>,
    /// How many of `keys` sign. A witness carries exactly this many signatures, because a
    /// k-of-n multisig ends in `<k> OP_NUMEQUAL`.
    pub threshold: usize,
}

impl SignatureKeys {
    /// Keys that must all sign.
    pub fn all(keys: Vec<XOnlyPublicKey>) -> Self {
        let threshold = keys.len();
        Self { keys, threshold }
    }

    /// Whether signatures from `signers` complete the spend.
    pub fn is_satisfied_by<'a>(
        &self,
        signers: impl IntoIterator<Item = &'a XOnlyPublicKey>,
    ) -> bool {
        let signers: Vec<_> = signers.into_iter().collect();
        self.keys.iter().filter(|key| signers.contains(key)).count() >= self.threshold
    }

    /// Encodes one witness item per key. Items are pushed in reverse key order, so the first
    /// key's signature ends up on top of the stack. A key without a signature gets an empty item.
    fn encode_witness(
        &self,
        slots: &[Option<taproot::Signature>],
    ) -> Result<Witness, WitnessError> {
        if slots.len() != self.keys.len() {
            return Err(WitnessError::Message(format!(
                "signature slot count ({}) does not match key count ({})",
                slots.len(),
                self.keys.len()
            )));
        }
        let signature_count = slots.iter().filter(|slot| slot.is_some()).count();
        if signature_count != self.threshold {
            return Err(WitnessError::Message(format!(
                "spend needs exactly {} signatures, got {signature_count}",
                self.threshold
            )));
        }

        let mut witness = Witness::new();
        for slot in slots.iter().rev() {
            match slot {
                Some(signature) => witness.push(signature.serialize()),
                None => witness.push([]),
            }
        }
        Ok(witness)
    }
}

impl ScriptLeaf {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ScriptLeaf::CheckSig(_) => "CheckSig",
            ScriptLeaf::Timelock(_) => "Timelock",
            ScriptLeaf::Multisig(_) => "Multisig",
            ScriptLeaf::AdaptorSignatures(_) => "AdaptorSignatures",

            ScriptLeaf::WinternitzCommit(_) => "WinternitzCommit",
            ScriptLeaf::PreimageReveal(_) => "PreimageReveal",
            ScriptLeaf::Inscription(_) => "Inscription",
        }
    }

    pub fn encode_witness(&self, input: &WitnessInput) -> Result<Witness, WitnessError> {
        let mismatch = || {
            WitnessError::Message(format!(
                "witness input does not match script type: expected {}, got {}",
                self.kind_name(),
                input.kind_name()
            ))
        };
        match (self, input) {
            (_, WitnessInput::RawWitness(items)) => {
                let mut witness = Witness::new();
                for item in items {
                    witness.push(item);
                }
                Ok(witness)
            }
            (_, WitnessInput::Signatures(slots)) => self
                .signature_keys()
                .ok_or_else(mismatch)?
                .encode_witness(slots),
            (ScriptLeaf::AdaptorSignatures(script), WitnessInput::AdaptorSignatures(input)) => {
                script.encode_witness(input)
            }

            (ScriptLeaf::WinternitzCommit(script), WitnessInput::WinternitzCommit(input)) => {
                script.encode_witness(input)
            }
            (ScriptLeaf::PreimageReveal(script), WitnessInput::PreimageReveal(input)) => {
                script.encode_witness(input)
            }
            _ => Err(mismatch()),
        }
    }

    pub fn to_script_buf(&self) -> ScriptBuf {
        SpendableScript::to_script_buf(self)
    }

    /// The signers of a leaf whose witness is only Schnorr signatures, or `None` if its witness
    /// needs other data.
    pub fn signature_keys(&self) -> Option<SignatureKeys> {
        match self {
            ScriptLeaf::CheckSig(script) => Some(SignatureKeys::all(vec![script.pk])),
            ScriptLeaf::Timelock(script) => {
                Some(SignatureKeys::all(script.pk.into_iter().collect()))
            }
            ScriptLeaf::Multisig(script) => Some(SignatureKeys {
                keys: script.pubkeys().to_vec(),
                threshold: script.threshold() as usize,
            }),
            ScriptLeaf::Inscription(script) => Some(SignatureKeys::all(script.pubkeys.clone())),
            ScriptLeaf::AdaptorSignatures(_)
            | ScriptLeaf::WinternitzCommit(_)
            | ScriptLeaf::PreimageReveal(_) => None,
        }
    }
}

impl SpendableScript for ScriptLeaf {
    fn to_script_buf(&self) -> ScriptBuf {
        match self {
            ScriptLeaf::CheckSig(script) => script.to_script_buf(),
            ScriptLeaf::Timelock(script) => script.to_script_buf(),
            ScriptLeaf::Multisig(script) => script.to_script_buf(),
            ScriptLeaf::AdaptorSignatures(script) => script.to_script_buf(),

            ScriptLeaf::WinternitzCommit(script) => script.to_script_buf(),
            ScriptLeaf::PreimageReveal(script) => script.to_script_buf(),
            ScriptLeaf::Inscription(script) => script.to_script_buf(),
        }
    }
}
