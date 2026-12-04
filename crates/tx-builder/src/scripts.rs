//! Concrete script implementations for common Bitcoin script patterns.

use bitcoin::blockdata::opcodes::all::OP_CHECKSIGVERIFY;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::*;
use bitcoin::opcodes::{OP_FALSE, OP_TRUE};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::taproot;
use bitcoin::{ScriptBuf, Witness};
use winternitz::{Parameters, PublicKey, WINTERNITZ_MESSAGE_VERIFIER};

use crate::script::{ScriptLeaf, SpendableScript};
use crate::witness::WinternitzCommitInput;
use crate::witness::{PreimageRevealInput, WitnessCodec};
use clementine_errors::{TxError, WitnessError};
use std::num::NonZeroUsize;

/// `<pk> OP_CHECKSIG` — single-key signature check.
#[derive(Debug, Clone)]
pub struct CheckSig {
    pub pk: XOnlyPublicKey,
}

impl CheckSig {
    pub fn new(pk: XOnlyPublicKey) -> Self {
        Self { pk }
    }
}

impl SpendableScript for CheckSig {
    fn to_script_buf(&self) -> ScriptBuf {
        Builder::new()
            .push_x_only_key(&self.pk)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }
}

/// `<locktime> OP_CSV OP_DROP [<pk> OP_CHECKSIG | OP_TRUE]`
#[derive(Debug, Clone)]
pub struct TimelockScript {
    pub pk: Option<XOnlyPublicKey>,
    pub locktime: u16,
}

impl TimelockScript {
    pub fn new(pk: Option<XOnlyPublicKey>, locktime: u16) -> Self {
        Self { pk, locktime }
    }
}

impl SpendableScript for TimelockScript {
    fn to_script_buf(&self) -> ScriptBuf {
        let builder = Builder::new()
            .push_int(self.locktime as i64)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP);

        match self.pk {
            Some(pk) => builder.push_x_only_key(&pk).push_opcode(OP_CHECKSIG),
            None => builder.push_opcode(bitcoin::opcodes::OP_TRUE),
        }
        .into_script()
    }
}

/// k-of-n threshold multisig using `OP_CHECKSIGADD`.
#[derive(Debug, Clone)]
pub struct Multisig {
    pubkeys: Vec<XOnlyPublicKey>,
    threshold: u32,
}

impl Multisig {
    /// Creates a multisig, rejecting an empty key set or a threshold outside `1..=pubkeys.len()`.
    pub fn new(pubkeys: Vec<XOnlyPublicKey>, threshold: u32) -> Result<Self, TxError> {
        if threshold == 0 || threshold as usize > pubkeys.len() {
            return Err(TxError::InvalidMultisig {
                pubkey_count: pubkeys.len(),
                threshold,
            });
        }
        Ok(Self { pubkeys, threshold })
    }

    /// Creates a multisig with pubkeys sorted in ascending lexicographic order.
    pub fn new_sorted(mut pubkeys: Vec<XOnlyPublicKey>, threshold: u32) -> Result<Self, TxError> {
        pubkeys.sort();
        Self::new(pubkeys, threshold)
    }

    /// Returns the pubkeys in script order.
    pub fn pubkeys(&self) -> &[XOnlyPublicKey] {
        &self.pubkeys
    }

    /// Returns the number of signatures a spend needs.
    pub fn threshold(&self) -> u32 {
        self.threshold
    }
}

impl SpendableScript for Multisig {
    fn to_script_buf(&self) -> ScriptBuf {
        let mut builder = Builder::new()
            .push_x_only_key(&self.pubkeys[0])
            .push_opcode(OP_CHECKSIG);
        for pk in self.pubkeys.iter().skip(1) {
            builder = builder.push_x_only_key(pk).push_opcode(OP_CHECKSIGADD);
        }
        builder
            .push_int(self.threshold as i64)
            .push_opcode(OP_NUMEQUAL)
            .into_script()
    }
}

/// A sequence of signatures under one key, each bound to a distinct tapscript
/// sighash by `OP_CODESEPARATOR`, followed by one signature under a cosigner key:
///
/// `<pk> (OP_TUCK OP_CHECKSIGVERIFY OP_CODESEPARATOR) x (n - 1) OP_CHECKSIGVERIFY <cosigner_pk> OP_CHECKSIG`
///
/// The first signature commits to the default code-separator position
/// (`0xffffffff`). Every subsequent `pk` signature commits to the separator
/// executed by the preceding check. The cosigner signature commits to the same
/// position as the last `pk` signature. The witness carries the `n + 1`
/// signatures in reverse execution order.
#[derive(Debug, Clone)]
pub struct AdaptorSignatures {
    pub pk: XOnlyPublicKey,
    pub signature_count: NonZeroUsize,
    pub cosigner_pk: XOnlyPublicKey,
}

impl AdaptorSignatures {
    pub fn new(
        pk: XOnlyPublicKey,
        signature_count: NonZeroUsize,
        cosigner_pk: XOnlyPublicKey,
    ) -> Self {
        Self {
            pk,
            signature_count,
            cosigner_pk,
        }
    }

    /// Code-separator positions used by the signature checks in execution
    /// order: the `signature_count` checks under `pk`, then the cosigner check.
    pub fn code_separator_positions(&self) -> impl Iterator<Item = u32> {
        let position = |index: usize| {
            if index == 0 {
                u32::MAX
            } else {
                // The x-only key push is opcode position 0. Each preceding
                // TUCK/CHECKSIGVERIFY/CODESEPARATOR group adds 3 opcodes.
                u32::try_from(3 * index)
                    .expect("adaptor signature script exceeds tapscript position range")
            }
        };
        let last = self.signature_count.get() - 1;
        (0..=last)
            .map(position)
            .chain(std::iter::once(position(last)))
    }

    /// Signatures in the witness: one per `pk` check and the cosigner's.
    fn witness_signature_count(&self) -> usize {
        self.signature_count.get() + 1
    }
}

impl SpendableScript for AdaptorSignatures {
    fn to_script_buf(&self) -> ScriptBuf {
        let mut builder = Builder::new().push_x_only_key(&self.pk);
        for _ in 0..self.signature_count.get() - 1 {
            builder = builder
                .push_opcode(OP_TUCK)
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_opcode(OP_CODESEPARATOR);
        }
        builder
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&self.cosigner_pk)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }
}

impl WitnessCodec for AdaptorSignatures {
    type EncodeInput = Vec<taproot::Signature>;

    fn encode_witness(&self, input: &Self::EncodeInput) -> Result<Witness, WitnessError> {
        if input.len() != self.witness_signature_count() {
            return Err(WitnessError::Message(format!(
                "adaptor signature count ({}) does not match script signature count ({})",
                input.len(),
                self.witness_signature_count()
            )));
        }

        Ok(Witness::from_slice(
            &input
                .iter()
                .rev()
                .map(|signature| signature.serialize())
                .collect::<Vec<_>>(),
        ))
    }
}

/// Winternitz one-time-signature commitment followed by a terminal `OP_CHECKSIG`.

#[derive(Debug, Clone)]
pub struct WinternitzCommit {
    pub commitments: Vec<(PublicKey, u32)>,
    pub checksig_pubkey: XOnlyPublicKey,
    pub log_d: u32,
}

impl WinternitzCommit {
    pub fn new(
        commitments: Vec<(PublicKey, u32)>,
        checksig_pubkey: XOnlyPublicKey,
        log_d: u32,
    ) -> Self {
        Self {
            commitments,
            checksig_pubkey,
            log_d,
        }
    }

    pub fn get_params(&self, index: usize) -> Parameters {
        Parameters::new(self.commitments[index].1, self.log_d)
    }
}

impl SpendableScript for WinternitzCommit {
    fn to_script_buf(&self) -> ScriptBuf {
        let mut total_script = ScriptBuf::new();
        for (index, (pubkey, _size)) in self.commitments.iter().enumerate() {
            let params = self.get_params(index);
            let verifier_script =
                WINTERNITZ_MESSAGE_VERIFIER.checksig_verify_and_clear_stack(&params, pubkey);
            total_script.extend(verifier_script.compile().instructions().map(|instruction| {
                instruction.expect("Winternitz verifier script was just compiled")
            }));
        }

        total_script.push_slice(self.checksig_pubkey.serialize());
        total_script.push_opcode(OP_CHECKSIG);
        total_script
    }
}

impl WitnessCodec for WinternitzCommit {
    type EncodeInput = WinternitzCommitInput;

    fn encode_witness(&self, input: &Self::EncodeInput) -> Result<Witness, WitnessError> {
        let mut witness = Witness::new();
        witness.push(input.signature.serialize());
        for stack_item in &input.stack_items {
            witness.push(stack_item);
        }
        Ok(witness)
    }
}

const PREIMAGE_REVEAL_LEN: usize = 32;

/// `OP_SIZE 32 OP_EQUALVERIFY OP_HASH160 <hash> OP_EQUALVERIFY <pk> OP_CHECKSIG`
#[derive(Debug, Clone)]
pub struct PreimageRevealScript {
    pub pk: XOnlyPublicKey,
    pub hash: [u8; 20],
}

impl PreimageRevealScript {
    pub fn new(pk: XOnlyPublicKey, hash: [u8; 20]) -> Self {
        Self { pk, hash }
    }
}

impl SpendableScript for PreimageRevealScript {
    fn to_script_buf(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_SIZE)
            .push_int(PREIMAGE_REVEAL_LEN as i64)
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_HASH160)
            .push_slice(self.hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_x_only_key(&self.pk)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }
}

impl WitnessCodec for PreimageRevealScript {
    type EncodeInput = PreimageRevealInput;

    fn encode_witness(&self, input: &Self::EncodeInput) -> Result<Witness, WitnessError> {
        if input.preimage.len() != PREIMAGE_REVEAL_LEN {
            return Err(WitnessError::InvalidPreimageLength {
                expected: PREIMAGE_REVEAL_LEN,
                actual: input.preimage.len(),
            });
        }

        let actual_hash = bitcoin::hashes::hash160::Hash::hash(&input.preimage);
        if actual_hash != bitcoin::hashes::hash160::Hash::from_byte_array(self.hash) {
            return Err(WitnessError::InvalidPreimageHash);
        }

        let mut witness = Witness::new();
        witness.push(input.signature.serialize());
        witness.push(&input.preimage);
        Ok(witness)
    }
}

/// Sequential `OP_CHECKSIGVERIFY` for each key, then non-executed inscription pushes.
#[derive(Debug, Clone)]
pub struct InscriptionScript {
    pub pubkeys: Vec<XOnlyPublicKey>,
    pub pushes: Vec<PushBytesBuf>,
}

impl InscriptionScript {
    pub fn new(pubkeys: Vec<XOnlyPublicKey>, pushes: Vec<PushBytesBuf>) -> Self {
        Self { pubkeys, pushes }
    }
}

impl SpendableScript for InscriptionScript {
    fn to_script_buf(&self) -> ScriptBuf {
        let mut builder = Builder::new();
        for pk in &self.pubkeys {
            builder = builder.push_x_only_key(pk).push_opcode(OP_CHECKSIGVERIFY);
        }
        builder = builder
            .push_opcode(OP_TRUE)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF);
        for push in &self.pushes {
            builder = builder.push_slice(push);
        }
        builder.push_opcode(OP_ENDIF).into_script()
    }
}

macro_rules! impl_leaf_conversions {
    ($variant:ident, $ty:ty) => {
        impl From<$ty> for ScriptLeaf {
            fn from(value: $ty) -> Self {
                ScriptLeaf::$variant(value)
            }
        }
    };
}

impl_leaf_conversions!(CheckSig, CheckSig);
impl_leaf_conversions!(Timelock, TimelockScript);
impl_leaf_conversions!(Multisig, Multisig);
impl_leaf_conversions!(AdaptorSignatures, AdaptorSignatures);

impl_leaf_conversions!(WinternitzCommit, WinternitzCommit);
impl_leaf_conversions!(PreimageReveal, PreimageRevealScript);
impl_leaf_conversions!(Inscription, InscriptionScript);

#[cfg(test)]
mod tests {
    use super::{AdaptorSignatures, InscriptionScript, Multisig};
    use crate::script::SpendableScript;
    use crate::witness::WitnessCodec;
    use bitcoin::blockdata::opcodes::all::{
        OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_ENDIF, OP_IF, OP_TUCK,
    };
    use bitcoin::opcodes::{OP_FALSE, OP_TRUE};
    use bitcoin::script::{Builder, Instruction, PushBytesBuf};
    use bitcoin::secp256k1::{schnorr, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
    use bitcoin::{taproot, TapSighashType};
    use std::num::NonZeroUsize;

    fn xonly_from_seed(seed: u8) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).expect("valid secret key");
        let kp = Keypair::from_secret_key(&secp, &sk);
        XOnlyPublicKey::from_keypair(&kp).0
    }

    #[test]
    fn inscription_script_uses_checksigverify_then_true_then_if_block() {
        let pk0 = xonly_from_seed(1);
        let pk1 = xonly_from_seed(2);
        let script = InscriptionScript::new(vec![pk0, pk1], vec![PushBytesBuf::from([0xab, 0xcd])])
            .to_script_buf();

        let expected = Builder::new()
            .push_x_only_key(&pk0)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_x_only_key(&pk1)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_TRUE)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(PushBytesBuf::from([0xab, 0xcd]))
            .push_opcode(OP_ENDIF)
            .into_script();

        assert_eq!(script, expected);
    }

    #[test]
    fn multisig_new_preserves_input_order() {
        let pk3 = xonly_from_seed(3);
        let pk1 = xonly_from_seed(1);
        let pk2 = xonly_from_seed(2);
        let multisig = Multisig::new(vec![pk3, pk1, pk2], 2).expect("valid multisig");
        assert_eq!(multisig.pubkeys, vec![pk3, pk1, pk2]);
    }

    #[test]
    fn multisig_new_sorted_orders_pubkeys() {
        let pk3 = xonly_from_seed(3);
        let pk1 = xonly_from_seed(1);
        let pk2 = xonly_from_seed(2);
        let multisig = Multisig::new_sorted(vec![pk3, pk1, pk2], 2).expect("valid multisig");
        assert_eq!(multisig.pubkeys, vec![pk1, pk2, pk3]);
    }

    #[test]
    fn multisig_new_rejects_empty_keys_and_out_of_range_threshold() {
        let pks = vec![xonly_from_seed(1), xonly_from_seed(2)];
        assert!(Multisig::new(vec![], 1).is_err());
        assert!(Multisig::new(pks.clone(), 0).is_err());
        assert!(Multisig::new(pks.clone(), 3).is_err());
        assert!(Multisig::new(pks, 2).is_ok());
    }

    #[test]
    fn adaptor_signatures_script_uses_expected_keys_and_separator_positions() {
        let cosigner_pk = xonly_from_seed(5);
        let script = AdaptorSignatures::new(
            xonly_from_seed(4),
            NonZeroUsize::new(3).expect("non-zero"),
            cosigner_pk,
        );
        let bytes = script.to_script_buf().into_bytes();

        assert_eq!(
            script.code_separator_positions().collect::<Vec<_>>(),
            vec![u32::MAX, 3, 6, 6]
        );

        let decoded_separator_positions = script
            .to_script_buf()
            .instructions()
            .enumerate()
            .filter_map(
                |(position, instruction)| match instruction.expect("valid script") {
                    Instruction::Op(opcode) if opcode == OP_CODESEPARATOR => {
                        Some(u32::try_from(position).expect("opcode position fits in u32"))
                    }
                    _ => None,
                },
            )
            .collect::<Vec<_>>();
        assert_eq!(decoded_separator_positions, vec![3, 6]);

        assert_eq!(bytes.len(), 74);
        assert_eq!(bytes[0], 32);
        assert_eq!(bytes[33], OP_TUCK.to_u8());
        assert_eq!(bytes[34], OP_CHECKSIGVERIFY.to_u8());
        assert_eq!(bytes[35], OP_CODESEPARATOR.to_u8());
        assert_eq!(bytes[36], OP_TUCK.to_u8());
        assert_eq!(bytes[37], OP_CHECKSIGVERIFY.to_u8());
        assert_eq!(bytes[38], OP_CODESEPARATOR.to_u8());
        assert_eq!(bytes[39], OP_CHECKSIGVERIFY.to_u8());
        assert_eq!(bytes[40], 32);
        assert_eq!(&bytes[41..73], &cosigner_pk.serialize());
        assert_eq!(bytes[73], OP_CHECKSIG.to_u8());
    }

    #[test]
    fn adaptor_signatures_witness_requires_the_cosigner_signature() {
        let script = AdaptorSignatures::new(
            xonly_from_seed(4),
            NonZeroUsize::new(2).expect("non-zero"),
            xonly_from_seed(5),
        );
        let signature = |byte: u8| taproot::Signature {
            signature: schnorr::Signature::from_slice(&[byte; 64]).expect("64 bytes"),
            sighash_type: TapSighashType::Default,
        };
        let rows_only = vec![signature(1), signature(2)];
        assert!(script.encode_witness(&rows_only).is_err());

        let all = vec![signature(1), signature(2), signature(3)];
        let witness = script.encode_witness(&all).expect("three signatures");
        assert_eq!(
            witness.iter().next(),
            Some(&signature(3).serialize()[..]),
            "the cosigner signature is witness item 0"
        );
    }
}
