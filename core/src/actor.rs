use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::fmt::Debug;
use std::hash::Hash as StdHash;

use crate::config::protocol::{ProtocolParamset, CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN};
use bitcoin::consensus::encode;
use bitcoin::hashes::Hash as BitcoinHash;
use bitcoin::taproot;
use bitcoin::TapNodeHash;
use bitcoin::{
    secp256k1::{schnorr, Keypair, Message, SecretKey, XOnlyPublicKey},
    Address, OutPoint, TapSighash, TapTweakHash,
};
use clementine_errors::BridgeError;
use clementine_errors::TxError;
use clementine_primitives::TapTweakData;
use clementine_primitives::SECP;
use eyre::Context;
use hkdf::Hkdf;
use sha2::Sha256;
use tx_builder::script::ScriptLeaf;
use tx_builder::scripts::WinternitzCommit;
use tx_builder::spec::SpendSpec;
use tx_builder::txhandler::TxHandler;
use tx_builder::witness::WinternitzCommitInput;
use tx_builder::witness_material::{
    insert_witness_material, WitnessMaterialExt, WitnessMaterialMap,
};

/// Source-bound derivation path for Winternitz secrets used by challenge-path scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WinternitzDerivationPath {
    /// Challenge path identity. Every key derived from this path is bound to
    /// the source UTXO that funded `CircuitGenerated`.
    ChallengePath { source_outpoint: OutPoint },
}

impl WinternitzDerivationPath {
    /// Constructs a Winternitz derivation path for one challenge path source.
    pub fn for_challenge_path_source(source_outpoint: OutPoint) -> Self {
        Self::ChallengePath { source_outpoint }
    }

    fn to_bytes(self) -> Vec<u8> {
        match self {
            Self::ChallengePath { source_outpoint } => {
                let mut bytes = b"clementine/winternitz/challenge-path/v1".to_vec();
                bytes.extend(encode::serialize(&source_outpoint));
                bytes
            }
        }
    }

    /// Returns the parameters for the Winternitz signature.
    pub fn get_params(&self, paramset: &ProtocolParamset) -> winternitz::Parameters {
        winternitz::Parameters::new_by_bit_length(
            CHALLENGE_WINTERNITZ_COMMIT_BYTE_LEN * 8,
            paramset.winternitz_log_d,
        )
    }
}

fn calc_tweaked_keypair(
    keypair: &Keypair,
    merkle_root: Option<TapNodeHash>,
) -> Result<Keypair, BridgeError> {
    Ok(keypair
        .add_xonly_tweak(
            &SECP,
            &TapTweakHash::from_key_and_tweak(keypair.x_only_public_key().0, merkle_root)
                .to_scalar(),
        )
        .wrap_err("Failed to add tweak to keypair")?)
}

pub(crate) fn calc_tweaked_xonly_pk(
    xonly_pk: XOnlyPublicKey,
    merkle_root: Option<TapNodeHash>,
) -> Result<XOnlyPublicKey, BridgeError> {
    Ok(xonly_pk
        .add_tweak(
            &SECP,
            &TapTweakHash::from_key_and_tweak(xonly_pk, merkle_root).to_scalar(),
        )
        .wrap_err("Failed to add tweak to xonly_pk")?
        .0)
}

#[derive(Debug, Clone, Default)]
// A cache that holds tweaked keys so that we do not need to repeatedly calculate them.
// This cache will hold data for only one deposit generally because we need to clone the holder of Actor(owner or signer)
// to spawned threads during deposit and jn general is immutable.
// (Because all grpc functions have &self, we also need to clone Actor to a mutable instance
// to modify the caches)
pub struct TweakCache {
    tweaked_key_cache: HashMap<(XOnlyPublicKey, Option<TapNodeHash>), XOnlyPublicKey>,
    // A cache to hold actors own tweaked keys.
    tweaked_keypair_cache: HashMap<(XOnlyPublicKey, Option<TapNodeHash>), Keypair>,
}

impl TweakCache {
    fn get_tweaked_keypair(
        &mut self,
        keypair: &Keypair,
        merkle_root: Option<TapNodeHash>,
    ) -> Result<&Keypair, BridgeError> {
        match self
            .tweaked_keypair_cache
            .entry((keypair.x_only_public_key().0, merkle_root))
        {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(calc_tweaked_keypair(keypair, merkle_root)?)),
        }
    }

    fn get_tweaked_xonly_key(
        &mut self,
        xonly_pk: XOnlyPublicKey,
        merkle_root: Option<TapNodeHash>,
    ) -> Result<XOnlyPublicKey, BridgeError> {
        match self.tweaked_key_cache.entry((xonly_pk, merkle_root)) {
            Entry::Occupied(entry) => Ok(*entry.get()),
            Entry::Vacant(entry) => {
                Ok(*entry.insert(calc_tweaked_xonly_pk(xonly_pk, merkle_root)?))
            }
        }
    }
}

pub fn verify_schnorr(
    signature: &schnorr::Signature,
    sighash: &Message,
    xonly_pk: XOnlyPublicKey,
    tweak_data: TapTweakData,
    tweak_cache: Option<&mut TweakCache>,
) -> Result<(), BridgeError> {
    let xonly_pk = match tweak_data {
        TapTweakData::KeyPath(merkle_root) => match tweak_cache {
            Some(cache) => cache.get_tweaked_xonly_key(xonly_pk, merkle_root)?,
            None => calc_tweaked_xonly_pk(xonly_pk, merkle_root)?,
        },
        TapTweakData::ScriptPath => xonly_pk,
    };
    SECP.verify_schnorr(signature, sighash, &xonly_pk)
        .map_err(|_| eyre::eyre!("Failed to verify Schnorr signature").into())
}

#[derive(Debug, Clone)]
pub struct Actor {
    pub keypair: Keypair,
    pub xonly_pk: XOnlyPublicKey,
    pub address: Address,
}

impl Actor {
    pub fn new(sk: SecretKey, network: bitcoin::Network) -> Self {
        let keypair = Keypair::from_secret_key(&SECP, &sk);
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let address = Address::p2tr(&SECP, xonly, None, network);

        Actor {
            keypair,
            xonly_pk: xonly,
            address,
        }
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    fn sign_with_tweak(
        &self,
        sighash: TapSighash,
        merkle_root: Option<TapNodeHash>,
        tweak_cache: Option<&mut TweakCache>,
    ) -> Result<schnorr::Signature, BridgeError> {
        let keypair;
        let keypair_ref = match tweak_cache {
            Some(cache) => cache.get_tweaked_keypair(&self.keypair, merkle_root)?,
            None => {
                keypair = calc_tweaked_keypair(&self.keypair, merkle_root)?;
                &keypair
            }
        };

        Ok(clementine_primitives::SECP
            .sign_schnorr(&Message::from_digest(*sighash.as_byte_array()), keypair_ref))
    }

    #[tracing::instrument(skip(self), err(level = tracing::Level::ERROR))]
    fn sign_with_tweak_deterministic(
        &self,
        sighash: TapSighash,
        merkle_root: Option<TapNodeHash>,
        tweak_cache: Option<&mut TweakCache>,
    ) -> Result<schnorr::Signature, BridgeError> {
        let keypair;
        let keypair_ref = match tweak_cache {
            Some(cache) => cache.get_tweaked_keypair(&self.keypair, merkle_root)?,
            None => {
                keypair = calc_tweaked_keypair(&self.keypair, merkle_root)?;
                &keypair
            }
        };

        Ok(clementine_primitives::SECP
            .sign_schnorr_no_aux_rand(&Message::from_digest(*sighash.as_byte_array()), keypair_ref))
    }

    #[tracing::instrument(skip(self))]
    fn sign(&self, sighash: TapSighash) -> schnorr::Signature {
        clementine_primitives::SECP.sign_schnorr(
            &Message::from_digest(*sighash.as_byte_array()),
            &self.keypair,
        )
    }

    /// Signs a BIP-340 script-path sighash with the actor's untweaked key.
    pub fn sign_script_path(&self, sighash: TapSighash) -> schnorr::Signature {
        self.sign(sighash)
    }

    #[tracing::instrument(skip(self))]
    fn sign_deterministic(&self, sighash: TapSighash) -> schnorr::Signature {
        clementine_primitives::SECP.sign_schnorr_no_aux_rand(
            &Message::from_digest(*sighash.as_byte_array()),
            &self.keypair,
        )
    }

    pub fn sign_with_tweak_data(
        &self,
        sighash: TapSighash,
        tweak_data: TapTweakData,
        tweak_cache: Option<&mut TweakCache>,
    ) -> Result<schnorr::Signature, BridgeError> {
        match tweak_data {
            TapTweakData::KeyPath(merkle_root) => {
                self.sign_with_tweak(sighash, merkle_root, tweak_cache)
            }
            TapTweakData::ScriptPath => Ok(self.sign(sighash)),
        }
    }

    /// Signs with deterministic Schnorr nonce data for replay-sensitive payloads.
    pub fn sign_with_tweak_data_deterministic(
        &self,
        sighash: TapSighash,
        tweak_data: TapTweakData,
        tweak_cache: Option<&mut TweakCache>,
    ) -> Result<schnorr::Signature, BridgeError> {
        match tweak_data {
            TapTweakData::KeyPath(merkle_root) => {
                self.sign_with_tweak_deterministic(sighash, merkle_root, tweak_cache)
            }
            TapTweakData::ScriptPath => Ok(self.sign_deterministic(sighash)),
        }
    }

    /// Returns derived Winternitz secret key from the source-bound challenge path.
    pub fn get_derived_winternitz_sk(
        &self,
        path: WinternitzDerivationPath,
    ) -> Result<winternitz::SecretKey, BridgeError> {
        let hkdf = Hkdf::<Sha256>::new(None, self.keypair.secret_key().as_ref());
        let mut derived_key = vec![0u8; 32];
        hkdf.expand(&path.to_bytes(), &mut derived_key)
            .map_err(|err| eyre::eyre!("Winternitz key derivation failed: {err}"))?;
        Ok(derived_key)
    }

    /// Generates a Winternitz public key for the given path.
    pub fn derive_winternitz_pk(
        &self,
        path: WinternitzDerivationPath,
        paramset: &ProtocolParamset,
    ) -> Result<winternitz::PublicKey, BridgeError> {
        let winternitz_params = path.get_params(paramset);

        let altered_secret_key = self.get_derived_winternitz_sk(path)?;
        let public_key = winternitz::generate_public_key(&winternitz_params, &altered_secret_key);

        Ok(public_key)
    }

    /// Signs every unsigned input that this actor's signature alone completes: a key-path spend
    /// of its key, or a leaf whose witness is only signatures and needs no other signer. A leaf
    /// that needs no signature, such as a keyless timelock, is completed too.
    pub fn sign_schnorr<Tx, Input, Output, Leaf>(
        &self,
        txhandler: &mut TxHandler<Tx, Input, Output, Leaf>,
        tweak_cache: Option<&mut TweakCache>,
    ) -> Result<(), BridgeError>
    where
        Tx: Clone,
        Input: Clone + Eq + StdHash + Debug,
        Output: Clone + Eq + StdHash + Debug,
        Leaf: Clone + Debug + PartialEq,
    {
        self.sign_schnorr_with_signatures(txhandler, HashMap::new(), tweak_cache)
    }

    /// Like [`Self::sign_schnorr`], but also completes the inputs that `signatures` holds other
    /// signers' signatures for, adding this actor's signature where the input still needs it.
    /// Inputs that stay incomplete are left unsigned.
    pub fn sign_schnorr_with_signatures<Tx, Input, Output, Leaf>(
        &self,
        txhandler: &mut TxHandler<Tx, Input, Output, Leaf>,
        mut signatures: HashMap<Input, Vec<(XOnlyPublicKey, schnorr::Signature)>>,
        mut tweak_cache: Option<&mut TweakCache>,
    ) -> Result<(), BridgeError>
    where
        Tx: Clone,
        Input: Clone + Eq + StdHash + Debug,
        Output: Clone + Eq + StdHash + Debug,
        Leaf: Clone + Debug + PartialEq,
    {
        let mut materials = WitnessMaterialMap::new();

        for input_idx in 0..txhandler.input_count() {
            let input_id = txhandler.input_for_index(input_idx)?;
            if txhandler.input_has_witness(input_id.clone())? {
                continue;
            }
            let Some(signers) = txhandler.signature_keys_for_input(input_id.clone())? else {
                continue;
            };
            let mut input_signatures = signatures.remove(&input_id).unwrap_or_default();
            let signed_by = || input_signatures.iter().map(|(pk, _)| pk);
            if !signers.is_satisfied_by(signed_by()) {
                if !signers.is_satisfied_by(signed_by().chain([&self.xonly_pk])) {
                    continue;
                }
                let signing = txhandler.signing_sighash_for_input(input_id.clone())?;
                let signature = self.sign_with_tweak_data(
                    signing.sighash,
                    signing.tweak_data,
                    tweak_cache.as_deref_mut(),
                )?;
                input_signatures.push((self.xonly_pk, signature));
            }
            insert_witness_material(&mut materials, input_id.signatures(input_signatures))?;
        }

        txhandler.fill_witnesses(&materials)
    }

    /// Signs the one unsigned preimage-reveal input of `txhandler` and reveals `data` in it.
    pub fn sign_preimage<Tx, Input, Output, Leaf>(
        &self,
        txhandler: &mut TxHandler<Tx, Input, Output, Leaf>,
        data: impl AsRef<[u8]>,
    ) -> Result<(), BridgeError>
    where
        Tx: Clone,
        Input: Clone + Eq + StdHash + Debug,
        Output: Clone + Eq + StdHash + Debug,
        Leaf: Clone + Debug + PartialEq,
    {
        let mut preimage_inputs =
            unsigned_inputs(txhandler)?
                .into_iter()
                .filter_map(|(input_id, script)| match script {
                    Some(ScriptLeaf::PreimageReveal(script)) => Some((input_id, script)),
                    _ => None,
                });
        let Some((input_id, script)) = preimage_inputs.next() else {
            return Ok(());
        };
        if preimage_inputs.next().is_some() {
            return Err(eyre::eyre!(
                "Encountered multiple preimage reveal scripts when attempting to commit to only one."
            )
            .into());
        }
        if script.pk != self.xonly_pk {
            return Err(TxError::NotOwnedScriptPath.into());
        }
        let signature = self.sign(txhandler.tap_sighash_for_input(input_id.clone())?);
        txhandler.fill_witness_entry(input_id.preimage_reveal(signature, data.as_ref().to_vec()))
    }

    pub fn build_winternitz_commit_input(
        &self,
        script: &WinternitzCommit,
        sighash: TapSighash,
        sighash_type: bitcoin::TapSighashType,
        data: &[(Vec<u8>, WinternitzDerivationPath)],
    ) -> Result<WinternitzCommitInput, BridgeError> {
        if script.checksig_pubkey != self.xonly_pk {
            return Err(TxError::NotOwnedScriptPath.into());
        }
        let signature = self.sign(sighash);

        let mut stack_items = Vec::new();
        for (index, (data, path)) in data.iter().enumerate().rev() {
            let secret_key = self.get_derived_winternitz_sk(*path)?;
            let witness = winternitz::WINTERNITZ_MESSAGE_VERIFIER.sign(
                &script.get_params(index),
                &secret_key,
                data,
            );
            stack_items.extend(witness.iter().map(|item| item.to_vec()));
        }

        Ok(WinternitzCommitInput {
            signature: taproot::Signature {
                signature,
                sighash_type,
            },
            stack_items,
        })
    }
}

/// The inputs of `txhandler` that have no witness yet, each with its leaf script if it is
/// spent through a named leaf.
fn unsigned_inputs<Tx, Input, Output, Leaf>(
    txhandler: &TxHandler<Tx, Input, Output, Leaf>,
) -> Result<Vec<(Input, Option<ScriptLeaf>)>, BridgeError>
where
    Tx: Clone,
    Input: Clone + Eq + StdHash + Debug,
    Output: Clone + Eq + StdHash + Debug,
    Leaf: Clone + Debug + PartialEq,
{
    let mut inputs = Vec::new();
    for input_idx in 0..txhandler.input_count() {
        let input_id = txhandler.input_for_index(input_idx)?;
        if txhandler.input_has_witness(input_id.clone())? {
            continue;
        }
        let script = match txhandler.spend(input_id.clone())? {
            SpendSpec::NamedLeaf { leaf, .. } => Some(
                txhandler
                    .named_leaf_script_for_input(input_id.clone())?
                    .ok_or_else(|| {
                        eyre::eyre!("Named leaf {:?} not found on input {:?}", leaf, input_id)
                    })?
                    .clone(),
            ),
            SpendSpec::KeySpend { .. } => None,
        };
        inputs.push((input_id, script));
    }
    Ok(inputs)
}

#[cfg(test)]
mod tests {
    use super::Actor;
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::protocol::custom::{
        builder as custom_builder, current_tx as custom_current_tx, input as custom_input,
        named_leaf_descriptor, output as custom_output, output_from_script_leaves,
        spendable_from_script_leaves, CustomTxHandler,
    };
    use crate::protocol::ids::TransactionType;
    use crate::protocol::spec::SpendSpec;
    use crate::protocol::tx::{move_to_vault::MoveToVaultOutput, reimburse::ReimburseInput};
    use crate::protocol::{TxHandler, TxHandlerBuilder};
    use tx_builder::output::create_taproot_address;

    use crate::{actor::WinternitzDerivationPath, test::common::*};
    use bitcoin::secp256k1::{schnorr, Message, SecretKey};
    use clementine_primitives::SECP;

    use bitcoin::sighash::TapSighashType;
    use bitcoin::transaction::Transaction;

    use bitcoin::script::PushBytesBuf;
    use bitcoin::secp256k1::rand;
    use bitcoin::{Amount, Network, OutPoint, Txid};
    use bitcoincore_rpc::RpcApi;
    use rand::thread_rng;
    use std::str::FromStr;
    use tx_builder::script::ScriptLeaf as RuntimeScriptLeaf;
    use tx_builder::scripts::{
        CheckSig as RuntimeCheckSig, InscriptionScript, Multisig as RuntimeMultisig,
    };
    use winternitz::{execute_script, treepp::script, WINTERNITZ_MESSAGE_VERIFIER};

    fn source(seed: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([seed; 32]),
            vout: 0,
        }
    }

    // Helper: create a TxHandler with a single key spend input.
    fn create_key_spend_tx_handler(actor: &Actor) -> (bitcoin::TxOut, TxHandler) {
        let (tap_addr, spend_info) =
            create_taproot_address(&[], Some(actor.xonly_pk), Network::Regtest);
        // Build a transaction with one input that expects a key spend signature.
        let prevtxo = bitcoin::TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: tap_addr.script_pubkey(),
        };
        let builder = TxHandlerBuilder::new(TransactionType::MoveToVault).add_input(
            ReimburseInput::ReimburseInKickoff,
            tx_utils::spendable_txin(
                OutPoint::default(),
                prevtxo.clone(),
                vec![],
                Some(spend_info),
            ),
            bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            SpendSpec::key_spend(bitcoin::TapSighashType::Default),
        );

        (
            prevtxo,
            builder
                .add_output(
                    MoveToVaultOutput::DepositInMove,
                    tx_utils::unspent_txout(
                        bitcoin::TxOut {
                            value: Amount::from_sat(999),
                            script_pubkey: actor.address.script_pubkey(),
                        },
                        vec![],
                        None,
                    ),
                )
                .finalize(),
        )
    }

    fn create_custom_script_spend_tx_handler(
        actor: &Actor,
        script: RuntimeScriptLeaf,
    ) -> (bitcoin::TxOut, CustomTxHandler) {
        let spendable_input = spendable_from_script_leaves(
            0,
            OutPoint::default(),
            Amount::from_sat(1000),
            vec![script.clone()],
            Some(actor.xonly_pk),
        );
        let prevutxo = spendable_input.get_prevout().clone();
        let (_, output) =
            output_from_script_leaves(0, Amount::from_sat(999), vec![script], Some(actor.xonly_pk));

        let txhandler = custom_builder(0)
            .add_input(
                custom_input(0),
                spendable_input,
                bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                named_leaf_descriptor(0, 0, TapSighashType::Default),
            )
            .add_output(custom_output(0), output)
            .finalize();

        (prevutxo, txhandler)
    }

    #[test]
    fn test_actor_key_spend_verification() {
        let sk = SecretKey::new(&mut thread_rng());
        let actor = Actor::new(sk, Network::Regtest);
        let (utxo, mut txhandler) = create_key_spend_tx_handler(&actor);

        // Actor signs the key spend input.
        actor
            .sign_schnorr(&mut txhandler, None)
            .expect("Key spend signature should succeed");

        // Retrieve the cached transaction from the txhandler.
        let tx: &Transaction = txhandler.transaction();

        tx.verify(|_| Some(utxo.clone()))
            .expect("Expected valid signature for key spend");
    }

    #[test]
    fn test_actor_script_spend_tx_valid() {
        let sk = SecretKey::new(&mut thread_rng());
        let actor = Actor::new(sk, Network::Regtest);
        let (prevutxo, mut txhandler) = create_custom_script_spend_tx_handler(
            &actor,
            RuntimeScriptLeaf::CheckSig(RuntimeCheckSig::new(actor.xonly_pk)),
        );

        actor
            .sign_schnorr(&mut txhandler, None)
            .expect("Script spend partial sign should succeed");

        let tx = custom_current_tx(&txhandler);

        tx.verify(|_| Some(prevutxo.clone()))
            .expect("Invalid transaction");
    }

    #[test]
    fn test_actor_script_spend_sig_valid() {
        let sk = SecretKey::new(&mut thread_rng());
        let actor = Actor::new(sk, Network::Regtest);
        let (_, mut txhandler) = create_custom_script_spend_tx_handler(
            &actor,
            RuntimeScriptLeaf::CheckSig(RuntimeCheckSig::new(actor.xonly_pk)),
        );

        actor
            .sign_schnorr(&mut txhandler, None)
            .expect("Script spend partial sign should succeed");

        let tx = custom_current_tx(&txhandler);

        // For script spend, we extract the witness from the corresponding input.
        // Our dummy witness is expected to contain the signature.
        let witness = &tx.input[0].witness;
        assert!(!witness.is_empty(), "Witness should not be empty");
        let sig = schnorr::Signature::from_slice(&witness[0])
            .expect("Failed to parse Schnorr signature from witness");

        // Compute the sighash expected for a pubkey spend (similar to key spend).
        let sighash = txhandler
            .sighash_for_input(custom_input(0))
            .expect("Sighash computed");

        let message = Message::from_digest(sighash);
        SECP.verify_schnorr(&sig, &message, &actor.xonly_pk)
            .expect("Script spend signature verification failed");
    }

    #[test]
    fn two_of_two_leaves_are_signed_only_with_the_peer_signature() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let peer = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let keys = vec![actor.xonly_pk, peer.xonly_pk];
        let leaves = [
            RuntimeScriptLeaf::Multisig(
                RuntimeMultisig::new(keys.clone(), 2).expect("valid 2-of-2 multisig"),
            ),
            RuntimeScriptLeaf::Inscription(InscriptionScript::new(
                keys,
                vec![PushBytesBuf::from(b"citrea")],
            )),
        ];

        for script in leaves {
            let (prevout, mut txhandler) = create_custom_script_spend_tx_handler(&actor, script);

            actor
                .sign_schnorr(&mut txhandler, None)
                .expect("an input that needs the peer should be skipped");
            assert!(txhandler
                .witness_for_input(custom_input(0))
                .expect("witness lookup")
                .is_none());

            let peer_signature = peer.sign_script_path(
                txhandler
                    .tap_sighash_for_input(custom_input(0))
                    .expect("sighash"),
            );
            actor
                .sign_schnorr_with_signatures(
                    &mut txhandler,
                    HashMap::from([(custom_input(0), vec![(peer.xonly_pk, peer_signature)])]),
                    None,
                )
                .expect("co-signing should succeed");

            custom_current_tx(&txhandler)
                .verify(|_| Some(prevout.clone()))
                .expect("2-of-2 spend should be valid");
        }
    }

    #[test]
    fn sign_schnorr_skips_foreign_inputs() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let foreign = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let (_, mut txhandler) = create_key_spend_tx_handler(&foreign);

        actor
            .sign_schnorr(&mut txhandler, None)
            .expect("foreign inputs should be ignored");

        assert!(
            txhandler
                .witness_for_input(ReimburseInput::ReimburseInKickoff)
                .expect("witness lookup")
                .is_none(),
            "foreign input should not be signed"
        );
    }

    #[test]
    fn actor_new() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let network = Network::Regtest;

        let actor = Actor::new(sk, network);

        assert_eq!(sk.x_only_public_key(&SECP).0, actor.xonly_pk);
    }

    #[test]
    fn sign_taproot_pubkey_spend() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let network = Network::Regtest;
        let actor = Actor::new(sk, network);

        // This transaction is matching with prevouts. Therefore signing will
        // be successful.
        let tx_handler = create_key_spend_tx_handler(&actor).1;
        let sighash = tx_handler
            .tap_sighash_for_input(ReimburseInput::ReimburseInKickoff)
            .expect("calculating pubkey spend sighash");

        let signature = actor.sign(sighash);

        let message = Message::from_digest(*sighash.as_byte_array());
        SECP.verify_schnorr(&signature, &message, &actor.xonly_pk)
            .expect("invalid signature");
    }

    #[test]
    fn sign_taproot_pubkey_spend_tx_with_sighash() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let network = Network::Regtest;
        let actor = Actor::new(sk, network);

        // This transaction is matching with prevouts. Therefore signing will
        // be successful.
        let tx_handler = create_key_spend_tx_handler(&actor).1;
        let x = tx_handler
            .tap_sighash_for_input(ReimburseInput::ReimburseInKickoff)
            .unwrap();
        actor.sign_with_tweak(x, None, None).unwrap();
    }

    #[test]
    fn derive_winternitz_sk_is_path_derived() {
        let actor = Actor::new(SecretKey::from_slice(&[3u8; 32]).unwrap(), Network::Regtest);
        let path = WinternitzDerivationPath::for_challenge_path_source(source(1));

        let secret = actor.get_derived_winternitz_sk(path).unwrap();

        assert_eq!(
            secret,
            hex_literal::hex!("d2f5a6d5bddf7b83535769905815c47451f5a219e2c52d61d2484e3c97233952")
        );
    }

    #[tokio::test]
    async fn derive_winternitz_pk_is_deterministic() {
        let config = create_test_config_with_thread_name().await;
        let actor = Actor::new(config.secret_key, Network::Regtest);

        let params = WinternitzDerivationPath::for_challenge_path_source(source(1));
        let pk0 = actor
            .derive_winternitz_pk(params, config.protocol_paramset)
            .unwrap();
        let pk1 = actor
            .derive_winternitz_pk(params, config.protocol_paramset)
            .unwrap();
        assert_eq!(pk0, pk1);
    }

    #[tokio::test]
    async fn derive_winternitz_pk_changes_with_source_outpoint() {
        let config = create_test_config_with_thread_name().await;
        let actor = Actor::new(config.secret_key, Network::Regtest);

        let base_path = WinternitzDerivationPath::for_challenge_path_source(source(1));
        let alt_path = WinternitzDerivationPath::for_challenge_path_source(source(2));

        let base_pk = actor
            .derive_winternitz_pk(base_path, config.protocol_paramset)
            .unwrap();
        let alt_pk = actor
            .derive_winternitz_pk(alt_path, config.protocol_paramset)
            .unwrap();

        assert_ne!(base_pk, alt_pk);
    }

    impl TweakCache {
        fn get_tweaked_xonly_key_cache_size(&self) -> usize {
            self.tweaked_key_cache.len()
        }
        fn get_tweaked_keypair_cache_size(&self) -> usize {
            self.tweaked_keypair_cache.len()
        }
    }

    #[tokio::test]
    async fn test_tweak_cache() {
        let mut tweak_cache = TweakCache::default();
        let sk = SecretKey::new(&mut rand::thread_rng());
        let keypair = Keypair::from_secret_key(&SECP, &sk);
        let sk2 = SecretKey::new(&mut rand::thread_rng());
        let keypair2 = Keypair::from_secret_key(&SECP, &sk2);
        let sk3 = SecretKey::new(&mut rand::thread_rng());
        let keypair3 = Keypair::from_secret_key(&SECP, &sk3);

        tweak_cache.get_tweaked_keypair(&keypair, None).unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 1);
        tweak_cache
            .get_tweaked_keypair(&keypair, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 2);
        tweak_cache
            .get_tweaked_keypair(&keypair, Some(TapNodeHash::assume_hidden([0x56; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 3);
        tweak_cache
            .get_tweaked_keypair(&keypair, Some(TapNodeHash::assume_hidden([0x57; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 4);
        tweak_cache
            .get_tweaked_keypair(&keypair, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        tweak_cache.get_tweaked_keypair(&keypair, None).unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 4);
        tweak_cache.get_tweaked_keypair(&keypair2, None).unwrap();
        assert!(tweak_cache.get_tweaked_keypair_cache_size() == 5);
        let xonly_pk1 = keypair.x_only_public_key();
        let xonly_pk2 = keypair2.x_only_public_key();
        let xonly_pk3 = keypair3.x_only_public_key();

        // Test for get_tweaked_xonly_key
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk1.0, None)
            .unwrap();
        assert!(tweak_cache.get_tweaked_xonly_key_cache_size() == 1);
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk1.0, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_xonly_key_cache_size() == 2);
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk2.0, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_xonly_key_cache_size() == 3);
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk3.0, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_xonly_key_cache_size() == 4);
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk1.0, None)
            .unwrap();
        tweak_cache
            .get_tweaked_xonly_key(xonly_pk3.0, Some(TapNodeHash::assume_hidden([0x55; 32])))
            .unwrap();
        assert!(tweak_cache.get_tweaked_xonly_key_cache_size() == 4);
    }

    #[tokio::test]
    async fn derive_winternitz_pk_fixed_pk() {
        let actor = Actor::new(
            SecretKey::from_str("451F451F451F451F451F451F451F451F451F451F451F451F451F451F451F451F")
                .unwrap(),
            Network::Regtest,
        );
        let pk = actor
            .derive_winternitz_pk(
                WinternitzDerivationPath::for_challenge_path_source(source(1)),
                &REGTEST_PARAMSET,
            )
            .unwrap();
        assert_eq!(
            actor
                .derive_winternitz_pk(
                    WinternitzDerivationPath::for_challenge_path_source(source(1)),
                    &REGTEST_PARAMSET,
                )
                .unwrap(),
            pk
        );
    }

    #[tokio::test]
    async fn sign_winternitz_signature() {
        let config = create_test_config_with_thread_name().await;
        let actor = Actor::new(config.secret_key, Network::Regtest);

        let path = WinternitzDerivationPath::for_challenge_path_source(source(1));
        let params = path.get_params(config.protocol_paramset);
        let data = vec![7u8; params.message_byte_len() as usize];

        let secret_key = actor.get_derived_winternitz_sk(path).unwrap();
        let witness = WINTERNITZ_MESSAGE_VERIFIER.sign(&params, &secret_key, &data);
        let pk = actor
            .derive_winternitz_pk(path, config.protocol_paramset)
            .unwrap();

        let script = script! {
            { witness }
            { WINTERNITZ_MESSAGE_VERIFIER.checksig_verify_and_clear_stack(&params, &pk) }
            OP_TRUE
        };
        let ret = execute_script(script);
        assert!(ret.success, "{ret}");
    }

    #[tokio::test]
    async fn test_key_spend_signing() {
        // Setup test node and actor
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc();
        let sk = SecretKey::new(&mut thread_rng());
        let actor = Actor::new(sk, Network::Regtest);

        // Create a UTXO controlled by the actor's key spend path
        let (tap_addr, spend_info) =
            create_taproot_address(&[], Some(actor.xonly_pk), Network::Regtest);
        let prevtxo = bitcoin::TxOut {
            value: Amount::from_sat(50000), // Use a reasonable amount
            script_pubkey: tap_addr.script_pubkey(),
        };

        // Fund the address (required for testmempoolaccept)
        let outpoint = rpc
            .send_to_address(&tap_addr, Amount::from_sat(50000))
            .await
            .unwrap();

        rpc.mine_blocks(1).await.unwrap(); // Confirm the funding transaction

        // Build a transaction spending the UTXO with a key path signature.
        let mut builder = TxHandlerBuilder::new(TransactionType::MoveToVault).add_input(
            ReimburseInput::ReimburseInKickoff,
            tx_utils::spendable_txin(outpoint, prevtxo.clone(), vec![], Some(spend_info.clone())),
            bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            SpendSpec::key_spend(bitcoin::TapSighashType::Default),
        );

        // Add a dummy output
        builder = builder.add_output(
            MoveToVaultOutput::DepositInMove,
            tx_utils::unspent_txout(
                bitcoin::TxOut {
                    value: Amount::from_sat(49000), // Account for fee
                    script_pubkey: actor.address.script_pubkey(),
                },
                vec![],
                None,
            ),
        );

        let mut txhandler = builder.finalize();

        actor
            .sign_schnorr(&mut txhandler, None)
            .expect("Key spend signature should succeed");

        // Retrieve the signed transaction
        let tx: &Transaction = txhandler.transaction();

        // Use testmempoolaccept to verify the transaction is valid by consensus rules
        let mempool_accept_result = rpc.test_mempool_accept(&[tx]).await.unwrap();

        assert!(
            mempool_accept_result[0].allowed.unwrap(),
            "Transaction should be allowed in mempool. Rejection reason: {:?}",
            mempool_accept_result[0].reject_reason.as_ref().unwrap()
        );
    }
}
