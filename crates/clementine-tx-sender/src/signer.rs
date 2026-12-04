use bitcoin::hashes::Hash;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{self, TapNodeHash, TapTweakHash};
use bitcoin::{
    Address, Network, TapSighash, TapSighashType, Transaction, TxOut, Witness, XOnlyPublicKey,
};
use clementine_errors::BridgeError;
use clementine_primitives::TapTweakData;
use eyre::{Context, OptionExt};
use std::sync::LazyLock;

pub(crate) static SECP: LazyLock<Secp256k1<All>> = LazyLock::new(Secp256k1::new);

#[cfg(feature = "citrea")]
use sha2::{Digest, Sha256};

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

#[derive(Clone, Debug)]
pub(crate) struct TxSenderSigningKey {
    keypair: Keypair,
    xonly_pk: XOnlyPublicKey,
    address: Address,
}

impl TxSenderSigningKey {
    pub(crate) fn new(secret_key: SecretKey, network: Network) -> Self {
        let keypair = Keypair::from_secret_key(&SECP, &secret_key);
        let (xonly, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let address = Address::p2tr(&SECP, xonly, None, network);

        Self {
            keypair,
            xonly_pk: xonly,
            address,
        }
    }

    pub(crate) fn address(&self) -> &Address {
        &self.address
    }

    pub(crate) fn xonly_pk(&self) -> XOnlyPublicKey {
        self.xonly_pk
    }

    pub(crate) fn sign_with_tweak_data(
        &self,
        sighash: TapSighash,
        tweak_data: TapTweakData,
    ) -> Result<schnorr::Signature, BridgeError> {
        let keypair;
        let keypair_ref = match tweak_data {
            TapTweakData::KeyPath(merkle_root) => {
                keypair = calc_tweaked_keypair(&self.keypair, merkle_root)?;
                &keypair
            }
            TapTweakData::ScriptPath => &self.keypair,
        };

        Ok(SECP.sign_schnorr(&Message::from_digest(sighash.to_byte_array()), keypair_ref))
    }

    /// Key-path signs `tx.input[i]` for each `(i, merkle_root)` in `inputs`, where
    /// `merkle_root` tweaks this key in the spent output. `prevouts` holds the spent output
    /// of every input of `tx`, in input order.
    pub(crate) fn sign_key_path_inputs(
        &self,
        tx: &mut Transaction,
        prevouts: &[TxOut],
        inputs: impl IntoIterator<Item = (usize, Option<TapNodeHash>)>,
    ) -> Result<(), BridgeError> {
        let mut cache = SighashCache::new(tx);
        for (input_index, merkle_root) in inputs {
            let sighash = cache
                .taproot_key_spend_signature_hash(
                    input_index,
                    &Prevouts::All(prevouts),
                    TapSighashType::Default,
                )
                .wrap_err("Failed to compute taproot key-spend sighash")?;
            let signature =
                self.sign_with_tweak_data(sighash, TapTweakData::KeyPath(merkle_root))?;
            *cache
                .witness_mut(input_index)
                .ok_or_eyre("Signed input index is out of range")? =
                Witness::p2tr_key_spend(&taproot::Signature {
                    signature,
                    sighash_type: TapSighashType::Default,
                });
        }
        Ok(())
    }

    /// Signs a blob using ECDSA and returns (signature, public_key).
    /// This is used for Citrea DA payload authentication.
    /// Returns (signature, public_key) as serialized bytes.
    #[cfg(feature = "citrea")]
    pub(crate) fn sign_blob(&self, blob: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let secret_key = self.keypair.secret_key();
        let message = {
            let mut hasher = Sha256::default();
            hasher.update(blob);
            hasher.finalize().into()
        };
        let public_key = self.keypair.public_key();
        let msg = Message::from_digest(message);
        let sig = SECP.sign_ecdsa(&msg, &secret_key);
        (
            sig.serialize_compact().to_vec(),
            public_key.serialize().to_vec(),
        )
    }
}
