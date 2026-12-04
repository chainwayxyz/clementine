//! BIP340 single-signer adaptor signatures.
//!
//! A pre-signature on `msg` for the adaptor point `T = tG` is `(R_hat, s_hat)` with
//! `R_hat = R + T`. Adding `t` to `s_hat` gives an ordinary BIP340 signature with nonce point
//! `R_hat`, and anyone holding the pre-signature and that signature learns `t`.
//!
//! BIP340 uses the even-y form of `R_hat` and of the public key. With `g = +1` if `R_hat` has even
//! y and `g = -1` otherwise, and `x'` the secret key of the even-y public key:
//!
//! - pre-sign: `s_hat = g*k + e*x'`, `e = H_BIP340(R_hat.x || P.x || msg)`;
//! - verify: `s_hat*G == g*(R_hat - T) + e*P`;
//! - adapt: `s = s_hat + g*t`, signature `(R_hat.x, s)`;
//! - extract: `t = g*(s - s_hat)`.

use super::codec;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::key::{Keypair, Parity};
use bitcoin::secp256k1::{schnorr, Message, PublicKey, Scalar, SecretKey, XOnlyPublicKey};
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_primitives::SECP;

const NONCE_TAG: &[u8] = b"Clementine/assert-adaptor-nonce";
const CHALLENGE_TAG: &[u8] = b"BIP0340/challenge";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SchnorrAdaptorError {
    #[error("adaptor nonce is not a valid scalar")]
    InvalidNonce,
    #[error("adaptor pre-signature does not verify")]
    InvalidPreSignature,
    #[error("signature does not complete the adaptor pre-signature")]
    SignatureMismatch,
}

/// A BIP340 adaptor pre-signature `(R_hat, s_hat)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PreSignature {
    #[borsh(
        serialize_with = "codec::public_key::serialize",
        deserialize_with = "codec::public_key::deserialize"
    )]
    pub r_hat: PublicKey,
    pub s_hat: [u8; 32],
}

/// Whether BIP340 negates `point` to get its even-y form.
fn has_odd_y(point: &PublicKey) -> bool {
    point.x_only_public_key().1 == Parity::Odd
}

impl PreSignature {
    /// `g = -1`: BIP340 negates `R_hat` to get its even-y form.
    fn negates_nonce(&self) -> bool {
        has_odd_y(&self.r_hat)
    }

    fn s_hat(&self) -> Result<SecretKey, SchnorrAdaptorError> {
        SecretKey::from_slice(&self.s_hat).map_err(|_| SchnorrAdaptorError::InvalidPreSignature)
    }
}

/// Pre-signs `msg` for the adaptor point `adaptor_point`.
///
/// The nonce is `tagged_hash(nonce_key || msg || T)`. `nonce_key` must be secret and unique to
/// the signing key and the `(row, value)` being signed; including `msg` and `T` means that one
/// nonce is never used for two different messages or adaptor points.
pub fn pre_sign(
    keypair: &Keypair,
    msg: &Message,
    adaptor_point: &PublicKey,
    nonce_key: &[u8; 32],
) -> Result<PreSignature, SchnorrAdaptorError> {
    let nonce_hash = tagged_hash(
        NONCE_TAG,
        &[nonce_key, msg.as_ref(), &adaptor_point.serialize()],
    );
    let k = SecretKey::from_slice(&nonce_hash).map_err(|_| SchnorrAdaptorError::InvalidNonce)?;
    let r_hat = PublicKey::from_secret_key(&SECP, &k)
        .combine(adaptor_point)
        .map_err(|_| SchnorrAdaptorError::InvalidNonce)?;

    let (xonly_pk, parity) = keypair.x_only_public_key();
    let even_secret = match parity {
        Parity::Even => keypair.secret_key(),
        Parity::Odd => keypair.secret_key().negate(),
    };
    let e = challenge(&r_hat, &xonly_pk, msg)?;
    let k = if has_odd_y(&r_hat) { k.negate() } else { k };
    let s_hat = even_secret
        .mul_tweak(&e)
        .and_then(|e_x| k.add_tweak(&Scalar::from(e_x)))
        .map_err(|_| SchnorrAdaptorError::InvalidNonce)?;
    Ok(PreSignature {
        r_hat,
        s_hat: s_hat.secret_bytes(),
    })
}

/// Checks `s_hat*G == g*(R_hat - T) + e*P`.
pub fn verify_pre_signature(
    xonly_pk: &XOnlyPublicKey,
    msg: &Message,
    adaptor_point: &PublicKey,
    pre: &PreSignature,
) -> Result<(), SchnorrAdaptorError> {
    let invalid = |_| SchnorrAdaptorError::InvalidPreSignature;
    let s_hat_point = PublicKey::from_secret_key(&SECP, &pre.s_hat()?);
    let nonce_point = pre
        .r_hat
        .combine(&adaptor_point.negate(&SECP))
        .map_err(invalid)?;
    let nonce_point = if pre.negates_nonce() {
        nonce_point.negate(&SECP)
    } else {
        nonce_point
    };
    let e = challenge(&pre.r_hat, xonly_pk, msg)?;
    let e_p = xonly_pk
        .public_key(Parity::Even)
        .mul_tweak(&SECP, &e)
        .map_err(invalid)?;
    if nonce_point.combine(&e_p).map_err(invalid)? != s_hat_point {
        return Err(SchnorrAdaptorError::InvalidPreSignature);
    }
    Ok(())
}

/// Completes `pre` with the adaptor secret: the signature `(R_hat.x, s_hat + g*t)`.
pub fn adapt(
    pre: &PreSignature,
    adaptor_secret: &SecretKey,
) -> Result<schnorr::Signature, SchnorrAdaptorError> {
    let t = if pre.negates_nonce() {
        adaptor_secret.negate()
    } else {
        *adaptor_secret
    };
    let s = pre
        .s_hat()?
        .add_tweak(&Scalar::from(t))
        .map_err(|_| SchnorrAdaptorError::InvalidPreSignature)?;
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&pre.r_hat.x_only_public_key().0.serialize());
    bytes[32..].copy_from_slice(&s.secret_bytes());
    schnorr::Signature::from_slice(&bytes).map_err(|_| SchnorrAdaptorError::InvalidPreSignature)
}

/// Extracts `t = g*(s - s_hat)` from a signature that completes `pre`, and checks `t*G == T`.
pub fn extract(
    pre: &PreSignature,
    signature: &schnorr::Signature,
    adaptor_point: &PublicKey,
) -> Result<SecretKey, SchnorrAdaptorError> {
    let mismatch = |_| SchnorrAdaptorError::SignatureMismatch;
    let bytes = signature.serialize();
    if bytes[..32] != pre.r_hat.x_only_public_key().0.serialize() {
        return Err(SchnorrAdaptorError::SignatureMismatch);
    }
    let s = SecretKey::from_slice(&bytes[32..]).map_err(mismatch)?;
    let t = s
        .add_tweak(&Scalar::from(pre.s_hat()?.negate()))
        .map_err(mismatch)?;
    let t = if pre.negates_nonce() { t.negate() } else { t };
    if PublicKey::from_secret_key(&SECP, &t) != *adaptor_point {
        return Err(SchnorrAdaptorError::SignatureMismatch);
    }
    Ok(t)
}

/// The BIP340 challenge `e = H_BIP340/challenge(R_hat.x || P.x || msg) mod n`.
fn challenge(
    r_hat: &PublicKey,
    xonly_pk: &XOnlyPublicKey,
    msg: &Message,
) -> Result<Scalar, SchnorrAdaptorError> {
    let hash = tagged_hash(
        CHALLENGE_TAG,
        &[
            &r_hat.x_only_public_key().0.serialize(),
            &xonly_pk.serialize(),
            msg.as_ref(),
        ],
    );
    // A hash of at least n has probability about 2^-128.
    Scalar::from_be_bytes(hash).map_err(|_| SchnorrAdaptorError::InvalidNonce)
}

/// BIP340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || parts...)`.
fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(byte: u8) -> Keypair {
        Keypair::from_secret_key(&SECP, &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    /// Signs with enough (key, message, adaptor) triples to cover both parities of the public
    /// key and of `R_hat`.
    #[test]
    fn adapt_verifies_and_extract_returns_the_secret() {
        let mut parities = std::collections::HashSet::new();
        for i in 1..=16u8 {
            let keypair = keypair(i);
            let msg = Message::from_digest([i.wrapping_mul(7); 32]);
            let t = SecretKey::from_slice(&[i.wrapping_add(100); 32]).unwrap();
            let adaptor_point = PublicKey::from_secret_key(&SECP, &t);

            let pre = pre_sign(&keypair, &msg, &adaptor_point, &[i; 32]).unwrap();
            let xonly_pk = keypair.x_only_public_key().0;
            verify_pre_signature(&xonly_pk, &msg, &adaptor_point, &pre).unwrap();

            let signature = adapt(&pre, &t).unwrap();
            SECP.verify_schnorr(&signature, &msg, &xonly_pk).unwrap();
            assert_eq!(extract(&pre, &signature, &adaptor_point).unwrap(), t);
            parities.insert((keypair.x_only_public_key().1, pre.negates_nonce()));
        }
        assert_eq!(parities.len(), 4, "all parity combinations are covered");
    }

    #[test]
    fn tampered_pre_signature_and_foreign_signature_are_rejected() {
        let keypair = keypair(1);
        let xonly_pk = keypair.x_only_public_key().0;
        let msg = Message::from_digest([2; 32]);
        let t = SecretKey::from_slice(&[3; 32]).unwrap();
        let adaptor_point = PublicKey::from_secret_key(&SECP, &t);
        let pre = pre_sign(&keypair, &msg, &adaptor_point, &[4; 32]).unwrap();

        let mut tampered = pre;
        tampered.s_hat[31] ^= 1;
        assert_eq!(
            verify_pre_signature(&xonly_pk, &msg, &adaptor_point, &tampered),
            Err(SchnorrAdaptorError::InvalidPreSignature)
        );
        let other_point =
            PublicKey::from_secret_key(&SECP, &SecretKey::from_slice(&[5; 32]).unwrap());
        assert_eq!(
            verify_pre_signature(&xonly_pk, &msg, &other_point, &pre),
            Err(SchnorrAdaptorError::InvalidPreSignature)
        );

        let other_pre = pre_sign(&keypair, &msg, &adaptor_point, &[6; 32]).unwrap();
        let other_signature = adapt(&other_pre, &t).unwrap();
        assert_eq!(
            extract(&pre, &other_signature, &adaptor_point),
            Err(SchnorrAdaptorError::SignatureMismatch)
        );
    }
}
