//! The Assert adaptor signatures.
//!
//! At setup the watchtower pre-signs the sighash of every Assert row `r` for every value `v`
//! under its per-setup Assert adaptor key, locked to `T[r][v] = P[r][v](0) * G`
//! ([`presign_assert`]). The operator checks all of them ([`verify_assert_presignatures`]).
//! In Assert the operator completes, for each row, the pre-signature of the value its proof has
//! there, which reveals `P[r][v](0)`, and adds its own signature ([`complete_assert_witness`]).
//! The watchtower reads the row values and secrets back from the Assert witness
//! ([`extract_row_secrets`]).

use super::codec;
use super::protocol::{
    scalar_from_secret_key, secret_key_from_scalar, GarbledSetupScriptData, Scalar,
};
use super::schnorr_adaptor::{adapt, extract, pre_sign, verify_pre_signature, PreSignature};
use super::state::GarbledSetupSecretRoot;
use crate::actor::Actor;
use crate::config::protocol::ProtocolParamset;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::assert_tx::AssertInput;
use crate::protocol::tx::post_challenge::{ASSERT_ROW_COUNT, ASSERT_ROW_VALUES};
use crate::protocol::{build_tx, ChallengePathBuildContext, ChallengePathBuildData, TxHandler};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{schnorr, Message, PublicKey, XOnlyPublicKey};
use bitcoin::{taproot, TapSighash, Witness};
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use tx_builder::witness_material::WitnessMaterialExt;
use vsss::GarblerSecrets;

/// The watchtower's Assert adaptor pre-signatures (setup Step 7).
///
/// `rows[r][v]` pre-signs `messages[r]`, the tapscript sighash of Assert row `r`, under the
/// watchtower's Assert adaptor key for the adaptor point of row `r` with value `v`. Both parties
/// persist it (see `Database::insert_garbled_setup_assert_presignatures`): the operator to
/// complete it, the watchtower to extract the adaptor secrets.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct AssertPreSignatures {
    #[borsh(
        serialize_with = "codec::message_digests::serialize",
        deserialize_with = "codec::message_digests::deserialize"
    )]
    pub messages: Vec<Message>,
    /// Fixed-size rows, so a peer cannot send empty rows that decode to more memory than they
    /// take on the wire.
    pub rows: Vec<[AssertPreSignature; ASSERT_ROW_VALUES]>,
}

/// One pre-signature and the adaptor point it is locked to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct AssertPreSignature {
    #[borsh(
        serialize_with = "codec::public_key::serialize",
        deserialize_with = "codec::public_key::deserialize"
    )]
    pub adaptor_point: PublicKey,
    pub pre_signature: PreSignature,
}

fn assert_err(message: impl std::fmt::Display) -> BridgeError {
    BridgeError::from(eyre::eyre!("{message}"))
}

/// The sighashes of Assert's adaptor-signature leaf.
struct AssertSighashes {
    /// One per row; each row has its own code-separator position.
    rows: Vec<Message>,
    /// The operator's signature, checked last.
    operator: TapSighash,
}

impl AssertSighashes {
    fn new(assert_tx: &TxHandler) -> Result<Self, BridgeError> {
        let mut sighashes =
            assert_tx.tap_sighashes_with_code_separators_for_input(AssertInput::AssertConnector)?;
        let operator = sighashes
            .pop()
            .ok_or_else(|| assert_err("Assert leaf has no signature checks"))?;
        if sighashes.len() != ASSERT_ROW_COUNT {
            return Err(assert_err(format!(
                "Assert leaf has {} rows, expected {ASSERT_ROW_COUNT}",
                sighashes.len()
            )));
        }
        let rows = sighashes
            .into_iter()
            .map(|sighash| Message::from_digest(sighash.to_byte_array()))
            .collect();
        Ok(Self { rows, operator })
    }
}

/// Builds the unsigned Assert transaction of a complete challenge path.
pub(crate) fn build_assert_tx(
    paramset: &'static ProtocolParamset,
    challenge_path: ChallengePathBuildData,
) -> Result<TxHandler, BridgeError> {
    build_tx(
        &mut ChallengePathBuildContext::new(paramset, challenge_path),
        TransactionType::Assert,
    )
}

/// Watchtower: pre-signs every row value of `assert_tx` (setup Step 7). The nonce of `(r, v)`
/// comes from the setup secret root, so a retry produces the same pre-signatures.
pub(crate) fn presign_assert(
    assert_tx: &TxHandler,
    script_data: &GarbledSetupScriptData,
    root: &GarbledSetupSecretRoot,
) -> Result<AssertPreSignatures, BridgeError> {
    let keypair = root
        .assert_adaptor_keypair()
        .map_err(|err| assert_err(format!("Assert adaptor key derivation failed: {err}")))?;
    let sighashes = AssertSighashes::new(assert_tx)?;
    let rows = sighashes
        .rows
        .iter()
        .zip(&script_data.adaptor_points)
        .enumerate()
        .map(|(row, (message, points))| {
            let pre_signatures = points
                .iter()
                .zip(0u8..)
                .map(|(adaptor_point, value)| {
                    let nonce_key = root.assert_adaptor_nonce_key(row, value).map_err(|err| {
                        assert_err(format!("Assert nonce key derivation failed: {err}"))
                    })?;
                    let pre_signature = pre_sign(&keypair, message, adaptor_point, &nonce_key)
                        .map_err(|err| {
                            assert_err(format!("pre-signing Assert row {row}: {err}"))
                        })?;
                    Ok(AssertPreSignature {
                        adaptor_point: *adaptor_point,
                        pre_signature,
                    })
                })
                .collect::<Result<Vec<_>, BridgeError>>()?;
            pre_signatures.try_into().map_err(|_| {
                assert_err(format!(
                    "row {row} must have {ASSERT_ROW_VALUES} adaptor points"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(AssertPreSignatures {
        messages: sighashes.rows,
        rows,
    })
}

/// Operator: checks that the watchtower pre-signed every row value of `assert_tx` under
/// `adaptor_key`, for the operator's own adaptor points.
pub(crate) fn verify_assert_presignatures(
    assert_tx: &TxHandler,
    adaptor_key: &XOnlyPublicKey,
    script_data: &GarbledSetupScriptData,
    presignatures: &AssertPreSignatures,
) -> Result<(), BridgeError> {
    let sighashes = AssertSighashes::new(assert_tx)?;
    if presignatures.messages != sighashes.rows {
        return Err(assert_err("pre-signatures are not for this Assert"));
    }
    if presignatures.rows.len() != ASSERT_ROW_COUNT {
        return Err(assert_err(format!(
            "expected {ASSERT_ROW_COUNT} pre-signature rows, got {}",
            presignatures.rows.len()
        )));
    }
    for (row, ((message, points), pre_signatures)) in sighashes
        .rows
        .iter()
        .zip(&script_data.adaptor_points)
        .zip(&presignatures.rows)
        .enumerate()
    {
        if points.len() != ASSERT_ROW_VALUES {
            return Err(assert_err(format!(
                "row {row} must have {ASSERT_ROW_VALUES} adaptor points, got {}",
                points.len()
            )));
        }
        for (value, (point, pre)) in points.iter().zip(pre_signatures).enumerate() {
            if pre.adaptor_point != *point {
                return Err(assert_err(format!(
                    "row {row} value {value} is locked to another adaptor point"
                )));
            }
            verify_pre_signature(adaptor_key, message, point, &pre.pre_signature)
                .map_err(|err| assert_err(format!("row {row} value {value}: {err}")))?;
        }
    }
    Ok(())
}

/// Operator: completes the pre-signature of each row's value with `P[r][v](0)`, adds its own
/// signature, and fills the Assert witness.
///
/// The row signatures depend only on `row_values`, the stored pre-signatures and the garbler
/// secrets, so a retry for the same proof reveals the same values.
pub(crate) fn complete_assert_witness(
    assert_tx: &mut TxHandler,
    adaptor_key: &XOnlyPublicKey,
    presignatures: &AssertPreSignatures,
    row_values: &[u8],
    garbler_secrets: &GarblerSecrets,
    operator: &Actor,
) -> Result<(), BridgeError> {
    let sighashes = AssertSighashes::new(assert_tx)?;
    if presignatures.messages != sighashes.rows {
        return Err(assert_err("stored pre-signatures are not for this Assert"));
    }
    if row_values.len() != ASSERT_ROW_COUNT {
        return Err(assert_err(format!(
            "expected {ASSERT_ROW_COUNT} row values, got {}",
            row_values.len()
        )));
    }
    let mut signatures = Vec::with_capacity(ASSERT_ROW_COUNT + 1);
    for (row, ((message, pre_signatures), &value)) in sighashes
        .rows
        .iter()
        .zip(&presignatures.rows)
        .zip(row_values)
        .enumerate()
    {
        let pre = pre_signatures
            .get(usize::from(value))
            .ok_or_else(|| assert_err(format!("row {row} has no pre-signature for {value}")))?;
        let secret = garbler_secrets
            .adaptor_secret(row, value)
            .ok_or_else(|| assert_err(format!("row {row} has no adaptor secret for {value}")))?;
        let secret = secret_key_from_scalar(secret).map_err(assert_err)?;
        let signature = adapt(&pre.pre_signature, &secret)
            .map_err(|err| assert_err(format!("completing Assert row {row}: {err}")))?;
        SECP.verify_schnorr(&signature, message, adaptor_key)
            .map_err(|err| assert_err(format!("completed Assert row {row} is invalid: {err}")))?;
        signatures.push(signature);
    }
    signatures.push(operator.sign_script_path(sighashes.operator));
    assert_tx.fill_witness_entry(AssertInput::AssertConnector.adaptor_signatures(signatures))?;
    Ok(())
}

/// Watchtower: reads the value and the adaptor secret of each row from the Assert input
/// witness, using the stored pre-signatures.
///
/// The row signature completes the pre-signature with the same `R_hat.x`; extraction checks
/// the secret against that pre-signature's adaptor point.
pub(crate) fn extract_row_secrets(
    presignatures: &AssertPreSignatures,
    witness: &Witness,
) -> Result<(Vec<u8>, Vec<Scalar>), BridgeError> {
    row_signatures(witness)?
        .iter()
        .zip(&presignatures.rows)
        .enumerate()
        .map(|(row, (signature, pre_signatures))| {
            let nonce_x = &signature.serialize()[..32];
            let (value, pre) = pre_signatures
                .iter()
                .zip(0u8..)
                .find(|(pre, _)| {
                    pre.pre_signature.r_hat.x_only_public_key().0.serialize() == nonce_x
                })
                .map(|(pre, value)| (value, pre))
                .ok_or_else(|| assert_err(format!("Assert row {row} matches no pre-signature")))?;
            let secret = extract(&pre.pre_signature, signature, &pre.adaptor_point)
                .map_err(|err| assert_err(format!("Assert row {row}: {err}")))?;
            Ok((value, scalar_from_secret_key(&secret)))
        })
        .collect()
}

/// The row signatures, in row order, of an Assert input witness
/// `[operator_sig, sig_{n-1}, ..., sig_0, script, control_block]`.
fn row_signatures(witness: &Witness) -> Result<Vec<schnorr::Signature>, BridgeError> {
    let items: Vec<&[u8]> = witness.iter().take(ASSERT_ROW_COUNT + 1).collect();
    if items.len() != ASSERT_ROW_COUNT + 1 {
        return Err(assert_err(format!(
            "Assert witness has {} items, expected at least {}",
            witness.len(),
            ASSERT_ROW_COUNT + 1
        )));
    }
    items[1..]
        .iter()
        .rev()
        .enumerate()
        .map(|(row, item)| {
            taproot::Signature::from_slice(item)
                .map(|signature| signature.signature)
                .map_err(|err| assert_err(format!("Assert row {row} signature: {err}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::garbled_setup::test_helpers;
    use bitcoin::secp256k1::PublicKey;
    use rand::{rngs::StdRng, SeedableRng};

    /// A regtest challenge path whose Assert adaptor key is the watchtower's, with the adaptor
    /// points of `secrets`.
    struct Fixture {
        operator: Actor,
        watchtower_root: GarbledSetupSecretRoot,
        adaptor_key: XOnlyPublicKey,
        secrets: GarblerSecrets,
        script_data: GarbledSetupScriptData,
        assert_tx: TxHandler,
    }

    fn fixture() -> Fixture {
        let operator = test_helpers::actor(31);
        let watchtower = test_helpers::actor(32);
        let mut challenge_path = test_helpers::setup_challenge_path(&operator, &watchtower);
        let watchtower_root =
            test_helpers::test_setup_secret_root(&watchtower, challenge_path.source_utxo.outpoint);
        let adaptor_key = watchtower_root
            .assert_adaptor_keypair()
            .unwrap()
            .x_only_public_key()
            .0;
        challenge_path.assert_adaptor_key = Some(adaptor_key);

        let secrets = GarblerSecrets::new(1, 1, &mut StdRng::seed_from_u64(1));
        let adaptor_points = (0..ASSERT_ROW_COUNT)
            .map(|row| {
                (0..ASSERT_ROW_VALUES as u8)
                    .map(|value| {
                        let secret = secrets.adaptor_secret(row, value).unwrap();
                        PublicKey::from_secret_key(&SECP, &secret_key_from_scalar(secret).unwrap())
                    })
                    .collect()
            })
            .collect();
        let script_data = GarbledSetupScriptData {
            adaptor_points,
            disprove_hashes: challenge_path.disprove_hashes.clone(),
        };
        Fixture {
            assert_tx: build_assert_tx(&REGTEST_PARAMSET, challenge_path).unwrap(),
            operator,
            watchtower_root,
            adaptor_key,
            secrets,
            script_data,
        }
    }

    #[test]
    fn presign_verify_complete_and_extract_on_real_assert_sighashes() {
        let Fixture {
            operator,
            watchtower_root,
            adaptor_key,
            secrets,
            script_data,
            mut assert_tx,
        } = fixture();

        let presignatures = presign_assert(&assert_tx, &script_data, &watchtower_root).unwrap();
        verify_assert_presignatures(&assert_tx, &adaptor_key, &script_data, &presignatures)
            .unwrap();
        assert_eq!(
            presign_assert(&assert_tx, &script_data, &watchtower_root).unwrap(),
            presignatures,
            "pre-signing is deterministic"
        );

        let mut tampered = presignatures.clone();
        tampered.rows[3][5].pre_signature.s_hat[31] ^= 1;
        assert!(
            verify_assert_presignatures(&assert_tx, &adaptor_key, &script_data, &tampered).is_err()
        );

        let row_values: Vec<u8> = (0..ASSERT_ROW_COUNT)
            .map(|row| (row % ASSERT_ROW_VALUES) as u8)
            .collect();
        let operator_sighash = AssertSighashes::new(&assert_tx).unwrap().operator;
        complete_assert_witness(
            &mut assert_tx,
            &adaptor_key,
            &presignatures,
            &row_values,
            &secrets,
            &operator,
        )
        .unwrap();
        let tx = assert_tx.ensure_fully_signed().unwrap().into_transaction();
        assert!(
            tx.vsize() <= 10_000,
            "Assert is {} vB, above the TRUC limit",
            tx.vsize()
        );

        let witness = &tx.input[0].witness;
        let operator_signature =
            taproot::Signature::from_slice(witness.iter().next().unwrap()).unwrap();
        SECP.verify_schnorr(
            &operator_signature.signature,
            &Message::from_digest(operator_sighash.to_byte_array()),
            &operator.xonly_pk,
        )
        .unwrap();

        let (values, row_secrets) = extract_row_secrets(&presignatures, witness).unwrap();
        assert_eq!(values, row_values);
        for (row, (value, secret)) in values.iter().zip(row_secrets).enumerate() {
            assert_eq!(Some(secret), secrets.adaptor_secret(row, *value));
        }
    }
}
