//! # Transaction Signing Utilities
//!
//! This module provides logic signing the transactions used in the Clementine bridge.
//! [`load_garbling_setup_build_context`] loads the stored garbled setup pair that building
//! challenge-path transactions needs.

use crate::actor::{verify_schnorr, Actor, TweakCache};
use crate::config::protocol::ProtocolParamset;
use crate::config::BridgeConfig;
use crate::database::{Database, DatabaseTransaction};
use crate::garbled_setup::OrdinarySignatureShare;
use crate::proto::OrderedSignatures;
use crate::protocol::create::BatchName;
use crate::protocol::deposit::{DepositData, KickoffData};
use crate::protocol::ids::{Input, TransactionType};
use crate::protocol::sighash::create_signed_kickoffs;
use crate::protocol::signed_kickoff_ids;
use crate::protocol::tx::reimburse::ReimburseInput;
use crate::protocol::{
    BuildContextView, GarblingSetupBuildContext, OperatorBuildData, TxCache, TxHandler,
};
use crate::states::DutyTx;
use bitcoin::secp256k1::constants::SCHNORR_SIGNATURE_SIZE;
use bitcoin::secp256k1::{schnorr, Message};
use bitcoin::{OutPoint, Transaction, Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use eyre::Context;
use std::collections::HashMap;
use tonic::Status;
use tx_sender_types::TxMetadata;

/// How a saved Schnorr signature is matched onto a built transaction input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedSignatureKey {
    Protocol {
        tx_type: TransactionType,
        input: Input,
    },
    TxInput {
        txid: Txid,
        vin: u32,
    },
}

/// A Schnorr signature reconstructed locally for witness filling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSchnorrSignature {
    pub key: SavedSignatureKey,
    pub signer_xonly_pk: XOnlyPublicKey,
    pub signature: schnorr::Signature,
}

impl SavedSchnorrSignature {
    pub fn from_setup_share(share: OrdinarySignatureShare, peer_xonly_pk: XOnlyPublicKey) -> Self {
        Self {
            key: SavedSignatureKey::TxInput {
                txid: share.txid,
                vin: share.vin,
            },
            signer_xonly_pk: peer_xonly_pk,
            signature: share.signature,
        }
    }

    fn matches_tx(&self, txhandler: &TxHandler) -> Result<Option<Input>, BridgeError> {
        match &self.key {
            SavedSignatureKey::Protocol { tx_type, input } => {
                if *tx_type == txhandler.tx_type() {
                    Ok(Some(*input))
                } else {
                    Ok(None)
                }
            }
            SavedSignatureKey::TxInput { txid, vin } => {
                if *txid != txhandler.txid() {
                    return Ok(None);
                }
                Ok(Some(txhandler.input_for_index(*vin as usize)?))
            }
        }
    }
}

/// Groups the saved `signatures` for the unsigned inputs of `txhandler` by input.
fn saved_signatures_by_input(
    txhandler: &TxHandler,
    signatures: &[SavedSchnorrSignature],
) -> Result<HashMap<Input, Vec<(XOnlyPublicKey, schnorr::Signature)>>, BridgeError> {
    let mut by_input: HashMap<Input, Vec<_>> = HashMap::new();
    for saved_signature in signatures {
        let Some(input_id) = saved_signature.matches_tx(txhandler)? else {
            continue;
        };
        if txhandler.input_has_witness(input_id)? {
            continue;
        }
        by_input
            .entry(input_id)
            .or_default()
            .push((saved_signature.signer_xonly_pk, saved_signature.signature));
    }
    Ok(by_input)
}

pub(crate) fn apply_schnorr_signatures(
    signer: &Actor,
    txhandler: &mut TxHandler,
    signatures: &[SavedSchnorrSignature],
    tweak_cache: Option<&mut TweakCache>,
) -> Result<(), BridgeError> {
    let signatures = saved_signatures_by_input(txhandler, signatures)?;
    signer.sign_schnorr_with_signatures(txhandler, signatures, tweak_cache)
}

/// Builds and signs `batch` for the challenge path of the setup at `source_outpoint`, for the
/// caller to queue.
pub(crate) async fn signed_challenge_txs(
    signer: &Actor,
    db: &Database,
    paramset: &'static ProtocolParamset,
    source_outpoint: OutPoint,
    batch: BatchName,
) -> Result<Vec<DutyTx>, BridgeError> {
    let mut setup_ctx =
        load_garbling_setup_build_context(db, None, source_outpoint, paramset).await?;
    let operator_xonly_pk = setup_ctx.operator_xonly_pk();
    let watchtower_xonly_pk = setup_ctx.watchtower_xonly_pk();
    let signed = create_and_sign_txs(signer, batch, db.clone(), &mut setup_ctx).await?;
    Ok(signed
        .into_iter()
        .map(|(tx_type, tx)| {
            DutyTx::new(
                TxMetadata::new(tx_type)
                    .with_tag("operator", operator_xonly_pk)
                    .with_tag("watchtower", watchtower_xonly_pk),
                tx,
            )
        })
        .collect())
}

/// Checks that a deposit signature `bundle` has one signature of [`SCHNORR_SIGNATURE_SIZE`]
/// bytes per deposit signer and signer sighash of an operator. It is cheap, so callers can check
/// it before they keep the bundle in memory.
pub(crate) fn check_deposit_signature_bundle_shape(
    config: &BridgeConfig,
    deposit_data: &DepositData,
    bundle: &OrderedSignatures,
) -> Result<(), BridgeError> {
    let expected_count = config.get_num_required_total_signer_sigs_for_operator(deposit_data);
    if bundle.signatures.len() != expected_count
        || bundle
            .signatures
            .iter()
            .any(|signature| signature.len() != SCHNORR_SIGNATURE_SIZE)
    {
        return Err(Status::invalid_argument(format!(
            "deposit signature bundle must have {expected_count} signatures of {SCHNORR_SIGNATURE_SIZE} bytes"
        ))
        .into());
    }
    Ok(())
}

/// Verifies one operator's deposit signature `bundle`: every deposit signer's signature per
/// signer sighash of `operator`, sighash-major, signers in deposit order.
pub(crate) fn verify_deposit_signature_bundle(
    config: &BridgeConfig,
    deposit_data: DepositData,
    operator: OperatorBuildData,
    bundle: &OrderedSignatures,
) -> Result<(), BridgeError> {
    check_deposit_signature_bundle_shape(config, &deposit_data, bundle)?;
    let signer_xonly_pks = deposit_data.get_signer_xonly_pks();
    let signer_sighashes = create_signed_kickoffs(config, deposit_data, operator)?;

    let mut tweak_cache = TweakCache::default();
    for (sighash_index, signer_sighash) in signer_sighashes
        .iter()
        .map(|kickoff| kickoff.reimburse_sighash)
        .enumerate()
    {
        for (signer_index, signer_xonly_pk) in signer_xonly_pks.iter().enumerate() {
            let raw_sig = &bundle.signatures[sighash_index * signer_xonly_pks.len() + signer_index];
            let signature = schnorr::Signature::from_slice(raw_sig)
                .wrap_err("failed to parse ordered deposit signature")?;
            verify_schnorr(
                &signature,
                &Message::from(signer_sighash.sighash),
                *signer_xonly_pk,
                signer_sighash.tweak_data,
                Some(&mut tweak_cache),
            )?;
        }
    }
    Ok(())
}

async fn load_deposit_signatures(
    db: &crate::database::Database,
    ctx: &impl BuildContextView,
    txhandlers: &TxCache,
) -> Result<Vec<SavedSchnorrSignature>, BridgeError> {
    if !txhandlers
        .keys()
        .any(|tx_type| matches!(tx_type, TransactionType::Reimburse(_)))
    {
        return Ok(Vec::new());
    }

    let deposit_data = match ctx.deposit() {
        Ok(deposit) => deposit,
        Err(_) => return Ok(Vec::new()),
    };
    let operator_xonly_pk = match ctx.operator_xonly_pk() {
        Ok(pk) => pk,
        Err(_) => return Ok(Vec::new()),
    };
    let move_txid = ctx
        .move_to_vault_txid()
        .or_else(|_| deposit_data.calc_move_txid(ctx.params()))?;
    let Some(bundle) = db
        .get_deposit_signature_bundle(None, move_txid, operator_xonly_pk)
        .await?
    else {
        return Ok(Vec::new());
    };

    let signed_ids = signed_kickoff_ids(
        ctx.params(),
        deposit_data.get_deposit_outpoint(),
        operator_xonly_pk,
    );
    let signer_xonly_pks = deposit_data.get_signer_xonly_pks();
    let expected_bundle_len = signed_ids.len() * signer_xonly_pks.len();
    if bundle.signatures.len() != expected_bundle_len {
        return Err(eyre::eyre!(
            "deposit signature bundle length mismatch for move tx {move_txid}: expected {expected_bundle_len}, got {}",
            bundle.signatures.len()
        )
        .into());
    }

    let mut signatures = Vec::new();
    for (tx_type, txhandler) in txhandlers {
        let TransactionType::Reimburse(kickoff_id) = tx_type else {
            continue;
        };
        let Some(&stream_idx) = signed_ids.get(kickoff_id) else {
            return Err(
                eyre::eyre!("no deposit signatures for unselected kickoff {kickoff_id:?}").into(),
            );
        };

        let input_id = Input::from(ReimburseInput::DepositInMove);
        if txhandler.input_has_witness(input_id)? {
            continue;
        }
        // Confirm the input exists and is signer-owned before slicing the bundle.
        let _ = txhandler.tap_sighash_for_input(input_id)?;

        for (signer_idx, signer_xonly_pk) in signer_xonly_pks.iter().enumerate() {
            let signature_bytes =
                &bundle.signatures[stream_idx * signer_xonly_pks.len() + signer_idx];
            let signature =
                schnorr::Signature::from_slice(signature_bytes).wrap_err_with(|| {
                    format!(
                        "Failed to parse deposit signature bytes for {tx_type:?} input {input_id:?}"
                    )
                })?;
            signatures.push(SavedSchnorrSignature {
                key: SavedSignatureKey::Protocol {
                    tx_type: tx_type.clone(),
                    input: input_id,
                },
                signer_xonly_pk: *signer_xonly_pk,
                signature,
            });
        }
    }

    Ok(signatures)
}

async fn load_challenge_path_signatures(
    signer_xonly_pk: XOnlyPublicKey,
    db: &crate::database::Database,
    ctx: &impl BuildContextView,
) -> Result<Vec<SavedSchnorrSignature>, BridgeError> {
    let Ok(challenge_path) = ctx.challenge_path() else {
        return Ok(Vec::new());
    };
    let peer_xonly_pk = if signer_xonly_pk == challenge_path.participating_operator.xonly_pk {
        challenge_path.participating_watchtower.xonly_pk
    } else {
        challenge_path.participating_operator.xonly_pk
    };

    Ok(db
        .get_garbled_setup_challenge_path_signatures(None, challenge_path.source_utxo.outpoint)
        .await?
        .into_iter()
        .map(|share| SavedSchnorrSignature::from_setup_share(share, peer_xonly_pk))
        .collect())
}

/// Data to identify the deposit and kickoff.
#[derive(Debug, Clone)]
pub struct TransactionRequestData {
    pub deposit_outpoint: OutPoint,
    pub kickoff_data: KickoffData,
}

/// Creates and signs all transaction types that can be signed by the entity.
///
/// This function handles the creation and signing of transactions based on the provided
/// transaction data. It returns a vector of signed transactions with their corresponding types.
///
pub(crate) async fn create_and_sign_txs(
    signer: &Actor,
    batch: BatchName,
    db: crate::database::Database,
    ctx: &mut impl BuildContextView,
) -> Result<Vec<(TransactionType, Transaction)>, BridgeError> {
    let txhandlers = crate::protocol::build_batch(ctx, &batch)?;

    let mut signatures = Vec::new();
    signatures.extend(load_deposit_signatures(&db, ctx, &txhandlers).await?);
    signatures.extend(load_challenge_path_signatures(signer.xonly_pk, &db, ctx).await?);

    let mut signed_txs = Vec::with_capacity(txhandlers.len());
    let mut tweak_cache = TweakCache::default();

    for (tx_type, mut txhandler) in txhandlers.into_iter() {
        apply_schnorr_signatures(signer, &mut txhandler, &signatures, Some(&mut tweak_cache))?;

        let checked_txhandler = txhandler.ensure_fully_signed();

        match checked_txhandler {
            Ok(checked_txhandler) => {
                signed_txs.push((tx_type, checked_txhandler.transaction().clone()));
            }
            Err(e) => {
                tracing::debug!(
                    "Couldn't sign transaction {:?} in create_and_sign_all_txs: {:?}.
                    This might be normal if the transaction is not needed to be/cannot be signed.",
                    tx_type,
                    e
                );
            }
        }
    }

    Ok(signed_txs)
}

/// Loads the stored garbled setup pair that building challenge-path transactions needs.
pub async fn load_garbling_setup_build_context(
    db: &Database,
    dbtx: Option<DatabaseTransaction<'_>>,
    source_outpoint: OutPoint,
    paramset: &'static ProtocolParamset,
) -> Result<GarblingSetupBuildContext, BridgeError> {
    let record = db
        .get_garbled_setup_state(dbtx, source_outpoint)
        .await?
        .ok_or_else(|| {
            BridgeError::from(eyre::eyre!(
                "generated garbling setup request referenced missing setup source {}",
                source_outpoint
            ))
        })?;

    Ok(GarblingSetupBuildContext::new(
        paramset,
        record.to_challenge_path_build_data(),
    ))
}

#[cfg(test)]
mod tests {
    use crate::actor::Actor;
    use crate::config::SecurityCouncil;
    use crate::protocol::deposit::{BaseDepositData, DepositInfo, DepositType};
    use crate::protocol::ids::{Input, Leaf};
    use crate::protocol::spec::SpendSpec;
    use crate::protocol::tx::{
        move_to_vault::{MoveToVaultLeaf, MoveToVaultOutput},
        ready_to_reimburse::ReadyToReimburseInput,
        reimburse::ReimburseInput,
    };
    use crate::protocol::TxHandlerBuilder;
    use crate::test::common::tx_utils::{spendable_txin, unspent_txout};
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{rand::thread_rng, schnorr, SecretKey};
    use bitcoin::sighash::TapSighashType;
    use bitcoin::{Address, Amount, Network, OutPoint};
    use clementine_primitives::{EVMAddress, SECP};
    use tx_builder::output::create_taproot_address;
    use tx_builder::script::ScriptLeaf as RuntimeScriptLeaf;
    use tx_builder::scripts::CheckSig as RuntimeCheckSig;

    use super::*;

    fn create_key_spend_tx_handler(actor: &Actor) -> TxHandler {
        let (tap_addr, spend_info) =
            create_taproot_address(&[], Some(actor.xonly_pk), Network::Regtest);
        let prevtxo = bitcoin::TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: tap_addr.script_pubkey(),
        };

        TxHandlerBuilder::new(TransactionType::MoveToVault)
            .add_input(
                ReimburseInput::ReimburseInKickoff,
                spendable_txin(OutPoint::default(), prevtxo, vec![], Some(spend_info)),
                bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                SpendSpec::key_spend(bitcoin::TapSighashType::Default),
            )
            .add_output(
                MoveToVaultOutput::DepositInMove,
                unspent_txout(
                    bitcoin::TxOut {
                        value: Amount::from_sat(999),
                        script_pubkey: actor.address.script_pubkey(),
                    },
                    vec![],
                    None,
                ),
            )
            .finalize()
    }

    fn create_script_spend_tx_handler(actor: &Actor) -> TxHandler {
        let script = RuntimeScriptLeaf::CheckSig(RuntimeCheckSig::new(actor.xonly_pk));
        let leaf = Leaf::MoveToVault(MoveToVaultLeaf::SignerMultisigSpend);
        let script_buf = script.to_script_buf();
        let (tap_addr, spend_info) =
            create_taproot_address(&[script_buf], Some(actor.xonly_pk), Network::Regtest);

        TxHandlerBuilder::new(TransactionType::MoveToVault)
            .add_input(
                ReimburseInput::ReimburseInKickoff,
                spendable_txin(
                    OutPoint::default(),
                    bitcoin::TxOut {
                        value: Amount::from_sat(1000),
                        script_pubkey: tap_addr.script_pubkey(),
                    },
                    vec![(leaf, script)],
                    Some(spend_info),
                ),
                bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                SpendSpec::named_leaf(leaf, TapSighashType::Default),
            )
            .add_output(
                MoveToVaultOutput::DepositInMove,
                unspent_txout(
                    bitcoin::TxOut {
                        value: Amount::from_sat(999),
                        script_pubkey: actor.address.script_pubkey(),
                    },
                    vec![],
                    None,
                ),
            )
            .finalize()
    }

    fn saved_signature(
        tx_type: &TransactionType,
        input_id: Input,
        signer_xonly_pk: XOnlyPublicKey,
        signature: schnorr::Signature,
    ) -> SavedSchnorrSignature {
        SavedSchnorrSignature {
            key: SavedSignatureKey::Protocol {
                tx_type: tx_type.clone(),
                input: input_id,
            },
            signer_xonly_pk,
            signature,
        }
    }

    fn sign_input(signer: &Actor, txhandler: &TxHandler, input_id: Input) -> schnorr::Signature {
        let signing = txhandler
            .signing_sighash_for_input(input_id)
            .expect("sighash should exist");
        signer
            .sign_with_tweak_data(signing.sighash, signing.tweak_data, None)
            .expect("signature")
    }

    fn witness_items(txhandler: &TxHandler, input_id: Input) -> Option<Vec<Vec<u8>>> {
        txhandler
            .witness_for_input(input_id)
            .expect("witness lookup")
            .map(|witness| witness.to_vec())
    }

    #[test]
    fn saved_key_spend_signature_is_loaded_for_matching_tx_and_input() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let applier = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_key_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let signature = sign_input(&actor, &txhandler, input_id);
        let saved = saved_signature(&txhandler.tx_type(), input_id, actor.xonly_pk, signature);

        apply_schnorr_signatures(&applier, &mut txhandler, &[saved], None)
            .expect("txhandler should verify and apply valid key-spend signature");

        assert_eq!(
            witness_items(&txhandler, input_id),
            Some(vec![signature.serialize().to_vec()])
        );
    }

    #[test]
    fn saved_script_signature_is_loaded_for_matching_tx_and_input() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let applier = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_script_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let signature = sign_input(&actor, &txhandler, input_id);
        let saved = saved_signature(&txhandler.tx_type(), input_id, actor.xonly_pk, signature);

        apply_schnorr_signatures(&applier, &mut txhandler, &[saved], None)
            .expect("txhandler should verify and apply valid script signature");

        let witness = witness_items(&txhandler, input_id).expect("input should be signed");
        assert_eq!(witness[0], signature.serialize().to_vec());
    }

    #[test]
    fn saved_signature_ignores_other_transaction_types() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let applier = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_key_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let signature = sign_input(&actor, &txhandler, input_id);
        let saved = saved_signature(
            &TransactionType::EmergencyStop,
            input_id,
            actor.xonly_pk,
            signature,
        );

        apply_schnorr_signatures(&applier, &mut txhandler, &[saved], None)
            .expect("other tx ids should be ignored");

        assert_eq!(
            witness_items(&txhandler, input_id),
            None,
            "non-matching tx ids should be ignored"
        );
    }

    #[test]
    fn saved_signature_rejects_invalid_signer() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let foreign = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_key_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let invalid_signature = sign_input(&foreign, &txhandler, input_id);
        let saved = saved_signature(
            &txhandler.tx_type(),
            input_id,
            actor.xonly_pk,
            invalid_signature,
        );

        let error = apply_schnorr_signatures(&foreign, &mut txhandler, &[saved], None)
            .expect_err("invalid signer should be rejected");

        assert!(error.to_string().contains("invalid schnorr signature"));
    }

    #[test]
    fn saved_signature_rejects_wrong_input_for_transaction() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_key_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let signature = sign_input(&actor, &txhandler, input_id);
        let saved = saved_signature(
            &txhandler.tx_type(),
            Input::ReadyToReimburse(ReadyToReimburseInput::CollateralInEndRound),
            actor.xonly_pk,
            signature,
        );

        let error = apply_schnorr_signatures(&actor, &mut txhandler, &[saved], None)
            .expect_err("wrong input id should be rejected");

        assert!(error.to_string().contains("input"));
    }

    #[test]
    fn saved_signature_matches_by_txid_and_vin() {
        let actor = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let applier = Actor::new(SecretKey::new(&mut thread_rng()), Network::Regtest);
        let mut txhandler = create_key_spend_tx_handler(&actor);
        let input_id = Input::Reimburse(ReimburseInput::ReimburseInKickoff);
        let signature = sign_input(&actor, &txhandler, input_id);
        let saved = SavedSchnorrSignature {
            key: SavedSignatureKey::TxInput {
                txid: txhandler.txid(),
                vin: 0,
            },
            signer_xonly_pk: actor.xonly_pk,
            signature,
        };

        apply_schnorr_signatures(&applier, &mut txhandler, &[saved], None)
            .expect("txid/vin signature should be accepted");

        assert_eq!(
            witness_items(&txhandler, input_id),
            Some(vec![signature.serialize().to_vec()])
        );
    }

    #[test]
    fn deposit_signature_bundle_must_match_every_signer_and_sighash() {
        let config = BridgeConfig::default_regtest_config();
        let mut signers = [1, 2]
            .into_iter()
            .map(|seed| {
                Actor::new(
                    SecretKey::from_slice(&[seed; 32]).expect("valid secret key"),
                    Network::Regtest,
                )
            })
            .collect::<Vec<_>>();
        // Deposit data orders signers by key, and the bundle follows that order.
        signers.sort_by_key(|signer| signer.xonly_pk);
        let deposit_data = DepositData::new(
            config.protocol_paramset().bridge_version,
            DepositInfo {
                deposit_outpoint: OutPoint {
                    txid: Txid::from_byte_array([2; 32]),
                    vout: 0,
                },
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([3; 20]),
                    recovery_taproot_address: Address::p2tr(
                        &SECP,
                        signers[0].xonly_pk,
                        None,
                        Network::Regtest,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            signers.iter().map(|signer| signer.xonly_pk).collect(),
            SecurityCouncil::new(vec![signers[0].xonly_pk], 1).expect("valid security council"),
        )
        .expect("valid deposit data");
        let operator = OperatorBuildData::presigning(
            signers[0].xonly_pk,
            OutPoint {
                txid: Txid::from_byte_array([8; 32]),
                vout: 0,
            },
        );

        let signatures = create_signed_kickoffs(&config, deposit_data.clone(), operator.clone())
            .expect("signed kickoffs")
            .into_iter()
            .map(|kickoff| kickoff.reimburse_sighash)
            .flat_map(|sighash| {
                signers.iter().map(move |signer| {
                    signer
                        .sign_with_tweak_data(sighash.sighash, sighash.tweak_data, None)
                        .expect("signature")
                        .serialize()
                        .to_vec()
                })
            })
            .collect::<Vec<_>>();
        let verify = |signatures: Vec<Vec<u8>>| {
            verify_deposit_signature_bundle(
                &config,
                deposit_data.clone(),
                operator.clone(),
                &OrderedSignatures { signatures },
            )
        };

        verify(signatures.clone()).expect("complete bundle verifies");
        assert!(verify(signatures[1..].to_vec()).is_err(), "short bundle");
        let mut swapped_signers = signatures.clone();
        swapped_signers.swap(0, 1);
        assert!(verify(swapped_signers).is_err(), "signers out of order");
        let mut swapped_sighashes = signatures;
        swapped_sighashes.swap(0, signers.len());
        assert!(verify(swapped_sighashes).is_err(), "sighashes out of order");
    }
}
