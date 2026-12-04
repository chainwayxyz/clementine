//! Source-signature and completed transaction helpers for `CircuitGenerated`.

use bitcoin::secp256k1::{schnorr, Message};
use bitcoin::{OutPoint, Transaction, XOnlyPublicKey};
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_errors::BridgeError;
use clementine_primitives::TapTweakData;
use eyre::Context as _;
use tx_builder::witness_material::WitnessMaterialExt;

use super::codec;
use super::protocol::{GarbledSetupIdentity, SourceBoundGarbledSetup};
use crate::actor::{verify_schnorr, Actor};
use crate::config::protocol::ProtocolParamset;
use crate::database::Database;
use crate::protocol::tx::circuit_generated::{
    challenge_path_source_unspent_for_keys, CircuitGeneratedInput,
};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash};

/// Structured proof of a completed `CircuitGenerated` transaction.
///
/// Receivers reconstruct the canonical `CircuitGenerated` transaction locally from these fields
/// and the setup identity instead of trusting raw transaction bytes from a peer.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct CompletedCircuitGenerated {
    #[borsh(
        serialize_with = "codec::outpoint::serialize",
        deserialize_with = "codec::outpoint::deserialize"
    )]
    pub source_outpoint: OutPoint,
    pub watchtower_winternitz_pk: winternitz::PublicKey,
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub operator_signature: schnorr::Signature,
    #[borsh(
        serialize_with = "codec::schnorr_signature::serialize",
        deserialize_with = "codec::schnorr_signature::deserialize"
    )]
    pub watchtower_signature: schnorr::Signature,
}

impl CompletedCircuitGenerated {
    /// Extracts the structured proof from a stored completed `CircuitGenerated` transaction.
    pub(crate) fn from_completed_tx(
        source_outpoint: OutPoint,
        watchtower_winternitz_pk: winternitz::PublicKey,
        tx: &Transaction,
    ) -> Result<Self, BridgeError> {
        let [input] = tx.input.as_slice() else {
            return Err(BridgeError::from(eyre::eyre!(
                "completed CircuitGenerated tx must have exactly one input"
            )));
        };
        let (operator_signature, watchtower_signature) =
            extract_completed_circuit_generated_source_signatures(&input.witness)?;
        Ok(Self {
            source_outpoint,
            watchtower_winternitz_pk,
            operator_signature,
            watchtower_signature,
        })
    }

    /// Reconstructs and verifies the canonical `CircuitGenerated` tx for an already-bound setup.
    pub(crate) fn reconstruct_for_source(
        &self,
        context: &SourceBoundGarbledSetup,
        paramset: &'static ProtocolParamset,
    ) -> Result<Transaction, BridgeError> {
        if self.source_outpoint != context.source_outpoint {
            return Err(BridgeError::from(eyre::eyre!(
                "completed CircuitGenerated source {} does not match agreed source {}",
                self.source_outpoint,
                context.source_outpoint
            )));
        }
        complete_circuit_generated(
            paramset,
            context,
            &self.watchtower_winternitz_pk,
            self.operator_signature,
            self.watchtower_signature,
        )
    }

    /// Binds `self.source_outpoint` to `identity` and reconstructs the canonical `CircuitGenerated` tx.
    pub(crate) fn reconstruct_for_identity(
        &self,
        identity: &GarbledSetupIdentity,
        paramset: &'static ProtocolParamset,
    ) -> Result<(SourceBoundGarbledSetup, Transaction), BridgeError> {
        let context = identity.with_source(self.source_outpoint);
        let tx = self.reconstruct_for_source(&context, paramset)?;
        Ok((context, tx))
    }
}

pub async fn persist_local_setup_success(
    db: &Database,
    context: &SourceBoundGarbledSetup,
    completed_tx: &bitcoin::Transaction,
) -> Result<(), BridgeError> {
    let mut dbtx = db.begin_transaction().await?;
    db.mark_garbled_setup_state_completed_tx(Some(&mut dbtx), context, completed_tx)
        .await?;
    dbtx.commit().await?;
    Ok(())
}

/// Builds the source-bound setup from a decoded completed tx and validates the tx
/// against the expected identity and witness signatures.
pub(crate) fn validate_completed_setup_tx_for_identity(
    identity: &GarbledSetupIdentity,
    paramset: &'static ProtocolParamset,
    tx: &Transaction,
) -> Result<SourceBoundGarbledSetup, BridgeError> {
    let source_outpoint = tx
        .input
        .first()
        .ok_or_else(|| {
            BridgeError::from(eyre::eyre!(
                "completed CircuitGenerated transaction has no source input"
            ))
        })?
        .previous_output;
    let context = identity.with_source(source_outpoint);
    validate_completed_circuit_generated_tx(&context, paramset, tx)?;
    Ok(context)
}

/// Verifies a completed `CircuitGenerated`: it spends this setup's source through the
/// operator+watchtower leaf with an empty Taproot `script_sig`, and both participants signed this
/// transaction. The sighash commits to every output, so the two signatures pin the outputs too.
pub fn validate_completed_circuit_generated_tx(
    context: &SourceBoundGarbledSetup,
    paramset: &'static ProtocolParamset,
    tx: &Transaction,
) -> Result<(), BridgeError> {
    let [input] = tx.input.as_slice() else {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated must have exactly one input"
        )));
    };
    if input.previous_output != context.source_outpoint {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated does not spend the setup source"
        )));
    }
    if !input.script_sig.is_empty() {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated input must have an empty script_sig"
        )));
    }
    if input.witness.len() != 4 {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated witness must have 4 items"
        )));
    }
    let (operator_sig, watchtower_sig) =
        extract_completed_circuit_generated_source_signatures(&input.witness)?;

    let source = challenge_path_source_unspent_for_keys(
        paramset.challenge_source_utxo_value,
        context.bridge_version,
        context.operator_collateral_outpoint,
        context.operator_xonly_pk,
        context.watchtower_xonly_pk,
        &context.security_council,
    );
    let script = source
        .named_leaves()
        .first()
        .map(|(_, leaf)| leaf.to_script_buf())
        .ok_or_else(|| eyre::eyre!("setup source has no operator+watchtower leaf"))?;
    let leaf = (script, LeafVersion::TapScript);
    let control_block = source
        .spendinfo()
        .as_ref()
        .and_then(|spendinfo| spendinfo.control_block(&leaf))
        .ok_or_else(|| eyre::eyre!("setup source spend info has no operator+watchtower leaf"))?;
    if input.witness.nth(2) != Some(leaf.0.as_bytes())
        || input.witness.nth(3) != Some(control_block.serialize().as_slice())
    {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated witness does not spend the setup source leaf"
        )));
    }

    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[source.txout().clone()]),
            TapLeafHash::from_script(&leaf.0, leaf.1),
            bitcoin::TapSighashType::Default,
        )
        .wrap_err("failed to compute CircuitGenerated source sighash")?;
    let message = Message::from(sighash);
    for (signature, signer) in [
        (operator_sig, context.operator_xonly_pk),
        (watchtower_sig, context.watchtower_xonly_pk),
    ] {
        verify_schnorr(&signature, &message, signer, TapTweakData::ScriptPath, None)?;
    }
    Ok(())
}

/// Reads the two `SIGHASH_DEFAULT` source signatures, which BIP341 encodes in exactly 64 bytes.
pub(crate) fn extract_completed_circuit_generated_source_signatures(
    witness: &bitcoin::Witness,
) -> Result<(schnorr::Signature, schnorr::Signature), BridgeError> {
    if witness.len() < 4 {
        return Err(BridgeError::from(eyre::eyre!(
            "completed CircuitGenerated witness is too short"
        )));
    }
    let operator_sig = schnorr::Signature::from_slice(&witness[0])
        .wrap_err("invalid operator signature in CircuitGenerated witness")?;
    let watchtower_sig = schnorr::Signature::from_slice(&witness[1])
        .wrap_err("invalid watchtower signature in CircuitGenerated witness")?;
    Ok((operator_sig, watchtower_sig))
}

fn ensure_source_participant(
    setup_context: &SourceBoundGarbledSetup,
    xonly_pk: XOnlyPublicKey,
) -> Result<(), BridgeError> {
    if xonly_pk != setup_context.operator_xonly_pk && xonly_pk != setup_context.watchtower_xonly_pk
    {
        return Err(BridgeError::from(eyre::eyre!(
            "source signer {xonly_pk} is not a participant in this challenge path"
        )));
    }
    Ok(())
}

/// Signs the `CircuitGenerated` source input as one of the setup's two participants.
pub fn sign_source(
    paramset: &'static ProtocolParamset,
    setup_context: &SourceBoundGarbledSetup,
    watchtower_winternitz_pk: &winternitz::PublicKey,
    actor: &Actor,
) -> Result<schnorr::Signature, BridgeError> {
    ensure_source_participant(setup_context, actor.xonly_pk)?;
    actor.sign_with_tweak_data(
        setup_context
            .to_circuit_generated_build_data(paramset, watchtower_winternitz_pk)
            .source_sighash(paramset)?,
        TapTweakData::ScriptPath,
        None,
    )
}

/// Builds the signed `CircuitGenerated` tx and checks it like any other completed one.
pub fn complete_circuit_generated(
    paramset: &'static ProtocolParamset,
    setup_context: &SourceBoundGarbledSetup,
    watchtower_winternitz_pk: &winternitz::PublicKey,
    operator_signature: schnorr::Signature,
    watchtower_signature: schnorr::Signature,
) -> Result<Transaction, BridgeError> {
    let mut txhandler = setup_context
        .to_circuit_generated_build_data(paramset, watchtower_winternitz_pk)
        .circuit_generated_txhandler(paramset)?;
    txhandler.fill_witness_entry(CircuitGeneratedInput::Source.signatures(vec![
        (setup_context.watchtower_xonly_pk, watchtower_signature),
        (setup_context.operator_xonly_pk, operator_signature),
    ]))?;
    let tx = txhandler.transaction().clone();
    validate_completed_circuit_generated_tx(setup_context, paramset, &tx)?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::garbled_setup::test_helpers::{actor, source_bound_setup, watchtower_winternitz_pk};

    /// A completed CircuitGenerated is checked by its source signatures and empty script_sig.
    #[test]
    fn completed_circuit_generated_validates_by_its_signatures() {
        let operator = actor(1);
        let watchtower = actor(2);
        let source_bound_setup = source_bound_setup(&operator, &watchtower);
        let winternitz_pk = watchtower_winternitz_pk(&watchtower, &source_bound_setup);
        let sign = |actor| {
            sign_source(
                &REGTEST_PARAMSET,
                &source_bound_setup,
                &winternitz_pk,
                actor,
            )
        };
        let operator_signature = sign(&operator).unwrap();
        let watchtower_signature = sign(&watchtower).unwrap();
        let complete = |operator_signature, watchtower_signature| {
            complete_circuit_generated(
                &REGTEST_PARAMSET,
                &source_bound_setup,
                &winternitz_pk,
                operator_signature,
                watchtower_signature,
            )
        };
        let completed = complete(operator_signature, watchtower_signature).unwrap();
        assert!(
            complete(watchtower_signature, operator_signature).is_err(),
            "each signature must be its own signer's"
        );
        validate_completed_circuit_generated_tx(&source_bound_setup, &REGTEST_PARAMSET, &completed)
            .unwrap();

        let mut changed_output = completed.clone();
        changed_output.output[0].value += bitcoin::Amount::from_sat(1);
        assert!(validate_completed_circuit_generated_tx(
            &source_bound_setup,
            &REGTEST_PARAMSET,
            &changed_output
        )
        .is_err());

        // BIP341 sighash does not commit to script_sig, but SegWit/Taproot requires it empty.
        let mut non_empty_script_sig = completed.clone();
        non_empty_script_sig.input[0].script_sig = bitcoin::ScriptBuf::from_bytes(vec![0x51]);
        assert!(validate_completed_circuit_generated_tx(
            &source_bound_setup,
            &REGTEST_PARAMSET,
            &non_empty_script_sig
        )
        .is_err());

        // BIP341 rejects a SIGHASH_DEFAULT signature with an explicit 0x00 sighash byte.
        let mut explicit_sighash_byte = completed.clone();
        let mut witness = explicit_sighash_byte.input[0].witness.to_vec();
        witness[0].push(0x00);
        explicit_sighash_byte.input[0].witness = bitcoin::Witness::from_slice(&witness);
        assert!(validate_completed_circuit_generated_tx(
            &source_bound_setup,
            &REGTEST_PARAMSET,
            &explicit_sighash_byte
        )
        .is_err());
    }
}
