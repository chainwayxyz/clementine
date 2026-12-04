//! Persisted state of an active source-bound garbled setup.

use bitcoin::secp256k1::{SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, Transaction, Txid};
use clementine_errors::BridgeError;
use clementine_primitives::{SECP, UTXO};
use vsss::{EvaluatorData, GarblerSecrets};

use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::protocol::{
    Digest, GarbledSetupIdentity, GarbledSetupParticipantRole, SourceBoundGarbledSetup,
};
use crate::garbled_setup::state::secrets::{
    GarbledSetupSecretRoot, PersistedSetupEntropy, SetupSecretError,
};
use crate::protocol::tx::assert_tx::DisproveHash;
use crate::protocol::ChallengePathBuildData;

/// Loaded state of an active source-bound garbled setup (`garbled_setup_states.active = true`).
///
/// Every active row has completed key exchange, commitment, opening, and signing, so the
/// challenge-path fields are always present.
#[derive(Clone)]
pub(crate) struct GarbledState {
    identity: GarbledSetupIdentity,
    source_utxo: UTXO,
    local_role: GarbledSetupParticipantRole,
    setup_entropy: PersistedSetupEntropy,
    watchtower_winternitz_public_key: winternitz::PublicKey,
    assert_adaptor_key: XOnlyPublicKey,
    burn_seed: Digest,
    disprove_hashes: Vec<DisproveHash>,
    /// The watchtower's hidden instances and opened shares.
    evaluator_data: Option<EvaluatorData>,
    #[cfg_attr(not(test), allow(dead_code))]
    completed_circuit_generated_tx: Option<Transaction>,
}

impl GarbledState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_persisted(
        identity: GarbledSetupIdentity,
        source_utxo: UTXO,
        local_role: GarbledSetupParticipantRole,
        setup_entropy: PersistedSetupEntropy,
        watchtower_winternitz_public_key: winternitz::PublicKey,
        assert_adaptor_key: XOnlyPublicKey,
        burn_seed: Digest,
        disprove_hashes: Vec<DisproveHash>,
        evaluator_data: Option<EvaluatorData>,
        completed_circuit_generated_tx: Option<Transaction>,
    ) -> Self {
        Self {
            identity,
            source_utxo,
            local_role,
            setup_entropy,
            watchtower_winternitz_public_key,
            assert_adaptor_key,
            burn_seed,
            disprove_hashes,
            evaluator_data,
            completed_circuit_generated_tx,
        }
    }

    pub(crate) fn local_role(&self) -> GarbledSetupParticipantRole {
        self.local_role
    }

    pub(crate) fn operator_xonly_pk(&self) -> XOnlyPublicKey {
        self.identity.operator_xonly_pk
    }

    /// The setup's `CircuitGenerated` txid.
    pub(crate) fn circuit_generated_txid(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<Txid, BridgeError> {
        self.source_bound_setup()
            .expected_circuit_generated_txid(paramset, &self.watchtower_winternitz_public_key)
    }

    pub(crate) fn source_bound_setup(&self) -> SourceBoundGarbledSetup {
        self.identity.with_source(self.source_utxo.outpoint)
    }

    #[cfg(test)]
    pub(crate) fn completed_circuit_generated_tx(&self) -> Option<&Transaction> {
        self.completed_circuit_generated_tx.as_ref()
    }

    pub(crate) fn watchtower_challenge_winternitz_public_key(&self) -> &winternitz::PublicKey {
        &self.watchtower_winternitz_public_key
    }

    pub(crate) fn assert_adaptor_key(&self) -> XOnlyPublicKey {
        self.assert_adaptor_key
    }

    pub(crate) fn evaluator_data(&self) -> Result<&EvaluatorData, BridgeError> {
        self.evaluator_data.as_ref().ok_or_else(|| {
            BridgeError::from(eyre::eyre!("garbled setup state is missing evaluator data"))
        })
    }

    /// The complete challenge path for this active setup.
    pub(crate) fn to_challenge_path_build_data(&self) -> ChallengePathBuildData {
        self.identity.to_challenge_path_build_data(
            self.source_utxo.clone(),
            self.watchtower_winternitz_public_key.clone(),
            Some(self.assert_adaptor_key),
            self.disprove_hashes.clone(),
            Some(self.burn_seed),
        )
    }

    pub(crate) fn identity(&self) -> &GarbledSetupIdentity {
        &self.identity
    }

    #[cfg(test)]
    pub(crate) fn setup_entropy(&self) -> &PersistedSetupEntropy {
        &self.setup_entropy
    }

    pub(crate) fn setup_secret_root(
        &self,
        signer_secret: &SecretKey,
    ) -> Result<GarbledSetupSecretRoot, SetupSecretError> {
        GarbledSetupSecretRoot::derive(
            signer_secret,
            &self.setup_entropy,
            &self.source_utxo.outpoint,
        )
    }

    pub(crate) fn regenerate_operator_garbler_secrets(
        &self,
        signer_secret: &SecretKey,
        paramset: &ProtocolParamset,
    ) -> Result<GarblerSecrets, BridgeError> {
        if self.local_role != GarbledSetupParticipantRole::Operator {
            return Err(BridgeError::from(eyre::eyre!(
                "garbler secrets can only be regenerated for operator setup state"
            )));
        }
        if signer_secret.x_only_public_key(&SECP).0 != self.identity.operator_xonly_pk {
            return Err(BridgeError::from(eyre::eyre!(
                "garbler secret regeneration signer does not match setup operator public key"
            )));
        }
        self.setup_secret_root(signer_secret)
            .map_err(|err| eyre::eyre!("source-bound setup root derivation failed: {err}"))?
            .operator_garbler_secrets(paramset)
    }

    pub(crate) fn source_outpoint(&self) -> &OutPoint {
        &self.source_utxo.outpoint
    }
}
