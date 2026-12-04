mod aggregator;
mod wrapper;

use crate::config::SecurityCouncil;
use crate::database::{
    wrapper::{OutPointDB, XOnlyPublicKeyDB},
    Database, DatabaseTransaction,
};
use crate::{
    execute_query_with_tx,
    garbled_setup::circuit_generated::CompletedCircuitGenerated,
    garbled_setup::protocol::GarbledSetupIdentity,
    garbled_setup::state::{
        garbled_state::GarbledState,
        messages::{source_outpoint_bytes, SetupPayloadMetadata, SetupPayloadVariant},
        PersistedSetupEntropy,
    },
    garbled_setup::OrdinarySignatureShare,
    garbled_setup::{AssertPreSignatures, Digest, SourceBoundGarbledSetup},
    protocol::deposit::OperatorData,
    protocol::tx::assert_tx::DisproveHash,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use bitcoin::{
    consensus::encode, secp256k1::schnorr, Amount, OutPoint, ScriptBuf, Transaction, TxOut,
    XOnlyPublicKey,
};
use circuits_lib::operator_kickoff_challenge::structs::OperatorKickoffChallengeCircuitOutput;
use clementine_errors::BridgeError;
use clementine_primitives::UTXO;
use eyre::{eyre, Context};
use sqlx::AssertSqlSafe;
use vsss::EvaluatorData;
use wrapper::ChallengePathSignaturesDB;

#[derive(Clone, Debug)]
pub struct GarbledChallengeTargetRecord {
    pub kickoff_tx: Transaction,
    pub kickoff_block_height: u32,
    /// The Winternitz-committed PostChallenge payload, once one has been produced.
    pub post_challenge_payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct GarbledChallengeOperatorProofRecord {
    pub compressed_g16_proof: [u8; 128],
    pub circuit_output: OperatorKickoffChallengeCircuitOutput,
}

#[derive(Clone, Debug)]
pub(crate) struct GarbledSetupLocalStatusRecord {
    pub source_outpoint: OutPoint,
    pub completed: Option<CompletedCircuitGenerated>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GarbledSetupMessageFailureReason {
    PayloadConflict,
    ValidationError,
}

impl GarbledSetupMessageFailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PayloadConflict => "payload_conflict",
            Self::ValidationError => "validation_error",
        }
    }
}

/// The stored form of a security council. Two encodings are equal exactly when the councils are,
/// so queries can filter on it.
fn security_council_bytes(security_council: &SecurityCouncil) -> Result<Vec<u8>, BridgeError> {
    Ok(borsh::to_vec(security_council).wrap_err(BridgeError::BorshError)?)
}

fn garbled_setup_state_sql(where_sql: &str) -> String {
    format!(
        "SELECT
    s.bridge_version,
    s.operator_xonly_pk,
    s.watchtower_xonly_pk,
    s.operator_collateral_outpoint,
    gs.source_outpoint,
    s.source_value_sat,
    s.source_script_pubkey,
    gs.setup_entropy,
    s.security_council,
    gs.local_role,
    gs.watchtower_winternitz_public_key AS watchtower_challenge_winternitz_pk,
    gs.assert_adaptor_key,
    gs.burn_seed,
    gs.disprove_hashes,
    gs.evaluator_data,
    gs.completed_circuit_generated_tx
FROM garbled_setup_states gs
JOIN garbled_setup_source_bindings s
  ON s.source_outpoint = gs.source_outpoint
WHERE {where_sql}
  AND gs.active"
    )
}

impl Database {
    pub(crate) async fn upsert_garbled_setup_source_binding(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
        source_utxo: &UTXO,
    ) -> Result<(), BridgeError> {
        let security_council = security_council_bytes(&identity.security_council)?;
        let query = sqlx::query_as::<_, (i32,)>(
            "INSERT INTO garbled_setup_source_bindings (
                 source_outpoint, bridge_version,
                 operator_xonly_pk, watchtower_xonly_pk,
                 operator_collateral_outpoint,
                 security_council, source_value_sat, source_script_pubkey
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (source_outpoint) DO UPDATE
             SET updated_at = now()
             WHERE garbled_setup_source_bindings.bridge_version = EXCLUDED.bridge_version
               AND garbled_setup_source_bindings.operator_xonly_pk = EXCLUDED.operator_xonly_pk
               AND garbled_setup_source_bindings.watchtower_xonly_pk = EXCLUDED.watchtower_xonly_pk
               AND garbled_setup_source_bindings.operator_collateral_outpoint = EXCLUDED.operator_collateral_outpoint
               AND garbled_setup_source_bindings.security_council = EXCLUDED.security_council
               AND garbled_setup_source_bindings.source_value_sat = EXCLUDED.source_value_sat
               AND garbled_setup_source_bindings.source_script_pubkey = EXCLUDED.source_script_pubkey
             RETURNING 1;",
        )
        .bind(source_outpoint_bytes(&source_utxo.outpoint))
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(OutPointDB(identity.operator_collateral_outpoint))
        .bind(security_council)
        .bind(i64::try_from(source_utxo.txout.value.to_sat()).wrap_err("source value exceeds i64")?)
        .bind(source_utxo.txout.script_pubkey.as_bytes().to_vec());

        if execute_query_with_tx!(self.connection, tx, query, fetch_optional)?.is_some() {
            Ok(())
        } else {
            Err(BridgeError::from(eyre!(
                "garbled setup source binding already exists for source {} with different identity data",
                source_utxo.outpoint
            )))
        }
    }

    /// The operators this node has a garbled setup with a completed `CircuitGenerated` with, for
    /// any security council.
    pub(crate) async fn get_garbled_setup_operators(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        bridge_version: u16,
    ) -> Result<Vec<OperatorData>, BridgeError> {
        let query = sqlx::query_as::<_, (XOnlyPublicKeyDB, OutPointDB)>(
            "SELECT DISTINCT s.operator_xonly_pk, s.operator_collateral_outpoint
             FROM garbled_setup_source_bindings s
             JOIN garbled_setup_states gs ON gs.source_outpoint = s.source_outpoint
             WHERE s.bridge_version = $1
               AND gs.completed_circuit_generated_tx IS NOT NULL
             ORDER BY s.operator_xonly_pk;",
        )
        .bind(i32::from(bridge_version));

        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?
                .into_iter()
                .map(|(xonly_pk, collateral)| OperatorData {
                    xonly_pk: xonly_pk.0,
                    collateral_funding_outpoint: collateral.0,
                })
                .collect(),
        )
    }

    /// The stored identity and source UTXO of this node's setup for `identity`.
    pub(crate) async fn get_garbled_setup_source_binding_for_identity(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
    ) -> Result<Option<(GarbledSetupIdentity, UTXO)>, BridgeError> {
        let query = sqlx::query_as::<_, SourceBindingRow>(
            "SELECT
                s.bridge_version,
                s.operator_xonly_pk,
                s.watchtower_xonly_pk,
                s.operator_collateral_outpoint,
                s.source_outpoint,
                s.source_value_sat,
                s.source_script_pubkey,
                s.security_council
            FROM garbled_setup_states gs
            JOIN garbled_setup_source_bindings s
              ON s.source_outpoint = gs.source_outpoint
            WHERE s.bridge_version = $1
              AND s.operator_xonly_pk = $2
              AND s.watchtower_xonly_pk = $3
              AND s.operator_collateral_outpoint = $4
              AND s.security_council = $5;",
        )
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(OutPointDB(identity.operator_collateral_outpoint))
        .bind(security_council_bytes(&identity.security_council)?);

        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(SourceBindingRow::into_identity_and_source)
            .transpose()
    }

    pub(crate) async fn get_garbled_setup_local_status_for_identity(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
    ) -> Result<Option<GarbledSetupLocalStatusRecord>, BridgeError> {
        let query = sqlx::query_as::<_, GarbledSetupLocalStatusRow>(
            "SELECT
                gs.source_outpoint,
                gs.watchtower_winternitz_public_key,
                gs.completed_circuit_generated_tx
            FROM garbled_setup_states gs
            JOIN garbled_setup_source_bindings s
              ON s.source_outpoint = gs.source_outpoint
            WHERE s.bridge_version = $1
              AND s.operator_xonly_pk = $2
              AND s.watchtower_xonly_pk = $3
              AND s.operator_collateral_outpoint = $4
              AND s.security_council = $5;",
        )
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(OutPointDB(identity.operator_collateral_outpoint))
        .bind(security_council_bytes(&identity.security_council)?);

        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(TryInto::try_into)
            .transpose()
    }

    pub(crate) async fn get_garbled_setup_state(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<Option<GarbledState>, BridgeError> {
        let sql = garbled_setup_state_sql("gs.source_outpoint = $1");
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(source_outpoint_bytes(&source_outpoint));

        let row = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        row.map(GarbledSetupStateRow::into_state).transpose()
    }

    #[cfg(test)]
    pub(crate) async fn get_garbled_setup_state_for_identity(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        bridge_version: u16,
        security_council: &SecurityCouncil,
        operator_xonly_pk: XOnlyPublicKey,
        watchtower_xonly_pk: XOnlyPublicKey,
    ) -> Result<Option<GarbledState>, BridgeError> {
        let sql = garbled_setup_state_sql(
            "s.bridge_version = $1
              AND s.security_council = $2
              AND s.operator_xonly_pk = $3
              AND s.watchtower_xonly_pk = $4",
        );
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(i32::from(bridge_version))
            .bind(security_council_bytes(security_council)?)
            .bind(XOnlyPublicKeyDB(operator_xonly_pk))
            .bind(XOnlyPublicKeyDB(watchtower_xonly_pk));

        let row = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        row.map(GarbledSetupStateRow::into_state).transpose()
    }

    /// The setup a watchtower challenges an operator's kickoffs with: one with a completed
    /// `CircuitGenerated`, for `security_council` if there is one.
    ///
    /// Otherwise it is the newest one for an earlier council. Kickoffs do not depend on the
    /// council, and an old `CircuitGenerated` is spent by its council only after the setup for the
    /// new council exists, so the old setup can challenge until then.
    pub(crate) async fn get_garbled_setup_state_for_challenge(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        bridge_version: u16,
        security_council: &SecurityCouncil,
        operator_xonly_pk: XOnlyPublicKey,
        watchtower_xonly_pk: XOnlyPublicKey,
    ) -> Result<Option<GarbledState>, BridgeError> {
        let sql = format!(
            "{}
ORDER BY s.security_council = $2 DESC,
  s.created_at DESC
LIMIT 1",
            garbled_setup_state_sql(
                "s.bridge_version = $1
              AND s.operator_xonly_pk = $3
              AND s.watchtower_xonly_pk = $4
              AND gs.completed_circuit_generated_tx IS NOT NULL"
            )
        );
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(i32::from(bridge_version))
            .bind(security_council_bytes(security_council)?)
            .bind(XOnlyPublicKeyDB(operator_xonly_pk))
            .bind(XOnlyPublicKeyDB(watchtower_xonly_pk));

        let row = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        row.map(GarbledSetupStateRow::into_state).transpose()
    }

    /// Returns every setup of `(operator_xonly_pk, watchtower_xonly_pk)` that has enough data to
    /// sign post-setup challenge-path transactions, across all bridge versions and security
    /// councils.
    ///
    /// Matches [`Self::get_signable_garbled_setup_states_for_operator`] so the watchtower's
    /// `InternalCreateSignedTxs` can still export `FreezeRound`, `Slash`, `AssertTimeout`, and
    /// `UnspentKickoff` transactions for an older security council or bridge version even after
    /// newer setups complete.
    pub(crate) async fn get_signable_garbled_setup_states_for_pair(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        operator_xonly_pk: XOnlyPublicKey,
        watchtower_xonly_pk: XOnlyPublicKey,
    ) -> Result<Vec<GarbledState>, BridgeError> {
        let sql = format!(
            "{}
ORDER BY s.created_at, gs.source_outpoint;",
            garbled_setup_state_sql(
                "s.operator_xonly_pk = $1
              AND s.watchtower_xonly_pk = $2
              AND gs.challenge_path_signatures IS NOT NULL"
            )
        );
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(XOnlyPublicKeyDB(operator_xonly_pk))
            .bind(XOnlyPublicKeyDB(watchtower_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(GarbledSetupStateRow::into_state)
            .collect()
    }

    /// Every setup of one operator that can have a FreezeRound on chain: it is `active` (source
    /// signature released or verified).
    ///
    /// Every bridge version counts. A freeze from an older version spends into the same `Slash`
    /// against the same collateral, so filtering to the current version could report an operator as
    /// safe while an older freeze is still open.
    pub(crate) async fn get_operator_garbled_setup_states(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Vec<GarbledState>, BridgeError> {
        let sql = garbled_setup_state_sql("s.operator_xonly_pk = $1");
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(GarbledSetupStateRow::into_state)
            .collect()
    }

    /// Returns every setup of `operator_xonly_pk` that has enough data to sign post-setup
    /// challenge-path transactions, across all bridge versions, watchtowers, and security
    /// councils.
    ///
    /// Enumerating every setup (rather than one preferred setup per watchtower or only the current
    /// bridge version) matches [`Self::get_operator_garbled_setup_states`] and lets the operator's
    /// `InternalCreateSignedTxs` export `BurnChallenge` and timeout transactions for a freeze from
    /// an older security council or bridge version even after newer setups complete.
    pub(crate) async fn get_signable_garbled_setup_states_for_operator(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Result<Vec<GarbledState>, BridgeError> {
        let sql = format!(
            "{}
ORDER BY s.watchtower_xonly_pk, s.created_at, gs.source_outpoint;",
            garbled_setup_state_sql(
                "s.operator_xonly_pk = $1
              AND gs.challenge_path_signatures IS NOT NULL"
            )
        );
        let query = sqlx::query_as::<_, GarbledSetupStateRow>(AssertSqlSafe(sql))
            .bind(XOnlyPublicKeyDB(operator_xonly_pk));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(GarbledSetupStateRow::into_state)
            .collect()
    }

    pub(crate) async fn upsert_garbled_setup_state_intro(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
        source_utxo: &UTXO,
        local_role: &'static str,
        setup_entropy: &PersistedSetupEntropy,
    ) -> Result<PersistedSetupEntropy, BridgeError> {
        self.upsert_garbled_setup_source_binding(tx.as_deref_mut(), identity, source_utxo)
            .await?;

        let query = sqlx::query_as::<_, (Vec<u8>,)>(
            "INSERT INTO garbled_setup_states (
                source_outpoint, local_role, setup_entropy
             )
             VALUES ($1, $2, $3)
             ON CONFLICT (source_outpoint) DO UPDATE
             SET updated_at = now()
             WHERE garbled_setup_states.local_role = EXCLUDED.local_role
             RETURNING setup_entropy;",
        )
        .bind(source_outpoint_bytes(&source_utxo.outpoint))
        .bind(local_role)
        .bind(setup_entropy.as_bytes().to_vec());

        let upserted = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        if let Some((entropy,)) = upserted {
            Ok(PersistedSetupEntropy::from_bytes(digest_from_vec(
                "setup_entropy",
                entropy,
            )?))
        } else {
            Err(BridgeError::from(eyre!(
                "garbled setup state already exists for source {} with different local state data",
                source_utxo.outpoint
            )))
        }
    }

    pub(crate) async fn upsert_garbled_setup_state_payload_metadata(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        payload: &SetupPayloadMetadata,
    ) -> Result<(), BridgeError> {
        let variant = payload.variant;
        let update_query = sqlx::query_as::<_, (i64, i64)>(
            "WITH existing_state AS (
                 SELECT source_outpoint
                 FROM garbled_setup_states
                 WHERE source_outpoint = $1
             ),
             metadata_upsert AS (
                 INSERT INTO garbled_setup_payload_metadata (
                     source_outpoint, payload_variant, payload_hash, message_hash, signature
                 )
                 SELECT source_outpoint, $2, $3, $4, $5
                 FROM existing_state
	                 ON CONFLICT (source_outpoint, payload_variant) DO UPDATE
	                 SET updated_at = now()
	                 WHERE garbled_setup_payload_metadata.payload_hash = EXCLUDED.payload_hash
	                 RETURNING 1
             ),
             state_update AS (
                 UPDATE garbled_setup_states
                 SET updated_at = now()
                 WHERE source_outpoint = $1
                   AND EXISTS (SELECT 1 FROM metadata_upsert)
                 RETURNING 1
             )
             SELECT
                 (SELECT COUNT(*) FROM existing_state),
                 (SELECT COUNT(*) FROM metadata_upsert);",
        )
        .bind(source_outpoint_bytes(&payload.source_outpoint))
        .bind(variant.as_str())
        .bind(payload.payload_hash.to_vec())
        .bind(payload.message_hash.to_vec())
        .bind(payload.signature.serialize().to_vec());

        let (state_count, correct_payload) =
            execute_query_with_tx!(self.connection, tx.as_deref_mut(), update_query, fetch_one)?;
        if correct_payload > 0 {
            return Ok(());
        }
        if state_count == 0 {
            return Err(BridgeError::from(eyre!(
                "missing garbled setup state row for accepted {} payload on {}",
                variant.as_str(),
                payload.source_outpoint
            )));
        }

        let accepted_payload_hash = self
            .get_garbled_setup_payload_hash(tx, payload.source_outpoint, variant)
            .await?
            .ok_or_else(|| {
                BridgeError::from(eyre!(
                    "garbled setup state metadata conflicted for {} payload on {} but no accepted row was found",
                    variant.as_str(),
                    payload.source_outpoint
                ))
            })?;
        // Record the conflict outside the caller's transaction so rolling back on the error
        // returned below does not discard the audit row.
        self.insert_garbled_setup_message_failure(
            payload.source_outpoint,
            variant,
            Some(accepted_payload_hash),
            payload.payload_hash,
            payload.message_hash,
            Some(payload.signature),
            GarbledSetupMessageFailureReason::PayloadConflict,
            Some("garbled setup state already contains a different payload hash"),
        )
        .await?;
        tracing::error!(
            "Garbling setup payload hash mismatch for {} payload on {}: expected {}, got {}",
            variant.as_str(),
            payload.source_outpoint,
            hex::encode(accepted_payload_hash),
            hex::encode(payload.payload_hash)
        );
        Err(BridgeError::from(eyre!(
            "garbled setup state already accepted a different {} payload for {}",
            variant.as_str(),
            payload.source_outpoint
        )))
    }

    /// Returns the accepted canonical payload hash for one setup message.
    pub(crate) async fn get_garbled_setup_payload_hash(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        variant: SetupPayloadVariant,
    ) -> Result<Option<Digest>, BridgeError> {
        let query = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT payload_hash
             FROM garbled_setup_payload_metadata
             WHERE source_outpoint = $1 AND payload_variant = $2;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(variant.as_str());

        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(|hash| digest_from_vec("payload_hash", hash))
            .transpose()
    }

    /// Stores the watchtower's Winternitz key and Assert adaptor key together, so a state with
    /// one always has the other.
    pub(crate) async fn update_garbled_setup_state_setup_keys(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        watchtower_winternitz_public_key: &winternitz::PublicKey,
        assert_adaptor_key: &XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let winternitz_pk =
            borsh::to_vec(watchtower_winternitz_public_key).wrap_err(BridgeError::BorshError)?;
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET watchtower_winternitz_public_key = $2,
                 assert_adaptor_key = $3,
                 updated_at = now()
             WHERE source_outpoint = $1
               AND (
                   watchtower_winternitz_public_key IS NULL
                   OR (watchtower_winternitz_public_key = $2 AND assert_adaptor_key = $3)
               );",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(winternitz_pk)
        .bind(assert_adaptor_key.serialize().to_vec());

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing or conflicting garbled setup state watchtower setup keys"
            )));
        }
        Ok(())
    }

    /// Stores the burn seed of the operator's commitment. A replayed setup derives the same seed.
    pub(crate) async fn update_garbled_setup_state_burn_seed(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        burn_seed: Digest,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET burn_seed = $2,
                 updated_at = now()
             WHERE source_outpoint = $1
               AND (burn_seed IS NULL OR burn_seed = $2);",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(burn_seed.to_vec());

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing or conflicting garbled setup state burn seed"
            )));
        }
        Ok(())
    }

    pub(crate) async fn update_garbled_setup_state_disprove_hashes(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        disprove_hashes: &[DisproveHash],
    ) -> Result<(), BridgeError> {
        let disprove_hashes = borsh::to_vec(disprove_hashes).wrap_err(BridgeError::BorshError)?;
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET disprove_hashes = $2,
                 updated_at = now()
             WHERE source_outpoint = $1
               AND (disprove_hashes IS NULL OR disprove_hashes = $2);",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(disprove_hashes);

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing or conflicting garbled setup state disprove hashes"
            )));
        }
        Ok(())
    }

    pub(crate) async fn insert_garbled_setup_state_challenge_path_signatures(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        shares: &[OrdinarySignatureShare],
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET challenge_path_signatures = $2,
                 updated_at = now()
             WHERE source_outpoint = $1
               AND (
                   challenge_path_signatures IS NULL
                   OR challenge_path_signatures = $2
               );",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(ChallengePathSignaturesDB(shares.to_vec()));

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing garbled setup state or conflicting challenge-path signatures already persisted"
            )));
        }
        Ok(())
    }

    pub(crate) async fn mark_garbled_setup_state_active(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET active = true,
                 updated_at = now()
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint));

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing garbled setup state to activate for {source_outpoint}"
            )));
        }
        Ok(())
    }

    pub(crate) async fn mark_garbled_setup_state_completed_tx(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        context: &SourceBoundGarbledSetup,
        completed_tx: &Transaction,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET active = true,
                 completed_circuit_generated_tx = $2,
                 updated_at = now()
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&context.source_outpoint))
        .bind(encode::serialize(completed_tx));

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing garbled setup state for completed CircuitGenerated tx"
            )));
        }
        Ok(())
    }

    /// Persists a setup message failure audit row directly on the pool so a rolling-back
    /// caller transaction cannot discard it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn insert_garbled_setup_message_failure(
        &self,
        source_outpoint: OutPoint,
        payload_variant: SetupPayloadVariant,
        accepted_payload_hash: Option<Digest>,
        received_payload_hash: Digest,
        message_hash: Digest,
        signature: Option<schnorr::Signature>,
        reason: GarbledSetupMessageFailureReason,
        detail: Option<&str>,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "INSERT INTO garbled_setup_message_failures (
                source_outpoint, payload_variant, accepted_payload_hash,
                received_payload_hash, message_hash, signature, reason, detail
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (source_outpoint, payload_variant) DO NOTHING;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(payload_variant.as_str())
        .bind(accepted_payload_hash.map(|hash| hash.to_vec()))
        .bind(received_payload_hash.to_vec())
        .bind(message_hash.to_vec())
        .bind(signature.map(|signature| signature.serialize().to_vec()))
        .bind(reason.as_str())
        .bind(detail);

        query.execute(&self.connection).await?;
        Ok(())
    }

    pub(crate) async fn update_garbled_setup_state_evaluator_data(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        evaluator_data: &EvaluatorData,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_setup_states
             SET evaluator_data = $2,
                 updated_at = now()
             WHERE source_outpoint = $1
               AND (evaluator_data IS NULL OR evaluator_data = $2);",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(encode_evaluator_data(evaluator_data)?);

        let result = execute_query_with_tx!(self.connection, tx, query, execute)?;
        if result.rows_affected() == 0 {
            return Err(BridgeError::from(eyre!(
                "missing or conflicting garbled setup state evaluator data"
            )));
        }
        Ok(())
    }

    pub async fn get_garbled_setup_challenge_path_signatures(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<Vec<OrdinarySignatureShare>, BridgeError> {
        let query = sqlx::query_scalar::<_, Option<ChallengePathSignaturesDB>>(
            "SELECT challenge_path_signatures
             FROM garbled_setup_states
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint));

        let mut deduped = Vec::new();
        for signature in execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .flatten()
            .map(|signatures| signatures.0)
            .unwrap_or_default()
        {
            if !deduped.contains(&signature) {
                deduped.push(signature);
            }
        }
        Ok(deduped)
    }

    /// Stores the Assert pre-signatures of a setup. Re-inserting the same bytes is accepted.
    pub(crate) async fn insert_garbled_setup_assert_presignatures(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        presignatures: &AssertPreSignatures,
    ) -> Result<(), BridgeError> {
        let encoded = borsh::to_vec(presignatures).wrap_err(BridgeError::BorshError)?;
        let query = sqlx::query_as::<_, (i32,)>(
            "INSERT INTO garbled_setup_assert_presignatures (source_outpoint, presignatures)
             VALUES ($1, $2)
             ON CONFLICT (source_outpoint) DO UPDATE SET
                updated_at = now()
             WHERE garbled_setup_assert_presignatures.presignatures = EXCLUDED.presignatures
             RETURNING 1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(encoded);

        if execute_query_with_tx!(self.connection, tx, query, fetch_optional)?.is_some() {
            Ok(())
        } else {
            Err(BridgeError::from(eyre!(
                "garbled setup Assert pre-signatures already exist for source {} with different bytes",
                source_outpoint,
            )))
        }
    }

    pub async fn get_garbled_setup_assert_presignatures(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<Option<AssertPreSignatures>, BridgeError> {
        let query = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT presignatures
             FROM garbled_setup_assert_presignatures
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint));

        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
                .map(|bytes| borsh::from_slice(&bytes).wrap_err(BridgeError::BorshError))
                .transpose()?,
        )
    }

    pub async fn insert_garbled_challenge_target(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        kickoff_tx: &Transaction,
        kickoff_block_height: u32,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query_as::<_, (i32,)>(
            "INSERT INTO garbled_challenge_targets (
                source_outpoint, kickoff_tx, kickoff_block_height
             )
             VALUES ($1, $2, $3)
             ON CONFLICT (source_outpoint) DO NOTHING
             RETURNING 1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(encode::serialize(kickoff_tx))
        .bind(i32::try_from(kickoff_block_height).wrap_err("kickoff block height exceeds i32")?);

        let inserted =
            execute_query_with_tx!(self.connection, tx.as_deref_mut(), query, fetch_optional)?;
        if inserted.is_some() {
            return Ok(());
        }

        let existing = self
            .get_garbled_challenge_target(tx, source_outpoint)
            .await?
            .ok_or_else(|| {
                BridgeError::from(eyre!(
                    "garbled challenge target for source {} conflicted during insert but was not found",
                    source_outpoint
                ))
            })?;
        if existing.kickoff_tx == *kickoff_tx
            && existing.kickoff_block_height == kickoff_block_height
        {
            Ok(())
        } else {
            Err(BridgeError::from(eyre!(
                "garbled challenge target already exists for source {} with different binding data",
                source_outpoint
            )))
        }
    }

    pub async fn get_garbled_challenge_target(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<Option<GarbledChallengeTargetRecord>, BridgeError> {
        let query = sqlx::query_as::<_, GarbledChallengeTargetRow>(
            "SELECT kickoff_tx, kickoff_block_height, post_challenge_payload
             FROM garbled_challenge_targets
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint));

        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(TryInto::try_into)
            .transpose()
    }

    /// Records the proved PostChallenge payload of this challenge.
    ///
    /// A retry reuses this instead of proving again, which would produce a
    /// different payload, since it carries `total_work` and the Groth16 proof and both move with the
    /// header chain proof tip. Write it right after proving, before the PostChallenge is built.
    pub async fn set_garbled_challenge_post_challenge_payload(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
        payload: &[u8],
    ) -> Result<(), BridgeError> {
        let query = sqlx::query(
            "UPDATE garbled_challenge_targets
             SET post_challenge_payload = $2, updated_at = now()
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(payload);
        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Establishes the one final proof before any Assert rows are selected. The source
    /// row lock also covers the initially absent proof row, so concurrent candidates
    /// return the same winner. Proving and randomization happen before this transaction.
    pub async fn get_or_insert_final_operator_proof(
        &self,
        source_outpoint: OutPoint,
        proof: &GarbledChallengeOperatorProofRecord,
    ) -> Result<GarbledChallengeOperatorProofRecord, BridgeError> {
        let mut tx = self.begin_transaction().await?;
        self.lock_garbled_setup_source(&mut tx, source_outpoint)
            .await?;
        if let Some(existing) = self
            .get_garbled_challenge_operator_proof(Some(&mut tx), source_outpoint)
            .await?
        {
            if existing.circuit_output != proof.circuit_output {
                return Err(eyre!("operator proof has conflicting fixed circuit output for source {source_outpoint}").into());
            }
            tx.commit().await?;
            return Ok(existing);
        }
        let circuit_output =
            borsh::to_vec(&proof.circuit_output).wrap_err(BridgeError::BorshError)?;
        sqlx::query(
            "INSERT INTO garbled_challenge_operator_proofs
             (source_outpoint, compressed_g16_proof, circuit_output) VALUES ($1, $2, $3)",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(proof.compressed_g16_proof.to_vec())
        .bind(circuit_output)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(proof.clone())
    }

    async fn lock_garbled_setup_source(
        &self,
        tx: DatabaseTransaction<'_>,
        source_outpoint: OutPoint,
    ) -> Result<(), BridgeError> {
        sqlx::query("SELECT source_outpoint FROM garbled_setup_source_bindings WHERE source_outpoint = $1 FOR UPDATE")
            .bind(source_outpoint_bytes(&source_outpoint))
            .fetch_one(&mut **tx).await?;
        Ok(())
    }

    pub async fn get_garbled_challenge_operator_proof(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        source_outpoint: OutPoint,
    ) -> Result<Option<GarbledChallengeOperatorProofRecord>, BridgeError> {
        let query = sqlx::query_as::<_, GarbledChallengeOperatorProofRow>(
            "SELECT compressed_g16_proof, circuit_output
             FROM garbled_challenge_operator_proofs
             WHERE source_outpoint = $1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint));

        execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
            .map(TryInto::try_into)
            .transpose()
    }
}

#[derive(sqlx::FromRow)]
struct SourceBindingRow {
    bridge_version: i32,
    operator_xonly_pk: XOnlyPublicKeyDB,
    watchtower_xonly_pk: XOnlyPublicKeyDB,
    operator_collateral_outpoint: OutPointDB,
    source_outpoint: Vec<u8>,
    source_value_sat: i64,
    source_script_pubkey: Vec<u8>,
    security_council: Vec<u8>,
}

impl SourceBindingRow {
    fn into_identity_and_source(self) -> Result<(GarbledSetupIdentity, UTXO), BridgeError> {
        let identity = GarbledSetupIdentity::new(
            u16::try_from(self.bridge_version).wrap_err("invalid bridge version")?,
            self.operator_xonly_pk.0,
            self.watchtower_xonly_pk.0,
            self.operator_collateral_outpoint.0,
            borsh::from_slice(&self.security_council).wrap_err(BridgeError::BorshError)?,
        );
        let source_utxo = UTXO {
            outpoint: encode::deserialize(&self.source_outpoint)
                .wrap_err("invalid garbled setup state source outpoint")?,
            txout: TxOut {
                value: Amount::from_sat(
                    u64::try_from(self.source_value_sat).wrap_err("negative source value")?,
                ),
                script_pubkey: ScriptBuf::from_bytes(self.source_script_pubkey),
            },
        };
        Ok((identity, source_utxo))
    }
}

#[derive(sqlx::FromRow)]
struct GarbledSetupStateRow {
    #[sqlx(flatten)]
    binding: SourceBindingRow,
    setup_entropy: Vec<u8>,
    local_role: String,
    watchtower_challenge_winternitz_pk: Vec<u8>,
    assert_adaptor_key: Vec<u8>,
    burn_seed: Vec<u8>,
    disprove_hashes: Vec<u8>,
    evaluator_data: Option<Vec<u8>>,
    completed_circuit_generated_tx: Option<Vec<u8>>,
}

impl GarbledSetupStateRow {
    fn into_state(self) -> Result<GarbledState, BridgeError> {
        let (identity, source_utxo) = self.binding.into_identity_and_source()?;
        Ok(GarbledState::from_persisted(
            identity,
            source_utxo,
            self.local_role.parse()?,
            PersistedSetupEntropy::from_bytes(digest_from_vec(
                "setup_entropy",
                self.setup_entropy,
            )?),
            borsh::from_slice(&self.watchtower_challenge_winternitz_pk)
                .wrap_err(BridgeError::BorshError)?,
            XOnlyPublicKey::from_slice(&self.assert_adaptor_key)
                .wrap_err("invalid stored Assert adaptor key")?,
            digest_from_vec("burn_seed", self.burn_seed)?,
            borsh::from_slice(&self.disprove_hashes).wrap_err(BridgeError::BorshError)?,
            self.evaluator_data.map(decode_evaluator_data).transpose()?,
            self.completed_circuit_generated_tx
                .map(|bytes| {
                    encode::deserialize(&bytes).wrap_err("invalid completed CircuitGenerated tx")
                })
                .transpose()?,
        ))
    }
}

#[derive(sqlx::FromRow)]
struct GarbledSetupLocalStatusRow {
    source_outpoint: Vec<u8>,
    watchtower_winternitz_public_key: Option<Vec<u8>>,
    completed_circuit_generated_tx: Option<Vec<u8>>,
}

impl TryFrom<GarbledSetupLocalStatusRow> for GarbledSetupLocalStatusRecord {
    type Error = BridgeError;

    fn try_from(row: GarbledSetupLocalStatusRow) -> Result<Self, Self::Error> {
        let source_outpoint = encode::deserialize(&row.source_outpoint)
            .wrap_err("invalid garbled setup status source outpoint")?;
        let completed =
            row.completed_circuit_generated_tx
                .map(|bytes| {
                    let tx: Transaction = encode::deserialize(&bytes)
                        .wrap_err("invalid completed CircuitGenerated tx")?;
                    let winternitz_pk_bytes =
                    row.watchtower_winternitz_public_key.as_ref().ok_or_else(|| {
                        eyre!("completed CircuitGenerated tx is missing watchtower Winternitz key")
                    })?;
                    let watchtower_winternitz_pk =
                        borsh::from_slice(winternitz_pk_bytes).wrap_err(BridgeError::BorshError)?;
                    CompletedCircuitGenerated::from_completed_tx(
                        source_outpoint,
                        watchtower_winternitz_pk,
                        &tx,
                    )
                })
                .transpose()?;
        Ok(Self {
            source_outpoint,
            completed,
        })
    }
}

#[derive(sqlx::FromRow)]
struct GarbledChallengeTargetRow {
    kickoff_tx: Vec<u8>,
    kickoff_block_height: i32,
    post_challenge_payload: Option<Vec<u8>>,
}

impl TryFrom<GarbledChallengeTargetRow> for GarbledChallengeTargetRecord {
    type Error = BridgeError;

    fn try_from(row: GarbledChallengeTargetRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kickoff_tx: encode::deserialize(&row.kickoff_tx)
                .wrap_err("invalid garbled challenge kickoff tx")?,
            kickoff_block_height: u32::try_from(row.kickoff_block_height)
                .wrap_err("negative kickoff block height")?,
            post_challenge_payload: row.post_challenge_payload,
        })
    }
}

#[derive(sqlx::FromRow)]
struct GarbledChallengeOperatorProofRow {
    compressed_g16_proof: Vec<u8>,
    circuit_output: Vec<u8>,
}

impl TryFrom<GarbledChallengeOperatorProofRow> for GarbledChallengeOperatorProofRecord {
    type Error = BridgeError;

    fn try_from(row: GarbledChallengeOperatorProofRow) -> Result<Self, Self::Error> {
        Ok(Self {
            compressed_g16_proof: row.compressed_g16_proof.try_into().map_err(
                |bytes: Vec<u8>| {
                    BridgeError::from(eyre!(
                        "compressed_g16_proof has length {}, expected 128 bytes",
                        bytes.len()
                    ))
                },
            )?,
            circuit_output: borsh::from_slice(&row.circuit_output)
                .wrap_err(BridgeError::BorshError)?,
        })
    }
}

fn digest_from_vec(field: &str, value: Vec<u8>) -> Result<Digest, BridgeError> {
    value.try_into().map_err(|value: Vec<u8>| {
        BridgeError::from(eyre!(
            "{field} has length {}, expected 32 bytes",
            value.len()
        ))
    })
}

fn encode_evaluator_data(evaluator_data: &EvaluatorData) -> Result<Vec<u8>, BridgeError> {
    let mut bytes = vsss::argo::ARTIFACT_FORMAT_VERSION.to_le_bytes().to_vec();
    evaluator_data
        .serialize_compressed(&mut bytes)
        .map_err(|err| {
            BridgeError::from(eyre!(
                "failed to encode garbled setup evaluator data: {err}"
            ))
        })?;
    Ok(bytes)
}

fn decode_evaluator_data(bytes: Vec<u8>) -> Result<EvaluatorData, BridgeError> {
    let prefix = vsss::argo::ARTIFACT_FORMAT_VERSION.to_le_bytes();
    if !bytes.starts_with(&prefix) {
        return Err(eyre!("unsupported Argo evaluator artifact format").into());
    }
    let mut reader = &bytes[prefix.len()..];
    let evaluator = EvaluatorData::deserialize_compressed(&mut reader)
        .map_err(|err| eyre!("failed to decode garbled setup evaluator data: {err}"))?;
    if !reader.is_empty() {
        return Err(eyre!("trailing bytes in garbled setup evaluator data").into());
    }
    // Table shapes are checked per instance by Argo eval. Do not let one
    // malformed retained table prevent recovery from another.
    Ok(evaluator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Actor;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::garbled_setup::circuit_generated::{complete_circuit_generated, sign_source};
    use crate::garbled_setup::protocol::{GarbledSetupChallenge, GarbledSetupParticipantRole};
    use crate::garbled_setup::setup_signatures::build_setup_signature_batch;
    use crate::garbled_setup::state::messages::{
        SetupPayload, SignedSetupMessage, VerifiedSetupPayload,
    };
    use crate::garbled_setup::test_helpers::{
        actor, source_bound_setup, test_setup_entropy, watchtower_winternitz_pk,
    };
    use crate::test::common::create_test_config_with_thread_name;

    const TEST_BURN_SEED: Digest = [2u8; 32];
    use bitcoin::secp256k1::Message;

    fn empty_assert_presignatures(message_seed: u8) -> AssertPreSignatures {
        AssertPreSignatures {
            messages: vec![Message::from_digest([message_seed; 32])],
            rows: Vec::new(),
        }
    }

    #[tokio::test]
    async fn setup_intro_reuses_persisted_entropy_and_root() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(9);
        let watchtower = actor(10);
        let setup = source_bound_setup(&operator, &watchtower);
        let source_utxo = setup.source_utxo(&REGTEST_PARAMSET);
        let initial_entropy = db
            .upsert_garbled_setup_state_intro(
                None,
                &setup.identity,
                &source_utxo,
                GarbledSetupParticipantRole::Operator.as_str(),
                &PersistedSetupEntropy::from_bytes([1; 32]),
            )
            .await
            .unwrap();
        let initial_root = crate::garbled_setup::state::GarbledSetupSecretRoot::derive(
            &operator.keypair.secret_key(),
            &initial_entropy,
            &setup.source_outpoint,
        )
        .unwrap()
        .derive_digest(crate::garbled_setup::state::CHALLENGE_PURPOSE)
        .unwrap();

        let retry_entropy = db
            .upsert_garbled_setup_state_intro(
                None,
                &setup.identity,
                &source_utxo,
                GarbledSetupParticipantRole::Operator.as_str(),
                &PersistedSetupEntropy::from_bytes([2; 32]),
            )
            .await
            .unwrap();
        let retry_root = crate::garbled_setup::state::GarbledSetupSecretRoot::derive(
            &operator.keypair.secret_key(),
            &retry_entropy,
            &setup.source_outpoint,
        )
        .unwrap()
        .derive_digest(crate::garbled_setup::state::CHALLENGE_PURPOSE)
        .unwrap();

        assert_eq!(initial_entropy.as_bytes(), &[1; 32]);
        assert_eq!(retry_entropy.as_bytes(), &[1; 32]);
        assert_eq!(retry_root, initial_root);
    }

    /// The PostChallenge payload survives so a retry commits the same message instead of proving
    /// again against a newer header chain tip.
    #[tokio::test]
    async fn a_challenge_target_keeps_the_payload_it_committed() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(13);
        let watchtower = actor(14);
        let setup = source_bound_setup(&operator, &watchtower);
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Watchtower.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();
        let source_outpoint = setup.source_outpoint;

        let kickoff_tx = Transaction {
            version: crate::constants::V3,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        db.insert_garbled_challenge_target(None, source_outpoint, &kickoff_tx, 100)
            .await
            .unwrap();
        assert!(
            db.get_garbled_challenge_target(None, source_outpoint)
                .await
                .unwrap()
                .expect("the target")
                .post_challenge_payload
                .is_none(),
            "no payload before one is committed"
        );

        db.set_garbled_challenge_post_challenge_payload(None, source_outpoint, &[5; 180])
            .await
            .unwrap();
        assert_eq!(
            db.get_garbled_challenge_target(None, source_outpoint)
                .await
                .unwrap()
                .expect("the target")
                .post_challenge_payload,
            Some(vec![5; 180])
        );

        // One setup challenges one kickoff, which is why `challenge_kickoff` skips a second
        // malicious kickoff instead of trying to bind it here.
        let other_kickoff_tx = Transaction {
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(546),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
            ..kickoff_tx.clone()
        };
        db.insert_garbled_challenge_target(None, source_outpoint, &other_kickoff_tx, 100)
            .await
            .expect_err("a second kickoff cannot bind to the same setup");
        assert_eq!(
            db.get_garbled_challenge_target(None, source_outpoint)
                .await
                .unwrap()
                .expect("the target")
                .kickoff_tx,
            kickoff_tx,
            "the first kickoff stays bound"
        );
    }

    /// Concurrent finalization and later retries return exactly the first committed proof.
    #[tokio::test]
    async fn concurrent_operator_proofs_reuse_one_persisted_winner() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(11);
        let watchtower = actor(12);
        let setup = source_bound_setup(&operator, &watchtower);
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Operator.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();
        let source_outpoint = setup.source_outpoint;

        let proof = GarbledChallengeOperatorProofRecord {
            compressed_g16_proof: [8; 128],
            circuit_output: OperatorKickoffChallengeCircuitOutput {
                watchtower_winternitz_pubkey_commitment: [1; 32],
                operator_tweaked_xonly_pk: [2; 32],
                genesis_state_hash: [3; 32],
            },
        };
        let different = GarbledChallengeOperatorProofRecord {
            compressed_g16_proof: [9; 128],
            ..proof.clone()
        };
        let (first, second) = tokio::join!(
            db.get_or_insert_final_operator_proof(source_outpoint, &proof),
            db.get_or_insert_final_operator_proof(source_outpoint, &different),
        );
        let first = first.unwrap();
        assert_eq!(
            first.compressed_g16_proof,
            second.unwrap().compressed_g16_proof
        );
        let restarted = Database::new(&config).await.unwrap();
        let retry = restarted
            .get_or_insert_final_operator_proof(source_outpoint, &different)
            .await
            .unwrap();
        assert_eq!(first.compressed_g16_proof, retry.compressed_g16_proof);
        let mut wrong_binding = proof;
        wrong_binding.circuit_output.genesis_state_hash = [0; 32];
        assert!(db
            .get_or_insert_final_operator_proof(source_outpoint, &wrong_binding)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn payload_metadata_replay_ignores_signature() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(1);
        let watchtower = actor(2);
        let setup = source_bound_setup(&operator, &watchtower);
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Operator.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();

        let source_outpoint = setup.source_outpoint;
        let payload = SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
            hidden_indices: vec![0],
        });
        let signed =
            SignedSetupMessage::sign(&source_outpoint, payload, &operator.keypair).unwrap();
        let accepted = VerifiedSetupPayload::from_signed(signed, operator.xonly_pk)
            .unwrap()
            .metadata()
            .clone();
        db.upsert_garbled_setup_state_payload_metadata(None, &accepted)
            .await
            .unwrap();

        let other_signed = SignedSetupMessage::sign(
            &source_outpoint,
            SetupPayload::WatchtowerChallenge(GarbledSetupChallenge {
                hidden_indices: vec![1],
            }),
            &operator.keypair,
        )
        .unwrap();
        let mut replay = accepted.clone();
        replay.message_hash = [9u8; 32];
        replay.signature = other_signed.signature;
        db.upsert_garbled_setup_state_payload_metadata(None, &replay)
            .await
            .unwrap();

        let conflicting = VerifiedSetupPayload::from_signed(other_signed, operator.xonly_pk)
            .unwrap()
            .metadata()
            .clone();
        let mut tx = db.begin_transaction().await.unwrap();
        assert!(db
            .upsert_garbled_setup_state_payload_metadata(Some(&mut tx), &conflicting)
            .await
            .is_err());
        tx.rollback().await.unwrap();

        let (reason, received_hash): (String, Vec<u8>) = sqlx::query_as(
            "SELECT reason, received_payload_hash
             FROM garbled_setup_message_failures
             WHERE source_outpoint = $1 AND payload_variant = $2;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(conflicting.variant.as_str())
        .fetch_one(&db.connection)
        .await
        .unwrap();
        assert_eq!(reason, "payload_conflict");
        assert_eq!(received_hash, conflicting.payload_hash.to_vec());
    }

    #[tokio::test]
    async fn signable_setup_does_not_require_completed_circuit_generated_tx() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(7);
        let watchtower = actor(8);
        let setup = source_bound_setup(&operator, &watchtower);
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Operator.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();

        let winternitz_path = crate::actor::WinternitzDerivationPath::for_challenge_path_source(
            setup.source_outpoint,
        );
        let winternitz_pk = watchtower
            .derive_winternitz_pk(winternitz_path, &REGTEST_PARAMSET)
            .unwrap();
        let disprove_hashes = vec![[1u8; 20]];

        db.update_garbled_setup_state_setup_keys(
            None,
            setup.source_outpoint,
            &winternitz_pk,
            &watchtower.xonly_pk,
        )
        .await
        .unwrap();
        db.update_garbled_setup_state_burn_seed(None, setup.source_outpoint, TEST_BURN_SEED)
            .await
            .unwrap();
        db.update_garbled_setup_state_disprove_hashes(
            None,
            setup.source_outpoint,
            &disprove_hashes,
        )
        .await
        .unwrap();

        assert!(db
            .get_signable_garbled_setup_states_for_pair(
                None,
                operator.xonly_pk,
                watchtower.xonly_pk,
            )
            .await
            .unwrap()
            .is_empty());

        let challenge_path = setup.identity.to_challenge_path_build_data(
            setup.source_utxo(&REGTEST_PARAMSET),
            winternitz_pk.clone(),
            Some(watchtower.xonly_pk),
            disprove_hashes,
            Some(TEST_BURN_SEED),
        );
        let watchtower_signatures = build_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            &watchtower,
        )
        .unwrap();
        db.insert_garbled_setup_state_challenge_path_signatures(
            None,
            setup.source_outpoint,
            &watchtower_signatures.signatures,
        )
        .await
        .unwrap();

        assert!(
            db.get_operator_garbled_setup_states(None, operator.xonly_pk)
                .await
                .unwrap()
                .is_empty(),
            "inactive setup must not appear in live setup queries"
        );
        assert!(
            db.get_signable_garbled_setup_states_for_pair(
                None,
                operator.xonly_pk,
                watchtower.xonly_pk,
            )
            .await
            .unwrap()
            .is_empty(),
            "inactive setup must not be returned before activation"
        );

        db.mark_garbled_setup_state_active(None, setup.source_outpoint)
            .await
            .unwrap();

        assert_eq!(
            db.get_operator_garbled_setup_states(None, operator.xonly_pk)
                .await
                .unwrap()
                .len(),
            1
        );

        let signable_states = db
            .get_signable_garbled_setup_states_for_pair(
                None,
                operator.xonly_pk,
                watchtower.xonly_pk,
            )
            .await
            .unwrap();
        assert_eq!(signable_states.len(), 1);
        assert!(
            signable_states[0]
                .completed_circuit_generated_tx()
                .is_none(),
            "signable setup should not require completed CircuitGenerated tx"
        );

        let signable_setups = db
            .get_signable_garbled_setup_states_for_operator(None, operator.xonly_pk)
            .await
            .unwrap();
        assert_eq!(
            signable_setups
                .iter()
                .map(|state| *state.source_outpoint())
                .collect::<Vec<_>>(),
            vec![setup.source_outpoint]
        );

        assert!(db
            .get_garbled_setup_operators(None, REGTEST_PARAMSET.bridge_version)
            .await
            .unwrap()
            .is_empty());
        let completed_tx = complete_circuit_generated(
            &REGTEST_PARAMSET,
            &setup,
            &winternitz_pk,
            sign_source(&REGTEST_PARAMSET, &setup, &winternitz_pk, &operator).unwrap(),
            sign_source(&REGTEST_PARAMSET, &setup, &winternitz_pk, &watchtower).unwrap(),
        )
        .unwrap();
        db.mark_garbled_setup_state_completed_tx(None, &setup, &completed_tx)
            .await
            .unwrap();
        let status_record = db
            .get_garbled_setup_local_status_for_identity(None, &setup.identity)
            .await
            .unwrap()
            .expect("completed setup should have local status");
        let completed_proof = status_record
            .completed
            .expect("completed setup status should carry structured CircuitGenerated proof");
        let (reconstructed_context, reconstructed_tx) = completed_proof
            .reconstruct_for_identity(&setup.identity, &REGTEST_PARAMSET)
            .unwrap();
        assert_eq!(reconstructed_context.source_outpoint, setup.source_outpoint);
        assert_eq!(reconstructed_tx, completed_tx);

        let tracked_operators = db
            .get_garbled_setup_operators(None, REGTEST_PARAMSET.bridge_version)
            .await
            .unwrap();
        assert_eq!(
            tracked_operators
                .iter()
                .map(|tracked| tracked.xonly_pk)
                .collect::<Vec<_>>(),
            vec![operator.xonly_pk]
        );
    }

    /// Stores `setup` in a watchtower's database with its challenge-path data and signatures, so
    /// it is signable but not completed.
    async fn store_watchtower_setup(
        db: &Database,
        setup: &SourceBoundGarbledSetup,
        watchtower: &Actor,
    ) {
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Watchtower.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();
        let winternitz_path = crate::actor::WinternitzDerivationPath::for_challenge_path_source(
            setup.source_outpoint,
        );
        let winternitz_pk = watchtower
            .derive_winternitz_pk(winternitz_path, &REGTEST_PARAMSET)
            .unwrap();
        db.update_garbled_setup_state_setup_keys(
            None,
            setup.source_outpoint,
            &winternitz_pk,
            &watchtower.xonly_pk,
        )
        .await
        .unwrap();
        db.update_garbled_setup_state_burn_seed(None, setup.source_outpoint, TEST_BURN_SEED)
            .await
            .unwrap();
        let disprove_hashes = vec![[1u8; 20]];
        db.update_garbled_setup_state_disprove_hashes(
            None,
            setup.source_outpoint,
            &disprove_hashes,
        )
        .await
        .unwrap();
        let challenge_path = setup.identity.to_challenge_path_build_data(
            setup.source_utxo(&REGTEST_PARAMSET),
            winternitz_pk,
            Some(watchtower.xonly_pk),
            disprove_hashes,
            Some(TEST_BURN_SEED),
        );
        let signatures = build_setup_signature_batch(
            GarbledSetupParticipantRole::Watchtower,
            &challenge_path,
            &REGTEST_PARAMSET,
            watchtower,
        )
        .unwrap();
        db.insert_garbled_setup_state_challenge_path_signatures(
            None,
            setup.source_outpoint,
            &signatures.signatures,
        )
        .await
        .unwrap();
        db.mark_garbled_setup_state_active(None, setup.source_outpoint)
            .await
            .unwrap();
    }

    /// Stores the completed `CircuitGenerated` of a setup stored by [`store_watchtower_setup`].
    async fn complete_watchtower_setup(
        db: &Database,
        setup: &SourceBoundGarbledSetup,
        operator: &Actor,
        watchtower: &Actor,
    ) {
        let winternitz_pk = watchtower_winternitz_pk(watchtower, setup);
        let completed_tx = complete_circuit_generated(
            &REGTEST_PARAMSET,
            setup,
            &winternitz_pk,
            sign_source(&REGTEST_PARAMSET, setup, &winternitz_pk, operator).unwrap(),
            sign_source(&REGTEST_PARAMSET, setup, &winternitz_pk, watchtower).unwrap(),
        )
        .unwrap();
        db.mark_garbled_setup_state_completed_tx(None, setup, &completed_tx)
            .await
            .unwrap();
    }

    /// After a security council change, the watchtower challenges with its setup for the old
    /// council until the one for the new council completes. Both the operator's and the
    /// watchtower's all-signable lookups return every setup across councils and bridge versions so
    /// manual burns and slashes still cover surviving freezes from older setups.
    #[tokio::test]
    async fn challenge_setup_falls_back_to_an_old_council_until_the_new_one_completes() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(15);
        let watchtower = actor(16);
        let old_setup = source_bound_setup(&operator, &watchtower);
        let new_council = SecurityCouncil::new(vec![watchtower.xonly_pk], 1).unwrap();
        let new_identity = GarbledSetupIdentity::new(
            old_setup.identity.bridge_version,
            operator.xonly_pk,
            watchtower.xonly_pk,
            old_setup.identity.operator_collateral_outpoint,
            new_council.clone(),
        );
        let new_setup = new_identity.with_source(OutPoint {
            txid: old_setup.source_outpoint.txid,
            vout: 1,
        });
        let challenge_source = || async {
            db.get_garbled_setup_state_for_challenge(
                None,
                REGTEST_PARAMSET.bridge_version,
                &new_council,
                operator.xonly_pk,
                watchtower.xonly_pk,
            )
            .await
            .unwrap()
            .map(|state| *state.source_outpoint())
        };
        let signable_pair_sources = || async {
            db.get_signable_garbled_setup_states_for_pair(
                None,
                operator.xonly_pk,
                watchtower.xonly_pk,
            )
            .await
            .unwrap()
            .into_iter()
            .map(|state| *state.source_outpoint())
            .collect::<Vec<_>>()
        };

        store_watchtower_setup(&db, &old_setup, &watchtower).await;
        complete_watchtower_setup(&db, &old_setup, &operator, &watchtower).await;
        store_watchtower_setup(&db, &new_setup, &watchtower).await;
        assert_eq!(
            challenge_source().await,
            Some(old_setup.source_outpoint),
            "a setup without a completed CircuitGenerated cannot challenge"
        );
        assert_eq!(
            signable_pair_sources().await,
            vec![old_setup.source_outpoint, new_setup.source_outpoint]
        );

        complete_watchtower_setup(&db, &new_setup, &operator, &watchtower).await;
        assert_eq!(challenge_source().await, Some(new_setup.source_outpoint));
        assert_eq!(
            signable_pair_sources().await,
            vec![old_setup.source_outpoint, new_setup.source_outpoint]
        );

        let other_version_identity = GarbledSetupIdentity::new(
            old_setup.identity.bridge_version + 1,
            operator.xonly_pk,
            watchtower.xonly_pk,
            old_setup.identity.operator_collateral_outpoint,
            new_council.clone(),
        );
        let other_version_setup = other_version_identity.with_source(OutPoint {
            txid: old_setup.source_outpoint.txid,
            vout: 2,
        });
        store_watchtower_setup(&db, &other_version_setup, &watchtower).await;

        let expected_all = vec![
            old_setup.source_outpoint,
            new_setup.source_outpoint,
            other_version_setup.source_outpoint,
        ];
        assert_eq!(signable_pair_sources().await, expected_all);

        let all_signable: Vec<_> = db
            .get_signable_garbled_setup_states_for_operator(None, operator.xonly_pk)
            .await
            .unwrap()
            .into_iter()
            .map(|state| *state.source_outpoint())
            .collect();
        assert_eq!(all_signable, expected_all);
    }

    #[tokio::test]
    async fn assert_presignature_replay_rejects_conflicting_bytes() {
        let config = create_test_config_with_thread_name().await;
        let db = Database::new(&config).await.unwrap();

        let operator = actor(3);
        let watchtower = actor(4);
        let setup = source_bound_setup(&operator, &watchtower);
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(&REGTEST_PARAMSET),
            GarbledSetupParticipantRole::Operator.as_str(),
            &test_setup_entropy(),
        )
        .await
        .unwrap();

        let source_outpoint = setup.source_outpoint;
        let accepted = empty_assert_presignatures(5);
        db.insert_garbled_setup_assert_presignatures(None, source_outpoint, &accepted)
            .await
            .unwrap();
        db.insert_garbled_setup_assert_presignatures(None, source_outpoint, &accepted)
            .await
            .unwrap();

        let conflicting = empty_assert_presignatures(6);
        assert!(db
            .insert_garbled_setup_assert_presignatures(None, source_outpoint, &conflicting)
            .await
            .is_err());

        let stored = db
            .get_garbled_setup_assert_presignatures(None, source_outpoint)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored, accepted);
    }
}
