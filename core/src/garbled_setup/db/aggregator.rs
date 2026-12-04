//! The aggregator's garbled-setup tables: funded setup sources and completed circuit txs.

use super::security_council_bytes;
use crate::config::protocol::ProtocolParamset;
use crate::config::SecurityCouncil;
use crate::database::{
    wrapper::{OutPointDB, TxidTextDB, XOnlyPublicKeyDB},
    Database, DatabaseTransaction,
};
use crate::execute_query_with_tx;
use crate::garbled_setup::{
    protocol::{GarbledSetupIdentity, SourceBoundGarbledSetup},
    state::messages::source_outpoint_bytes,
};
use bitcoin::{consensus::encode, OutPoint, Transaction, Txid};
use clementine_errors::BridgeError;
use eyre::{self, Context};

#[derive(Clone, Debug)]
pub(crate) struct AggregatorGarbledSetupCircuitTxRecord {
    pub context: SourceBoundGarbledSetup,
    pub txid: Txid,
    pub completed_tx: Transaction,
}

impl Database {
    pub(crate) async fn insert_aggregator_garbled_setup_funded_source(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
        source_outpoint: OutPoint,
    ) -> Result<(), BridgeError> {
        let query = sqlx::query_as::<_, (i32,)>(
            "INSERT INTO aggregator_garbled_setup_funded_sources (
                source_outpoint, bridge_version, operator_xonly_pk, watchtower_xonly_pk,
                security_council
             )
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (bridge_version, operator_xonly_pk, watchtower_xonly_pk, security_council)
             DO UPDATE
             SET updated_at = now()
             WHERE aggregator_garbled_setup_funded_sources.source_outpoint = EXCLUDED.source_outpoint
             RETURNING 1;",
        )
        .bind(source_outpoint_bytes(&source_outpoint))
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(security_council_bytes(&identity.security_council)?);

        if execute_query_with_tx!(self.connection, tx, query, fetch_optional)?.is_some() {
            Ok(())
        } else {
            Err(BridgeError::from(eyre::eyre!(
                "aggregator already has a different funded garbled setup source for bridge version {}, operator {}, watchtower {}",
                identity.bridge_version,
                identity.operator_xonly_pk,
                identity.watchtower_xonly_pk
            )))
        }
    }

    pub(crate) async fn get_aggregator_garbled_setup_funded_source_for_setup(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
    ) -> Result<Option<OutPoint>, BridgeError> {
        let query = sqlx::query_as::<_, (Vec<u8>,)>(
            "SELECT source_outpoint
             FROM aggregator_garbled_setup_funded_sources
             WHERE bridge_version = $1
               AND operator_xonly_pk = $2
               AND watchtower_xonly_pk = $3
               AND security_council = $4;",
        )
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(security_council_bytes(&identity.security_council)?);

        Ok(
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
                .map(|(source_outpoint,)| {
                    encode::deserialize(&source_outpoint)
                        .wrap_err("invalid aggregator funded source outpoint")
                })
                .transpose()?,
        )
    }

    pub async fn get_aggregator_garbled_setup_circuit_tx_for_setup(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        identity: &GarbledSetupIdentity,
    ) -> Result<Option<(Txid, String, Transaction)>, BridgeError> {
        let query = sqlx::query_as::<_, (TxidTextDB, Vec<u8>)>(
            "SELECT
                a.circuit_generated_txid,
                a.completed_circuit_generated_tx
             FROM aggregator_garbled_setup_circuit_txs a
             JOIN garbled_setup_source_bindings s
               ON s.source_outpoint = a.source_outpoint
             WHERE s.bridge_version = $1
               AND s.operator_xonly_pk = $2
               AND s.watchtower_xonly_pk = $3
               AND s.security_council = $4;",
        )
        .bind(i32::from(identity.bridge_version))
        .bind(XOnlyPublicKeyDB(identity.operator_xonly_pk))
        .bind(XOnlyPublicKeyDB(identity.watchtower_xonly_pk))
        .bind(security_council_bytes(&identity.security_council)?);

        let Some((txid, raw_tx)) =
            execute_query_with_tx!(self.connection, tx, query, fetch_optional)?
        else {
            return Ok(None);
        };
        decode_aggregator_circuit_tx(txid.0, raw_tx).map(Some)
    }

    pub async fn insert_aggregator_garbled_setup_circuit_tx(
        &self,
        mut tx: Option<DatabaseTransaction<'_>>,
        context: &SourceBoundGarbledSetup,
        paramset: &'static ProtocolParamset,
        completed_tx: &Transaction,
    ) -> Result<(), BridgeError> {
        self.upsert_garbled_setup_source_binding(
            tx.as_deref_mut(),
            &context.identity,
            &context.source_utxo(paramset),
        )
        .await?;

        let txid = completed_tx.compute_txid();
        let query = sqlx::query(
            "INSERT INTO aggregator_garbled_setup_circuit_txs (
                source_outpoint, circuit_generated_txid, completed_circuit_generated_tx
             )
             VALUES ($1, $2, $3)
             ON CONFLICT (source_outpoint) DO UPDATE
             SET circuit_generated_txid = EXCLUDED.circuit_generated_txid,
                 completed_circuit_generated_tx = EXCLUDED.completed_circuit_generated_tx,
                 updated_at = now();",
        )
        .bind(source_outpoint_bytes(&context.source_outpoint))
        .bind(TxidTextDB(txid))
        .bind(encode::serialize(completed_tx));

        execute_query_with_tx!(self.connection, tx, query, execute)?;
        Ok(())
    }

    /// Returns the completed `CircuitGenerated` transactions of `bridge_version` setups, for every
    /// security council.
    pub(crate) async fn get_aggregator_garbled_setup_circuit_txs(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        bridge_version: u16,
    ) -> Result<Vec<AggregatorGarbledSetupCircuitTxRecord>, BridgeError> {
        let query = sqlx::query_as::<
            _,
            (
                TxidTextDB,
                Vec<u8>,
                Vec<u8>,
                i32,
                XOnlyPublicKeyDB,
                XOnlyPublicKeyDB,
                OutPointDB,
                Vec<u8>,
            ),
        >(
            "SELECT
                a.circuit_generated_txid,
                a.completed_circuit_generated_tx,
                s.source_outpoint,
                s.bridge_version,
                s.operator_xonly_pk,
                s.watchtower_xonly_pk,
                s.operator_collateral_outpoint,
                s.security_council
             FROM aggregator_garbled_setup_circuit_txs a
             JOIN garbled_setup_source_bindings s
               ON s.source_outpoint = a.source_outpoint
             WHERE s.bridge_version = $1
             ORDER BY s.operator_xonly_pk, s.watchtower_xonly_pk;",
        )
        .bind(i32::from(bridge_version));

        execute_query_with_tx!(self.connection, tx, query, fetch_all)?
            .into_iter()
            .map(
                |(
                    txid,
                    raw_tx,
                    source_outpoint,
                    bridge_version,
                    operator_xonly_pk,
                    watchtower_xonly_pk,
                    operator_collateral_outpoint,
                    security_council,
                )| {
                    let (_, _, completed_tx) = decode_aggregator_circuit_tx(txid.0, raw_tx)?;
                    let source_outpoint = encode::deserialize(&source_outpoint)
                        .wrap_err("invalid aggregator garbled setup source outpoint")?;
                    let security_council: SecurityCouncil = borsh::from_slice(&security_council)
                        .wrap_err("invalid aggregator garbled setup security council")?;
                    let context = SourceBoundGarbledSetup {
                        identity: GarbledSetupIdentity::new(
                            u16::try_from(bridge_version)
                                .wrap_err("aggregator garbled setup bridge version out of range")?,
                            operator_xonly_pk.0,
                            watchtower_xonly_pk.0,
                            operator_collateral_outpoint.0,
                            security_council,
                        ),
                        source_outpoint,
                    };
                    Ok(AggregatorGarbledSetupCircuitTxRecord {
                        context,
                        txid: completed_tx.compute_txid(),
                        completed_tx,
                    })
                },
            )
            .collect()
    }
}

fn decode_aggregator_circuit_tx(
    txid: Txid,
    raw_tx: Vec<u8>,
) -> Result<(Txid, String, Transaction), BridgeError> {
    let completed_tx: Transaction =
        encode::deserialize(&raw_tx).wrap_err("invalid aggregator CircuitGenerated tx")?;
    if completed_tx.compute_txid() != txid {
        return Err(BridgeError::from(eyre::eyre!(
            "aggregator CircuitGenerated txid does not match stored transaction"
        )));
    }
    Ok((txid, encode::serialize_hex(&completed_tx), completed_tx))
}
