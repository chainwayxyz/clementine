use crate::database::DatabaseTransaction;
use crate::{
    database::{wrapper::TxidDB, Database},
    execute_query_with_tx,
};
use bitcoin::{Amount, Txid};
use clementine_errors::BridgeError;
use eyre::Context;

impl Database {
    pub async fn get_fee_payer_utxos_for_tx(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        tx_id: u32,
    ) -> Result<Vec<(Txid, u32, Amount)>, BridgeError> {
        let query = sqlx::query_as::<_, (TxidDB, i32, i64)>(
            r#"
            SELECT fee_payer_txid, vout, amount
            FROM tx_sender_fee_payer_utxos
            WHERE bumped_id = $1
            "#,
        )
        .bind(i32::try_from(tx_id).wrap_err("Failed to convert tx_id to i32")?);

        let results: Vec<(TxidDB, i32, i64)> =
            execute_query_with_tx!(self.connection, tx, query, fetch_all)?;

        results
            .iter()
            .map(|(fee_payer_txid, vout, amount)| {
                Ok((
                    fee_payer_txid.0,
                    u32::try_from(*vout).wrap_err("Failed to convert vout to u32")?,
                    Amount::from_sat(
                        u64::try_from(*amount).wrap_err("Failed to convert amount to u64")?,
                    ),
                ))
            })
            .collect::<Result<Vec<_>, BridgeError>>()
    }

    pub async fn get_id_from_txid(
        &self,
        tx: Option<DatabaseTransaction<'_>>,
        txid: Txid,
    ) -> Result<Option<u32>, BridgeError> {
        let query = sqlx::query_scalar::<_, i32>(
            "SELECT id FROM tx_sender_try_to_send_txs WHERE txid = $1",
        )
        .bind(TxidDB(txid));

        let result = execute_query_with_tx!(self.connection, tx, query, fetch_optional)?;
        match result {
            Some(id) => Ok(Some(
                u32::try_from(id).wrap_err("Failed to convert id to u32")?,
            )),
            None => Ok(None),
        }
    }
}
