//! Events that other parts of Clementine send to the state manager through the
//! `state_manager_events` table.

use eyre::Context;
use sqlx::types::Json;

use crate::database::DatabaseTransaction;
use crate::protocol::deposit::{DepositData, OperatorData};

/// System events are events that are sent by other parts of clementine to the state machine
/// They are used to update the state machine
/// They are sent by the state manager to the state machine
#[derive(Debug, serde::Serialize, Clone, serde::Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SystemEvent {
    /// An event for when an operator starts, so that the state manager creates the round state
    /// machine that runs its rounds.
    NewOperator { operator_data: OperatorData },
    /// An event for when a watchtower has a garbled setup with an operator, so that the state
    /// manager creates a kickoff watcher for that operator. When `reset` is true (a newly
    /// completed setup), an already-tracked watcher is restarted from round 0 so kickoffs that
    /// finalized while the setup ran are replayed under the new setup.
    NewKickoffWatcher {
        operator_data: OperatorData,
        reset: bool,
    },
    /// Start tracking a generated garbled challenge setup pair for this node.
    NewGarbledChallenge { source_outpoint: bitcoin::OutPoint },
    NewKickoffRequest {
        operator_xonly_pk: bitcoin::XOnlyPublicKey,
        move_to_vault_txid: bitcoin::Txid,
        deposit_data: DepositData,
    },
    EndRoundRequest {
        operator_xonly_pk: bitcoin::XOnlyPublicKey,
    },
}

/// Appends `event` to the state manager's event queue within `tx`.
pub async fn dispatch(tx: DatabaseTransaction<'_>, event: SystemEvent) -> Result<(), eyre::Report> {
    sqlx::query("INSERT INTO state_manager_events (payload) VALUES ($1)")
        .bind(Json(event))
        .execute(&mut **tx)
        .await
        .wrap_err("Error sending a system event to the state manager")?;
    Ok(())
}
