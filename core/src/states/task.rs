use crate::{database::Database, task::TaskVariant};
use eyre::Context as _;
use sqlx::types::Json;
use std::time::Duration;
use tonic::async_trait;

use crate::{events::SystemEvent, task::Task};
use clementine_errors::BridgeError;

use super::StateManager;

pub const STATE_MANAGER_POLL_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(250)
} else {
    Duration::from_secs(30)
};

/// A task that reads new events from the message queue and advances the state machines.
#[derive(Debug)]
pub struct MessageConsumerTask {
    db: Database,
    inner: StateManager,
    /// Set by a failed pass, after which the in-memory machines are not trusted until they have
    /// been read back from the database.
    needs_reload: bool,
}

#[async_trait]
impl Task for MessageConsumerTask {
    const VARIANT: TaskVariant = TaskVariant::StateManager;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        if self.needs_reload {
            self.inner.reload_state_manager_from_db().await?;
            self.needs_reload = false;
        }

        self.advance_once()
            .await
            .inspect_err(|_| self.needs_reload = true)
    }
}

impl MessageConsumerTask {
    pub fn new(inner: StateManager) -> Self {
        Self {
            db: inner.db.clone(),
            inner,
            needs_reload: false,
        }
    }

    /// One queue event, then one scan of every machine.
    async fn advance_once(&mut self) -> Result<bool, BridgeError> {
        let processed_queue_event = self.process_queue_event_once().await?;
        self.advance_machines_once().await?;

        // One scan advances every machine through the finalized height, so only a queued event
        // can leave more to do before the poll delay.
        Ok(processed_queue_event)
    }

    async fn process_queue_event_once(&mut self) -> Result<bool, BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;

        let Some((msg_id, Json(message))) = sqlx::query_as::<_, (i64, Json<SystemEvent>)>(
            "SELECT id, payload FROM state_manager_events ORDER BY id LIMIT 1 FOR UPDATE",
        )
        .fetch_optional(&mut *dbtx)
        .await
        .wrap_err("Reading event from queue")?
        else {
            dbtx.commit().await?;
            return Ok(false);
        };

        tracing::trace!(
            msg_id,
            event = ?message,
            "MessageConsumerTask: read event from queue, starting handle_event"
        );
        let handle_start = std::time::Instant::now();

        self.inner.handle_event(message, &mut dbtx).await?;

        tracing::trace!(
            msg_id,
            elapsed_ms = handle_start.elapsed().as_millis() as u64,
            "MessageConsumerTask: handle_event done"
        );

        sqlx::query("DELETE FROM state_manager_events WHERE id = $1")
            .bind(msg_id)
            .execute(&mut *dbtx)
            .await
            .wrap_err("Deleting event from queue")?;

        tracing::trace!(msg_id, "MessageConsumerTask: committing transaction");
        dbtx.commit().await?;
        tracing::trace!(
            msg_id,
            total_elapsed_ms = handle_start.elapsed().as_millis() as u64,
            "MessageConsumerTask: committed successfully"
        );
        Ok(true)
    }

    async fn advance_machines_once(&mut self) -> Result<(), BridgeError> {
        let chain_tip = self.inner.rpc.get_current_chain_height().await?;
        let Some(target) = self
            .inner
            .config
            .finality_depth
            .latest_finalized_height(chain_tip)
        else {
            return Ok(());
        };

        self.inner.advance_machines(target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        actor::Actor,
        config::BridgeConfig,
        database::Database,
        events::SystemEvent,
        protocol::deposit::OperatorData,
        task::errors::RecentTaskErrors,
        test::common::{create_regtest_rpc, create_test_config_with_thread_name},
    };
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{OutPoint, Txid};
    use clementine_extended_rpc::ExtendedBitcoinRpc;

    async fn create_mock_state_manager(config: &BridgeConfig) -> (Database, StateManager) {
        let db = Database::new(config).await.unwrap();
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .expect("Failed to connect to Bitcoin RPC");

        let state_manager =
            StateManager::new(db.clone(), rpc, config.clone(), RecentTaskErrors::default())
                .await
                .unwrap();
        (db, state_manager)
    }

    #[tokio::test]
    async fn a_flagged_pass_reloads_before_doing_work() {
        let mut config = create_test_config_with_thread_name().await;
        let _cleanup = create_regtest_rpc(&mut config).await;
        let (db, state_manager) = create_mock_state_manager(&config).await;
        let mut task = MessageConsumerTask::new(state_manager);
        assert!(task.inner.machines.is_empty());

        let actor = Actor::new(
            SecretKey::from_slice(&[7; 32]).unwrap(),
            config.protocol_paramset.network,
        );
        let mut writer = StateManager::new(
            db.clone(),
            task.inner.rpc.clone(),
            config.clone(),
            RecentTaskErrors::default(),
        )
        .await
        .unwrap();
        let mut dbtx = db.begin_transaction().await.unwrap();
        writer
            .handle_event(
                SystemEvent::NewOperator {
                    operator_data: OperatorData {
                        xonly_pk: actor.xonly_pk,
                        collateral_funding_outpoint: OutPoint {
                            txid: Txid::from_byte_array([7; 32]),
                            vout: 0,
                        },
                    },
                },
                &mut dbtx,
            )
            .await
            .unwrap();
        dbtx.commit().await.unwrap();
        assert!(
            task.inner.machines.is_empty(),
            "writing through another manager must not mutate this task"
        );

        task.needs_reload = true;
        task.run_once().await.unwrap();
        assert!(!task.needs_reload);
        assert_eq!(
            task.inner.machines.len(),
            1,
            "a flagged pass must reload machines from the database before doing work"
        );

        sqlx::query("DROP TABLE state_manager_events")
            .execute(&db.get_pool())
            .await
            .unwrap();
        assert!(task.run_once().await.is_err());
        assert!(task.needs_reload);
    }
}
