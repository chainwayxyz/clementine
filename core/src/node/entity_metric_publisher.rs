use std::time::Duration;

use tonic::async_trait;

use crate::{
    node::{entity_service::EntityNode, metrics::EntitySyncStatusMetrics},
    task::{Task, TaskVariant},
};
use clementine_errors::BridgeError;

/// The interval at which the entity metrics are polled and published
/// (Not sent to Prometheus at this interval, since we use a pull-based http listener)
pub const ENTITY_METRIC_PUBLISHER_INTERVAL: Duration = Duration::from_secs(120);

// Scope stays `sync_status` so metrics-derive keeps the existing `{scope}.{field}` names.
const SYNC_STATUS_SCOPE: &str = "sync_status";

#[derive(Debug)]
/// Publishes the metrics available for an entity (operator/signer/watchtower)
pub struct EntityMetricPublisher<A> {
    actor: A,
    metrics: EntitySyncStatusMetrics,
}

impl<A> EntityMetricPublisher<A> {
    /// Registers the metrics with the global recorder, so the recorder must be installed first.
    pub fn new(actor: A) -> Self {
        EntitySyncStatusMetrics::describe(SYNC_STATUS_SCOPE);
        Self {
            actor,
            metrics: EntitySyncStatusMetrics::new(SYNC_STATUS_SCOPE),
        }
    }
}

#[async_trait]
impl<A: EntityNode> Task for EntityMetricPublisher<A> {
    const VARIANT: TaskVariant = TaskVariant::MetricPublisher;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        // Metrics are not published in tests
        if cfg!(test) {
            return Ok(false);
        }

        let status = self.actor.current_status().await;
        self.metrics.record(&status);

        Ok(false)
    }
}
