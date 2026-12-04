use std::{collections::HashMap, time::Duration};

use tonic::async_trait;

use crate::{
    aggregator::{Aggregator, EntityId},
    citrea::CitreaClientT,
    node::metrics::EntitySyncStatusMetrics,
    task::{Task, TaskVariant},
};
use clementine_errors::BridgeError;

pub const AGGREGATOR_METRIC_PUBLISHER_POLL_DELAY: Duration = Duration::from_secs(120);

/// Publishes metrics for the aggregator, including the Entity Statuses of all registered entities.
#[derive(Debug)]
pub struct AggregatorMetricPublisher<C: CitreaClientT> {
    aggregator: Aggregator<C>,
    metrics: HashMap<EntityId, EntitySyncStatusMetrics>,
}

impl<C> AggregatorMetricPublisher<C>
where
    C: CitreaClientT,
{
    pub fn new(aggregator: Aggregator<C>) -> Self {
        Self {
            aggregator,
            metrics: HashMap::new(),
        }
    }

    /// Create or get metrics for an entity
    fn get_or_create_metrics(&mut self, entity_id: EntityId) -> &mut EntitySyncStatusMetrics {
        self.metrics.entry(entity_id).or_insert_with(|| {
            let scope = format!("{entity_id}_sync_status");
            EntitySyncStatusMetrics::describe(&scope);
            EntitySyncStatusMetrics::new(&scope)
        })
    }
}

#[async_trait]
impl<C> Task for AggregatorMetricPublisher<C>
where
    C: CitreaClientT,
{
    const VARIANT: TaskVariant = TaskVariant::MetricPublisher;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        // Metrics are not published in tests
        if cfg!(test) {
            return Ok(false);
        }
        tracing::debug!("Publishing metrics for aggregator");

        let entity_statuses = self.aggregator.entity_statuses_including_self().await;

        tracing::debug!("Entities status: {:?}", entity_statuses);

        for (entity_id, result) in entity_statuses {
            let metrics = self.get_or_create_metrics(entity_id);
            match result {
                Ok(status) => metrics.record(&status),
                Err(error) => {
                    tracing::error!("Entity {} error: {}", entity_id, error);
                    metrics.entity_status_error_count.increment(1);
                }
            }
        }

        // Always delay by returning false (ie. no work done)
        Ok(false)
    }
}
