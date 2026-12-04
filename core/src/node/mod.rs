//! Node-level code that every actor uses: the connections it is built from, shared task
//! startup, the gRPC server and common entity service, sync status and metrics, compatibility
//! checks and startup requirement checks.

pub mod compatibility;
pub mod entity_metric_publisher;
pub(crate) mod entity_service;
pub mod metrics;
pub mod requirements;
pub mod server;
pub mod services;
pub(crate) mod tasks;
