//! Telemetry configuration.

use crate::env::read_required;
use clementine_errors::BridgeError;

/// Configuration for telemetry/metrics endpoints.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Host address for the telemetry server.
    pub host: String,
    /// Port number for the telemetry server.
    pub port: u16,
}

impl TelemetryConfig {
    /// Reads the required telemetry host and port from environment variables.
    pub fn from_env() -> Result<Self, BridgeError> {
        Ok(Self {
            host: read_required("TELEMETRY_HOST")?,
            port: read_required("TELEMETRY_PORT")?,
        })
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8081,
        }
    }
}
