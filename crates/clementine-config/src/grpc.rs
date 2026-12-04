//! gRPC configuration.

use crate::env::read_optional;
use clementine_errors::BridgeError;

/// Smallest supported encoded gRPC message size.
pub const MIN_GRPC_MESSAGE_SIZE: usize = 2 * 1024 * 1024;

/// gRPC client/server limits configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct GrpcLimits {
    /// Maximum message size in bytes.
    pub max_message_size: usize,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Keepalive interval in seconds of TCP probes on servers and of HTTP/2 pings on both sides,
    /// which also wait this long for each ping's answer.
    pub tcp_keepalive_secs: u64,
    /// Requests in flight per server connection and per client channel. Servers also allow at
    /// most this many HTTP/2 streams per connection.
    pub req_concurrency_limit: usize,
    /// Per-certificate requests per minute for other entities that are neither the aggregator nor ourselves.
    pub ratelimit_other_per_min: u32,
}

impl GrpcLimits {
    /// Validates gRPC limits that would otherwise make normal RPC messages unusable.
    pub fn validate(&self) -> Result<(), BridgeError> {
        if self.max_message_size < MIN_GRPC_MESSAGE_SIZE {
            return Err(BridgeError::ConfigError(format!(
                "gRPC max message size must be at least {MIN_GRPC_MESSAGE_SIZE} bytes"
            )));
        }
        if self.ratelimit_other_per_min == 0 {
            return Err(BridgeError::ConfigError(
                "gRPC rate limit other per minute must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Reads gRPC limits from environment variables, using defaults for omitted values.
    pub fn from_env() -> Result<Self, BridgeError> {
        let defaults = Self::default();
        Ok(Self {
            max_message_size: read_optional("GRPC_MAX_MESSAGE_SIZE")?
                .unwrap_or(defaults.max_message_size),
            timeout_secs: read_optional("GRPC_TIMEOUT_SECS")?.unwrap_or(defaults.timeout_secs),
            tcp_keepalive_secs: read_optional("GRPC_TCP_KEEPALIVE_SECS")?
                .unwrap_or(defaults.tcp_keepalive_secs),
            req_concurrency_limit: read_optional("GRPC_REQ_CONCURRENCY_LIMIT")?
                .unwrap_or(defaults.req_concurrency_limit),
            ratelimit_other_per_min: read_optional("GRPC_RATELIMIT_OTHER_PER_MIN")?
                .unwrap_or(defaults.ratelimit_other_per_min),
        })
    }
}

impl Default for GrpcLimits {
    fn default() -> Self {
        Self {
            max_message_size: 4 * 1024 * 1024,
            timeout_secs: 2 * 60 * 60, // 2 hours
            tcp_keepalive_secs: 60,
            req_concurrency_limit: 100,
            ratelimit_other_per_min: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GrpcLimits, MIN_GRPC_MESSAGE_SIZE};

    #[test]
    fn validates_minimum_message_size() {
        let limits = GrpcLimits {
            max_message_size: MIN_GRPC_MESSAGE_SIZE - 1,
            ..GrpcLimits::default()
        };
        assert!(limits.validate().is_err());

        let limits = GrpcLimits {
            max_message_size: MIN_GRPC_MESSAGE_SIZE,
            ..GrpcLimits::default()
        };
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn validates_rate_limits() {
        let defaults = GrpcLimits::default();
        assert!(defaults.validate().is_ok());

        assert!(GrpcLimits {
            ratelimit_other_per_min: 0,
            ..defaults
        }
        .validate()
        .is_err());
    }
}
