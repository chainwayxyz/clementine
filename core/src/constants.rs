/// The amount of the non-ephemeral P2A anchor output.
pub use clementine_config::NON_EPHEMERAL_ANCHOR_AMOUNT;

/// The minimum possible amount that a UTXO can have when created into a Taproot address.
pub use clementine_primitives::MIN_TAPROOT_AMOUNT;

pub const DEFAULT_CHANNEL_SIZE: usize = 1280;

pub use timeout::*;

mod timeout {
    use std::time::Duration;

    pub const DEPOSIT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1800); // 30 minutes
    pub const DEPOSIT_RETRY_DELAY: Duration = Duration::from_secs(300); // 5 minutes
    pub const DEPOSIT_SIGNER_REQUEST_TIMEOUT: Duration = Duration::from_secs(300); // 5 minutes

    pub const SETUP_COMPLETION_TIMEOUT: Duration = Duration::from_secs(3600); // 60 minutes

    pub const OPTIMISTIC_PAYOUT_TIMEOUT: Duration = Duration::from_secs(300); // 5 minutes

    pub const ENTITY_STATUS_POLL_TIMEOUT: Duration = Duration::from_secs(120);

    pub const ENTITY_COMP_DATA_POLL_TIMEOUT: Duration = Duration::from_secs(240); // 4 minutes

    pub const WITHDRAWAL_TIMEOUT: Duration = Duration::from_secs(240); // 4 minutes
}

pub use clementine_primitives::V3;
