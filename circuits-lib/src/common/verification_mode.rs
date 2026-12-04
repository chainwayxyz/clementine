use borsh::{BorshDeserialize, BorshSerialize};

use crate::common::network::is_mainnet;

/// Whether a guest verifies the proof of another circuit. The host selects
/// [`Self::SkipForTesting`] only for a mock receipt, which has no proof to verify.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub enum GuestVerificationMode {
    #[default]
    Verify,
    SkipForTesting,
}

impl GuestVerificationMode {
    pub fn should_verify(self) -> bool {
        assert!(
            self == Self::Verify || !is_mainnet(),
            "SkipForTesting is not allowed on mainnet",
        );
        self == Self::Verify
    }
}
