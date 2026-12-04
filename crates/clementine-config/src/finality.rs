//! The finality depth of one node.
//!
//! Each node picks its own finality depth `F`. Nothing it signs or builds depends on `F`, so
//! nodes do not have to agree on it. A node is safe as long as no reorg goes deeper than its own
//! `F`, and every honest race of `docs/timelocks.md` holds as long as the node's transactions
//! confirm within `max_confirmation_delay - F` blocks of the event being final for it.

use clementine_errors::BridgeError;

use crate::ProtocolParamset;

/// Confirmations a block needs before this node treats it as final. The chain tip has one
/// confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FinalityDepth(u32);

impl FinalityDepth {
    /// Smallest valid finality depth (the chain tip itself).
    pub const MIN: Self = Self(1);

    /// Rejects a depth of zero, which would treat blocks above the tip as final.
    pub fn new(depth: u32) -> Result<Self, BridgeError> {
        Self::new_const(depth).ok_or_else(|| {
            BridgeError::ConfigError("Finality depth must be at least 1".to_string())
        })
    }

    /// [`Self::new`] for constants.
    pub const fn new_const(depth: u32) -> Option<Self> {
        if depth < 1 {
            return None;
        }
        Some(Self(depth))
    }

    /// The number of confirmations.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Rejects a depth that leaves no time to confirm a transaction within
    /// `max_confirmation_delay` of the event it answers.
    pub fn validate_for(self, paramset: &ProtocolParamset) -> Result<(), BridgeError> {
        let max_confirmation_delay = u32::from(paramset.max_confirmation_delay);
        if self.0 >= max_confirmation_delay {
            return Err(BridgeError::ConfigError(format!(
                "Finality depth {} must be below max_confirmation_delay {max_confirmation_delay} \
                 of {}, which leaves {max_confirmation_delay} minus the finality depth blocks \
                 to confirm a transaction",
                self.0, paramset.network
            )));
        }
        Ok(())
    }

    /// Returns the highest finalized block height for the given chain tip, or `None` when the
    /// chain is shorter than the finality depth.
    pub fn latest_finalized_height(self, chain_tip_height: u32) -> Option<u32> {
        chain_tip_height.checked_sub(self.0 - 1)
    }

    /// Checks whether a block is finalized at the given chain tip.
    pub fn is_block_finalized(self, block_height: u32, chain_tip_height: u32) -> bool {
        self.latest_finalized_height(chain_tip_height)
            .is_some_and(|finalized_height| block_height <= finalized_height)
    }
}

impl std::fmt::Display for FinalityDepth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::str::FromStr for FinalityDepth {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let depth = value
            .parse::<u32>()
            .map_err(|error| format!("invalid finality depth: {error}"))?;
        Self::new(depth).map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEVNET_PARAMSET, MAINNET_PARAMSET, REGTEST_PARAMSET, TESTNET4_PARAMSET};

    #[test]
    fn finalized_height_uses_confirmation_counting() {
        let tip = FinalityDepth::new(1).unwrap();
        assert_eq!(tip.latest_finalized_height(100), Some(100));

        let depth = FinalityDepth::new(3).unwrap();
        assert_eq!(depth.latest_finalized_height(100), Some(98));
        assert_eq!(depth.latest_finalized_height(2), Some(0));
        assert_eq!(depth.latest_finalized_height(1), None);
        assert!(depth.is_block_finalized(98, 100));
        assert!(!depth.is_block_finalized(99, 100));

        assert!(FinalityDepth::new(0).is_err());
        assert!("0".parse::<FinalityDepth>().is_err());
        assert_eq!("36".parse::<FinalityDepth>(), Ok(FinalityDepth(36)));
    }

    /// A deeper finality depth moves every finalized height down by the difference, and a
    /// shallower one moves it up, so a node that changes its depth only waits longer or acts
    /// sooner on the same blocks.
    #[test]
    fn changing_the_depth_shifts_the_finalized_height() {
        let tip = 1_000;
        let shallow = FinalityDepth::new(6).unwrap();
        let deep = FinalityDepth::new(36).unwrap();
        assert_eq!(
            shallow.latest_finalized_height(tip).unwrap()
                - deep.latest_finalized_height(tip).unwrap(),
            30
        );
        let block = shallow.latest_finalized_height(tip).unwrap();
        assert!(shallow.is_block_finalized(block, tip));
        assert!(!deep.is_block_finalized(block, tip));
        assert!(deep.is_block_finalized(block, tip + 30));
    }

    #[test]
    fn depth_must_leave_time_to_confirm() {
        for paramset in [
            &REGTEST_PARAMSET,
            &MAINNET_PARAMSET,
            &TESTNET4_PARAMSET,
            &DEVNET_PARAMSET,
        ] {
            let d = u32::from(paramset.max_confirmation_delay);
            assert!(FinalityDepth::new(1)
                .unwrap()
                .validate_for(paramset)
                .is_ok());
            assert!(FinalityDepth::new(d - 1)
                .unwrap()
                .validate_for(paramset)
                .is_ok());
            assert!(FinalityDepth::new(d)
                .unwrap()
                .validate_for(paramset)
                .is_err());
            assert!(FinalityDepth::new(d + 1)
                .unwrap()
                .validate_for(paramset)
                .is_err());
        }
        // A mainnet watchtower may wait 36 blocks and still have 36 to confirm its freeze.
        assert!(FinalityDepth::new(36)
            .unwrap()
            .validate_for(&MAINNET_PARAMSET)
            .is_ok());
    }
}
