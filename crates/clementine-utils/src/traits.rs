//! Utility traits for clementine.

use bitcoin::{ScriptBuf, XOnlyPublicKey};
use clementine_errors::BridgeError;
use eyre::Context;

/// Extension trait for [`ScriptBuf`].
pub trait ScriptBufExt {
    /// Try to extract the taproot public key from a P2TR script.
    fn try_get_taproot_pk(&self) -> Result<XOnlyPublicKey, BridgeError>;
}

impl ScriptBufExt for ScriptBuf {
    fn try_get_taproot_pk(&self) -> Result<XOnlyPublicKey, BridgeError> {
        if !self.is_p2tr() {
            return Err(eyre::eyre!("Script is not a valid P2TR script (not 34 bytes)").into());
        }

        Ok(XOnlyPublicKey::from_slice(&self.as_bytes()[2..34])
            .wrap_err("Failed to parse XOnlyPublicKey from script")?)
    }
}
