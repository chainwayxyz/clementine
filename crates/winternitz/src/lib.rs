//! Winternitz one-time signatures and Bitcoin Script verifiers.
//!
//! Adapted from [BitVM](https://github.com/BitVM/BitVM) (`bitvm::signatures::winternitz`).

/// Re-exports needed to write treepp scripts.
#[cfg(feature = "script")]
pub mod treepp {
    #[cfg(any(test, feature = "test-utils"))]
    pub use crate::execute_script;
    #[cfg(any(test, feature = "test-utils"))]
    pub use crate::run;
    pub use bitcoin_script::{script, Script};
}

#[cfg(any(all(test, feature = "script"), feature = "test-utils"))]
mod execute;
mod utils;
mod winternitz;

#[cfg(any(all(test, feature = "script"), feature = "test-utils"))]
pub use execute::{execute_script, run, ExecuteInfo, FmtStack};
#[cfg(feature = "script")]
pub use winternitz::Winternitz;
pub use winternitz::{
    digit_signature, generate_public_key, message_digits, secret_key_for_digit, verify_digit,
    Parameters, PublicKey, SecretKey,
};

/// Winternitz verifier that leaves recovered message digits on the stack.
#[cfg(feature = "script")]
pub const WINTERNITZ_MESSAGE_VERIFIER: Winternitz = Winternitz::new();
