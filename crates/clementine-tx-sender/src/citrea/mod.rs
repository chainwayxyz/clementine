//! Provides functions to build Bitcoin transactions
//! related to commit-reveal pattern for Citrea rollup.

pub mod data_serialization;
mod reveal_scripts;
pub mod sync;

#[cfg(test)]
mod tests;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::script;
use bitcoin::{Address, Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use sha2::{Digest, Sha256};

pub use tx_sender_types::CitreaTxRequest;

/// Maximum raw BatchProof chunk size.
///
/// This is intentionally below the 400,000 WU standard transaction limit. The
/// raw chunk is Borsh-wrapped and then pushed into a tapscript in 520-byte
/// pieces, so the final reveal transaction is larger than the raw chunk bytes.
/// see test `max_chunk_reveal_transaction_stays_under_standard_weight`
pub(crate) const MAX_CHUNK_SIZE: u32 = 390_000;

/// Maximum number of chunks in one BatchProof insertion so the shared commit
/// transaction stays well below the 400,000 WU standard transaction limit
/// (each P2TR commit output is 172 WU).
pub(crate) const MAX_CHUNKS_PER_INSERTION: usize = 1_000;

/// Build the commit part of commit-reveal pair
/// Multiple commits can be in the same tx (if chunks are used, each commit needs a different nonce so that the addresses are different)
pub(crate) fn build_commit_transaction(recipients: &[(Address, Amount)]) -> Transaction {
    let outputs = recipients
        .iter()
        .map(|(recipient, value)| TxOut {
            value: *value,
            script_pubkey: recipient.script_pubkey(),
        })
        .collect();

    Transaction {
        lock_time: LockTime::ZERO,
        version: bitcoin::transaction::Version(2),
        input: vec![],
        output: outputs,
    }
}

/// Build the reveal part of commit-reveal pair
pub(crate) fn build_reveal_transaction(input_txid: Txid, input_vout: u32) -> Transaction {
    let inputs = vec![TxIn {
        previous_output: OutPoint {
            txid: input_txid,
            vout: input_vout,
        },
        script_sig: script::Builder::new().into_script(),
        witness: Witness::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
    }];

    Transaction {
        lock_time: LockTime::ZERO,
        version: bitcoin::transaction::Version(2),
        input: inputs,
        output: vec![],
    }
}

pub(crate) fn calculate_sha256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::default();
    hasher.update(input);
    hasher.finalize().into()
}
