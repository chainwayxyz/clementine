//! Transactions that failed to send in one pass, reported together as one error.

use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;

use bitcoincore_rpc::RpcError;
use clementine_errors::{BitcoinRPCError, BridgeError, SendTxError};
use clementine_extended_rpc::rpc_error_method;

use crate::rpc_errors::is_insufficient_funds_error;
use crate::tracking::LastSendErrors;

/// The most transactions listed for one kind of error. The rest are only counted.
const MAX_LISTED_TXS_PER_KIND: usize = 10;

/// The transactions that failed to send in one pass.
#[derive(Clone, Debug, Default)]
pub(crate) struct SendFailures {
    /// Labels of the failed transactions, grouped by [`error_kind`].
    by_kind: BTreeMap<String, Vec<String>>,
    /// The latest error of each failed queued transaction, by try_to_send id.
    queued_errors: HashMap<u32, String>,
}

impl SendFailures {
    /// Clears all failures recorded so far.
    pub(crate) fn clear(&mut self) {
        self.by_kind.clear();
        self.queued_errors.clear();
    }

    /// Records a failed `try_to_send` transaction (or its fee payer), for the pass error and
    /// `track_tx`. The transaction is labelled `id:TxType`, or `id` if its type is not known.
    pub(crate) fn add(&mut self, try_to_send_id: u32, tx_type: Option<&str>, error: &eyre::Report) {
        self.queued_errors
            .insert(try_to_send_id, format!("{error:#}"));
        let label = match tx_type {
            Some(tx_type) => format!("{try_to_send_id}:{tx_type}"),
            None => try_to_send_id.to_string(),
        };
        self.record(label, error);
    }

    /// Records a failed Citrea commit transaction. It has no `try_to_send_id` yet, so it only
    /// goes into the pass error.
    #[cfg(feature = "citrea")]
    pub(crate) fn add_citrea_commit(&mut self, insertion_id: i64, error: &eyre::Report) {
        self.record(format!("{insertion_id}:CitreaCommit"), error);
    }

    fn record(&mut self, label: String, error: &eyre::Report) {
        tracing::debug!("Failed to send tx {label}: {error:#}");
        self.by_kind
            .entry(error_kind(error))
            .or_default()
            .push(label);
    }

    /// Ends a pass that ended with `result`: replaces `last_errors` with the errors of the pass,
    /// and returns the result of the pass with the failed transactions.
    ///
    /// The error lists the failed transactions of each kind of error. Its text only changes when
    /// the failed transactions or their error kinds change, so a repeated failure is a repeat of
    /// the same error. If the pass itself failed, the list wraps the error of the pass.
    pub(crate) fn finish(
        self,
        last_errors: &LastSendErrors,
        result: eyre::Result<()>,
    ) -> eyre::Result<()> {
        last_errors.replace(self.queued_errors);
        if self.by_kind.is_empty() {
            return result;
        }
        let count: usize = self.by_kind.values().map(Vec::len).sum();
        let groups = self
            .by_kind
            .into_iter()
            .map(|(kind, mut txs)| {
                txs.sort_unstable();
                let unlisted = txs.len().saturating_sub(MAX_LISTED_TXS_PER_KIND);
                txs.truncate(MAX_LISTED_TXS_PER_KIND);
                let mut group = format!("{kind}: {}", txs.join(", "));
                if unlisted > 0 {
                    group.push_str(&format!(" and {unlisted} more"));
                }
                group
            })
            .collect::<Vec<_>>();
        let summary = format!("Failed to send {count} txs: {}", groups.join("; "));
        match result {
            Ok(()) => Err(eyre::eyre!(summary)),
            Err(error) => Err(error.wrap_err(format!("{summary}, then the pass failed"))),
        }
    }
}

/// Names the kind of `error`, which groups the errors of many transactions.
///
/// The first Bitcoin Core or database error in the chain gives the kind. Errors without one are
/// "other error".
fn error_kind(error: &eyre::Report) -> String {
    known_error_kind(&**error).unwrap_or_else(|| "other error".to_string())
}

/// Names the kind of the first Bitcoin Core or database error in the chain of `error`.
fn known_error_kind(error: &(dyn StdError + 'static)) -> Option<String> {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if let Some(kind) = own_error_kind(error) {
            return Some(kind);
        }
        if let Some(report) = transparent_report(error) {
            return known_error_kind(&**report);
        }
        cause = error.source();
    }
    None
}

/// Names the kind of `error` if it is an RPC error, a `submitpackage` rejection or a database
/// error.
///
/// [`bitcoincore_rpc::Error`] does not give its inner error as its `source()`, so the chain walk
/// matches it here.
fn own_error_kind(error: &(dyn StdError + 'static)) -> Option<String> {
    if let Some(bitcoincore_rpc::Error::JsonRpc(rpc_error)) = error.downcast_ref() {
        return Some(rpc_error_kind(rpc_error));
    }
    if let Some(SendTxError::PackageRejected(reason)) = error.downcast_ref() {
        // Bitcoin Core writes a reject reason as "reason, details".
        let reason = reason.split(", ").next().unwrap_or_default();
        return Some(format!("submitpackage rejected ({reason})"));
    }
    if error.is::<sqlx::Error>() {
        return Some("database error".to_string());
    }
    None
}

/// Returns the report in a transparent variant. Such a variant hides the outermost error of the
/// report from `source()`, so the chain walk continues in the report.
fn transparent_report<'a>(error: &'a (dyn StdError + 'static)) -> Option<&'a eyre::Report> {
    if let Some(SendTxError::Other(report)) = error.downcast_ref() {
        Some(report)
    } else if let Some(BridgeError::Eyre(report)) = error.downcast_ref() {
        Some(report)
    } else if let Some(BitcoinRPCError::Other(report)) = error.downcast_ref() {
        Some(report)
    } else {
        None
    }
}

/// Names the kind of an RPC error: insufficient wallet funds, or its RPC method and code.
fn rpc_error_kind(error: &RpcError) -> String {
    match error {
        _ if is_insufficient_funds_error(error) => "insufficient wallet funds".to_string(),
        RpcError::Rpc(rpc_error) => match rpc_error_method(rpc_error) {
            Some(method) => format!("{method} RPC error {}", rpc_error.code),
            None => format!("RPC error {}", rpc_error.code),
        },
        _ => "other RPC error".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_kind_finds_rpc_error_without_context_in_transparent_variant() {
        let rpc_error = bitcoincore_rpc::Error::JsonRpc(RpcError::NonceMismatch);
        let error = eyre::Report::new(SendTxError::Other(eyre::Report::new(rpc_error)))
            .wrap_err("Failed to send");
        assert_eq!(error_kind(&error), "other RPC error");
    }

    #[test]
    fn error_kind_names_package_rejection_reason() {
        let rejection = SendTxError::PackageRejected("min relay fee not met, 110 < 141".into());
        let error = eyre::Report::new(SendTxError::Other(
            eyre::Report::new(rejection).wrap_err("Failed to send CPFP package"),
        ));
        assert_eq!(
            error_kind(&error),
            "submitpackage rejected (min relay fee not met)"
        );
    }

    #[test]
    fn error_kind_finds_database_error_behind_bridge_error() {
        let error = eyre::Report::new(BridgeError::DatabaseError(sqlx::Error::PoolTimedOut))
            .wrap_err("Failed to get tx details");
        assert_eq!(error_kind(&error), "database error");
    }
}
