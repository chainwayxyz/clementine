//! Node identity: this node's actor key, and the registered keys of each role.

pub mod registered_keys;

use crate::actor::Actor;
use crate::config::{ActorSettings, BridgeConfig};
use crate::operator::OperatorPayoutWallet;

/// Prints and logs this node's x-only key and, for an operator, the addresses it funds, so the
/// node's owner can read what to give the bridge maintainers. Reads only `config`, so it can run
/// before any connection fails.
pub fn print_identity(config: &BridgeConfig) {
    let identity = describe_identity(config);
    println!("{identity}");
    tracing::info!("{identity}");
}

fn describe_identity(config: &BridgeConfig) -> String {
    let paramset = config.protocol_paramset();
    let actor = Actor::new(config.secret_key, paramset.network);
    let key = actor.xonly_pk;
    let register = |role: &str| {
        format!(
            "{role} x-only public key: {key}\n\
             Give this key and the gRPC URL of this node to the bridge maintainers to register \
             this {}.",
            role.to_lowercase()
        )
    };
    match &config.actor {
        ActorSettings::Signer(_) => register("Signer"),
        ActorSettings::Watchtower(_) => register("Watchtower"),
        ActorSettings::Aggregator(_) => format!(
            "Aggregator x-only public key: {key}\n\
             Every signer, operator and watchtower must set AGGREGATOR_XONLY_PK to this key."
        ),
        ActorSettings::Operator(_) => format!(
            "Operator x-only public key: {key}\n\
             Operator collateral address: {}\n  \
             The collateral is one output of exactly {} BTC to this address.\n\
             Operator payout wallet and reimbursement address: {}\n  \
             Send UTXOs of exactly {} BTC each to this address. The operator pays each \
             withdrawal from one of them, and each reimbursement pays one back.\n\
             Give the x-only public key, the collateral funding outpoint and the gRPC URL of \
             this node to the bridge maintainers to register this operator.",
            actor.address,
            paramset.collateral_funding_amount.to_btc(),
            OperatorPayoutWallet::signer_from_config(config).address,
            paramset.bridge_amount.to_btc(),
        ),
    }
}
