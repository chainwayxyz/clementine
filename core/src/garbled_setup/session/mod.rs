//! One setup session: the message set, its stream transport, the operator/watchtower/relay
//! lifecycles, source-UTXO binding, and per-pair orchestration.

pub(crate) mod messages;
pub(crate) mod operator;
pub(crate) mod orchestration;
pub(crate) mod participant;
pub(crate) mod relay;
pub(crate) mod setup_stream;
pub(crate) mod source_utxo;
pub(crate) mod transport;
pub(crate) mod watchtower;
