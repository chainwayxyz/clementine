//! The common gRPC service that every actor serves next to its role service.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use bitcoin::Amount;
use clementine_errors::{BridgeError, ResultExt as _};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::SECP;
use eyre::Context;
use tonic::{async_trait, Request, Response, Status};

use crate::actor::Actor;
use crate::config::{ActorSettings, BridgeConfig};
use crate::node::compatibility::CompatibilityParams;
use crate::node::metrics::get_wallet_balance;
use crate::operator::OperatorPayoutWallet;
use crate::proto::clementine_entity_server::ClementineEntity;
use crate::proto::{
    CompatibilityParamsRpc, Empty, EntityAddresses, EntityStatus, VergenResponse, XOnlyPublicKeyRpc,
};
use crate::tx_sender::TxSenderClient;
use crate::utils::{get_vergen_response, timed_request_base};

/// Bitcoin Core wallet label used for the node's stable funding address.
const FUNDING_WALLET_ADDRESS_LABEL: &str = "clementine-funding";

/// Timeout for each remote sub-request inside [`entity_addresses`].
const ADDRESSES_SUB_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs one remote lookup for [`entity_addresses`] under [`ADDRESSES_SUB_REQUEST_TIMEOUT`],
/// logging a warning and returning `None` on failure or timeout so other fields are preserved.
async fn best_effort_lookup<T>(
    name: &str,
    fut: impl Future<Output = Result<T, BridgeError>>,
) -> Option<T> {
    match timed_request_base(ADDRESSES_SUB_REQUEST_TIMEOUT, name, fut).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "Entity addresses lookup '{name}' failed");
            None
        }
        Err(_) => {
            tracing::warn!("Entity addresses lookup '{name}' timed out");
            None
        }
    }
}

/// Collects the public addresses and balances relevant to this node's configured actor role.
///
/// Queries the Bitcoin Core wallet via `rpc`, tracked fee-payer balance via `tx_sender`, and SP1
/// network account info on a best-effort basis so a failing or timed-out remote lookup leaves only
/// its own field `None` instead of hiding locally derived addresses. Signers never touch `rpc`.
async fn entity_addresses(
    config: &BridgeConfig,
    rpc: &ExtendedBitcoinRpc,
    tx_sender: Option<&TxSenderClient>,
) -> Result<EntityAddresses, BridgeError> {
    let network = config.protocol_paramset().network;
    let actor = Actor::new(config.secret_key, network);
    let xonly_pk = actor.xonly_pk.to_string();

    let (collateral_address, payout_wallet_address, fee_collector_address) = match &config.actor {
        ActorSettings::Signer(_) => {
            return Ok(EntityAddresses {
                xonly_pk,
                ..Default::default()
            });
        }
        ActorSettings::Operator(operator_config) => {
            let fee_collector = operator_config
                .operator_fee_collector_address
                .clone()
                .require_network(network)
                .wrap_err("Operator fee collector address has the wrong Bitcoin network")?
                .to_string();
            let payout_wallet = OperatorPayoutWallet::signer_from_config(config)
                .address
                .to_string();
            (
                Some(actor.address.to_string()),
                Some(payout_wallet),
                Some(fee_collector),
            )
        }
        ActorSettings::Watchtower(_) | ActorSettings::Aggregator(_) => (None, None, None),
    };

    let query_sp1 = matches!(
        config.actor,
        ActorSettings::Operator(_) | ActorSettings::Watchtower(_)
    );
    let (wallet_address, wallet_balance, fee_payer_balance, sp1_account) = tokio::join!(
        best_effort_lookup("bitcoin_wallet_address", async {
            rpc.get_or_create_labeled_wallet_address(FUNDING_WALLET_ADDRESS_LABEL, network)
                .await
                .map_err(BridgeError::from)
        }),
        best_effort_lookup("bitcoin_wallet_balance", get_wallet_balance(rpc)),
        async {
            match tx_sender {
                Some(tx_sender) => {
                    best_effort_lookup(
                        "tx_sender_fee_payer_balance",
                        tx_sender.tracked_fee_payer_balance(rpc),
                    )
                    .await
                }
                None => None,
            }
        },
        async {
            if !query_sp1 {
                return None;
            }
            match config
                .sp1_backend
                .network_account_info(ADDRESSES_SUB_REQUEST_TIMEOUT)
                .await
            {
                Ok(info) => info,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "Entity addresses lookup 'sp1_network_account' failed"
                    );
                    None
                }
            }
        },
    );

    let (sp1_network_address, sp1_network_prove_balance_wei) = match sp1_account {
        Some(info) => (Some(info.address), info.prove_balance_wei),
        None => (None, None),
    };

    Ok(EntityAddresses {
        xonly_pk,
        collateral_address,
        payout_wallet_address,
        fee_collector_address,
        bitcoin_wallet_address: wallet_address.map(|addr| addr.to_string()),
        tx_sender_fee_payer_address: Some(config.tx_sender_address().to_string()),
        citrea_address: config
            .citrea_secret_key()
            .map(|key| key.address().to_string()),
        bitcoin_wallet_balance_sats: wallet_balance.map(|amount| amount.to_sat()),
        tx_sender_fee_payer_balance_sats: fee_payer_balance.map(|amount| amount.to_sat()),
        sp1_network_address,
        sp1_network_prove_balance_wei,
    })
}

/// What [`EntityService`] and the metric publisher need from an actor.
#[async_trait]
pub(crate) trait EntityNode: Send + Sync + 'static {
    fn config(&self) -> &BridgeConfig;

    fn bitcoin_rpc(&self) -> &ExtendedBitcoinRpc;

    /// TxSender client for roles that run TxSender (operator, watchtower, aggregator); `None`
    /// for signers.
    fn tx_sender(&self) -> Option<&TxSenderClient>;

    /// A part that fails or times out leaves only its own fields `None`.
    async fn current_status(&self) -> EntityStatus;

    /// Returns the public addresses and balances relevant to this node's role.
    async fn addresses(&self) -> Result<EntityAddresses, BridgeError> {
        entity_addresses(self.config(), self.bitcoin_rpc(), self.tx_sender()).await
    }
}

/// Serves [`ClementineEntity`] for an actor.
pub(crate) struct EntityService<N>(pub(crate) N);

#[async_trait]
impl<N: EntityNode> ClementineEntity for EntityService<N> {
    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_xonly_pk(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<XOnlyPublicKeyRpc>, Status> {
        let xonly_pk = self.0.config().secret_key.x_only_public_key(&SECP).0;
        Ok(Response::new(xonly_pk.into()))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_compatibility_params(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<CompatibilityParamsRpc>, Status> {
        let params = CompatibilityParams::from_config(self.0.config());
        Ok(Response::new(params.try_into().map_to_status()?))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_current_status(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<EntityStatus>, Status> {
        Ok(Response::new(self.0.current_status().await))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn get_addresses(
        &self,
        _request: Request<Empty>,
    ) -> Result<Response<EntityAddresses>, Status> {
        Ok(Response::new(self.0.addresses().await?))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn vergen(&self, _request: Request<Empty>) -> Result<Response<VergenResponse>, Status> {
        Ok(Response::new(get_vergen_response()))
    }
}

fn format_wei_as_tokens(wei: &str) -> Option<String> {
    if wei.is_empty() || !wei.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value = alloy::primitives::U256::from_str_radix(wei, 10).ok()?;
    let formatted = alloy::primitives::utils::format_ether(value);
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    Some(trimmed.to_string())
}

impl fmt::Display for EntityAddresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x-only public key: {}", self.xonly_pk)?;
        if let Some(addr) = &self.collateral_address {
            write!(f, "\nCollateral address: {addr}")?;
        }
        if let Some(addr) = &self.payout_wallet_address {
            write!(f, "\nPayout wallet address: {addr}")?;
        }
        if let Some(addr) = &self.fee_collector_address {
            write!(f, "\nFee collector address: {addr}")?;
        }
        if let Some(addr) = &self.bitcoin_wallet_address {
            write!(f, "\nBitcoin wallet address: {addr}")?;
        }
        if let Some(sats) = self.bitcoin_wallet_balance_sats {
            write!(f, "\nBitcoin wallet balance: {}", Amount::from_sat(sats))?;
        }
        if let Some(addr) = &self.tx_sender_fee_payer_address {
            write!(f, "\nTxSender fee-payer address (do not fund): {addr}")?;
        }
        if let Some(sats) = self.tx_sender_fee_payer_balance_sats {
            write!(
                f,
                "\nTxSender fee-payer tracked balance: {}",
                Amount::from_sat(sats)
            )?;
        }
        if let (Some(wallet_sats), Some(fee_payer_sats)) = (
            self.bitcoin_wallet_balance_sats,
            self.tx_sender_fee_payer_balance_sats,
        ) {
            if fee_payer_sats > 0 {
                if let Some(total_sats) = wallet_sats.checked_add(fee_payer_sats) {
                    write!(
                        f,
                        "\nTotal Bitcoin balance (wallet + tracked fee-payer): {}",
                        Amount::from_sat(total_sats)
                    )?;
                }
            }
        }
        if let Some(addr) = &self.citrea_address {
            write!(f, "\nCitrea address: {addr}")?;
        }
        if let Some(addr) = &self.sp1_network_address {
            write!(f, "\nSP1 network address: {addr}")?;
            match &self.sp1_network_prove_balance_wei {
                Some(wei) => match format_wei_as_tokens(wei) {
                    Some(tokens) => write!(f, "\nSP1 network PROVE balance: {tokens} PROVE")?,
                    None => write!(f, "\nSP1 network PROVE balance: <invalid wei: {wei}>")?,
                },
                None => write!(f, "\nSP1 network PROVE balance: unavailable")?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::format_wei_as_tokens;

    #[test]
    fn format_wei_as_tokens_handles_valid_and_untrusted_inputs() {
        assert_eq!(format_wei_as_tokens("0").as_deref(), Some("0"));
        assert_eq!(
            format_wei_as_tokens("500000000000000000").as_deref(),
            Some("0.5")
        );
        assert_eq!(
            format_wei_as_tokens("1000000000000000000").as_deref(),
            Some("1")
        );
        assert_eq!(
            format_wei_as_tokens("12345000000000000000").as_deref(),
            Some("12.345")
        );
        assert_eq!(format_wei_as_tokens(""), None);
        assert_eq!(format_wei_as_tokens("0x10"), None);
        assert_eq!(format_wei_as_tokens("aa€€€€€€€"), None);
    }
}
