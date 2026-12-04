//! Central gRPC authorization and rate-limit policy.
//!
//! Routes are matched exactly, and the caller is the key its TLS certificate binds (see
//! [`crate::rpc::tls`]).

use std::collections::HashSet;
use std::sync::Arc;
use std::task::{Context, Poll};

use bitcoin::XOnlyPublicKey;
use clementine_primitives::SECP;
use futures::future::BoxFuture;
use http::{Request, Response};
use tonic::body::Body;
use tonic::Status;
use tower::{Layer, Service};

use crate::config::BridgeConfig;
use crate::identity::registered_keys::RegisteredKeys;
use crate::rpc::connection_limit::ConnectionInfo;
use crate::rpc::rate_limit::Limiter;
use crate::rpc::tls;

/// Whose key the caller proved it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerIdentity {
    /// This entity's own key (`SECRET_KEY`) or one of its `ALLOWLIST_KEYS`.
    Owner,
    /// The aggregator's key (`AGGREGATOR_XONLY_PK`).
    Aggregator,
    /// Another key, which must be registered in the contracts.
    Other,
}

/// The only routes another entity may call: operators fetch deposit signatures from signer or
/// aggregator peers.
const OTHER_ENTITY_ROUTES: [&str; 2] = [
    "/clementine.ClementineSigner/SendDepositSignatures",
    "/clementine.ClementineAggregator/SendDepositSignatures",
];

/// Whether the gRPC `service` has a route that another entity may call.
fn serves_other_entities(service: &str) -> bool {
    let prefix = format!("/{service}/");
    OTHER_ENTITY_ROUTES
        .iter()
        .any(|route| route.starts_with(&prefix))
}

/// How many connections each key other than our own may hold at once. The aggregator keeps one
/// channel per entity, and operators open one per signature fetch, so the rest covers reconnects.
pub(crate) const MAX_CONNECTIONS_PER_KEY: usize = 4;

/// The least privileged identity a route admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Our own keys only.
    OnlySelf,
    /// Our own key or the aggregator's.
    AggregatorAndSelf,
    /// Any registered key, with other entities subject to their request budget.
    AnyEntityRateLimited,
}

impl Access {
    /// Whether `identity` may call a route with this access policy.
    fn admits(self, identity: CallerIdentity) -> bool {
        match self {
            Access::OnlySelf => identity == CallerIdentity::Owner,
            Access::AggregatorAndSelf => {
                matches!(identity, CallerIdentity::Owner | CallerIdentity::Aggregator)
            }
            Access::AnyEntityRateLimited => true,
        }
    }

    /// The access an exact gRPC path requires, or `None` if no policy was defined for it.
    fn required(path: &str) -> Option<Self> {
        Some(match path {
            _ if OTHER_ENTITY_ROUTES.contains(&path) => Access::AnyEntityRateLimited,

            // Internal operations are owner-only.
            "/clementine.ClementineOperator/InternalWithdraw"
            | "/clementine.ClementineOperator/InternalTransferToBtcWallet"
            | "/clementine.ClementineOperator/InternalCreateSignedTxs"
            | "/clementine.ClementineOperator/InternalEndRound"
            | "/clementine.ClementineWatchtower/InternalCreateSignedTxs"
            | "/clementine.ClementineAggregator/InternalSendTx"
            | "/clementine.ClementineAggregator/InternalGetEmergencyStopTx" => Access::OnlySelf,

            // Protocol routes are driven by the aggregator or local tooling.
            "/clementine.ClementineEntity/GetXonlyPk"
            | "/clementine.ClementineEntity/GetCompatibilityParams"
            | "/clementine.ClementineEntity/GetCurrentStatus"
            | "/clementine.ClementineEntity/GetAddresses"
            | "/clementine.ClementineEntity/Vergen"
            | "/clementine.ClementineOperator/WatchtowerSetup"
            | "/clementine.ClementineOperator/Withdraw"
            | "/clementine.ClementineSigner/SignDeposit"
            | "/clementine.ClementineSigner/SaveDepositSigs"
            | "/clementine.ClementineSigner/FinalizeDeposit"
            | "/clementine.ClementineSigner/OptimisticPayoutSign"
            | "/clementine.ClementineWatchtower/WatchtowerSetup"
            | "/clementine.ClementineAggregator/GetCompatibilityDataFromEntities"
            | "/clementine.ClementineAggregator/Setup"
            | "/clementine.ClementineAggregator/NewDeposit"
            | "/clementine.ClementineAggregator/TrackDeposit"
            | "/clementine.ClementineAggregator/Withdraw"
            | "/clementine.ClementineAggregator/OptimisticPayout"
            | "/clementine.ClementineAggregator/GetEntityStatuses"
            | "/clementine.ClementineAggregator/GetEntityAddresses" => Access::AggregatorAndSelf,

            _ => return None,
        })
    }
}

/// Who may call which route, told apart by the caller's key.
struct Policy {
    /// This entity's own key and its allowlisted keys.
    owners: HashSet<XOnlyPublicKey>,
    aggregator: XOnlyPublicKey,
    registered: RegisteredKeys,
    limiter: Limiter,
    /// Whether the served service has a route that another entity may call.
    serves_other_entities: bool,
}

impl Policy {
    fn identify(&self, caller: XOnlyPublicKey) -> CallerIdentity {
        if self.owners.contains(&caller) {
            CallerIdentity::Owner
        } else if caller == self.aggregator {
            CallerIdentity::Aggregator
        } else {
            CallerIdentity::Other
        }
    }

    /// Admits the caller of `req`, or logs and returns the refusal.
    fn check<B>(&self, req: &Request<B>) -> Result<(), Status> {
        let connection = req.extensions().get::<ConnectionInfo>();
        let remote_addr = connection.and_then(|connection| connection.tls.get_ref().remote_addr());
        let path = req.uri().path();
        let caller = caller_key(connection).inspect_err(|status| {
            tracing::warn!(?remote_addr, path, code = ?status.code(), "Refused gRPC call: {}", status.message());
        })?;
        let identity = self.identify(caller);
        let required = self.authorize(caller, identity, path, connection).inspect_err(|status| {
            // The aggregator and other entities choose how often they call, so only refusals of
            // our own keys are warnings, or the others could flood the logs.
            if identity == CallerIdentity::Owner {
                tracing::warn!(%caller, ?identity, ?remote_addr, path, code = ?status.code(), "Refused gRPC call: {}", status.message());
            } else {
                tracing::debug!(%caller, ?identity, ?remote_addr, path, code = ?status.code(), "Refused gRPC call: {}", status.message());
            }
        })?;
        if required == Access::OnlySelf {
            tracing::info!(%caller, ?identity, ?remote_addr, path, "Admitted internal gRPC call");
        } else {
            tracing::debug!(%caller, ?identity, ?remote_addr, path, "Admitted gRPC call");
        }
        Ok(())
    }

    /// Decides whether to admit `caller`, identified as `identity`, to `path` on `connection`.
    fn authorize(
        &self,
        caller: XOnlyPublicKey,
        identity: CallerIdentity,
        path: &str,
        connection: Option<&ConnectionInfo>,
    ) -> Result<Access, Status> {
        let required = Access::required(path)
            .ok_or_else(|| Status::permission_denied(format!("No access policy for {path}")))?;
        if !required.admits(identity) {
            return Err(Status::permission_denied(format!(
                "Unauthorized call to {path}"
            )));
        }
        if identity != CallerIdentity::Other {
            return Ok(required);
        }

        // A deregistered key can keep its connection open or resume an earlier TLS session.
        if !self.registered.contains(&caller) {
            return Err(Status::permission_denied(format!(
                "{caller} is not registered in the contracts"
            )));
        }
        // A response can stay in memory until its connection closes, so one call per connection
        // bounds what each key holds by its connection limit.
        if !connection.is_some_and(ConnectionInfo::claim_call) {
            return Err(Status::resource_exhausted("one call per connection"));
        }
        if !self.limiter.admit(caller) {
            return Err(Status::resource_exhausted("rate limit exceeded"));
        }
        Ok(required)
    }
}

/// Returns the key the caller's TLS certificate binds.
fn caller_key(connection: Option<&ConnectionInfo>) -> Result<XOnlyPublicKey, Status> {
    let unverified = || Status::unauthenticated("Failed to verify peer certificate");
    let certs = connection
        .and_then(|connection| connection.tls.peer_certs())
        .ok_or_else(unverified)?;
    let certificate = certs.first().ok_or_else(unverified)?;
    tls::peer_xonly_pk(certificate).map_err(|e| Status::unauthenticated(e.to_string()))
}

/// Enforces [`Access`], and limits other entities to their rate and to one call per connection.
#[derive(Clone)]
pub struct AccessLayer {
    policy: Arc<Policy>,
}

impl AccessLayer {
    /// Builds a layer for the gRPC `service` (such as `clementine.ClementineSigner`) that admits
    /// this entity's own and allowlisted keys as its owner, tells the aggregator apart by its key,
    /// and admits other entities only if they are `registered` and `service` serves them.
    pub fn new(config: &BridgeConfig, registered: RegisteredKeys, service: &str) -> Self {
        let own = config.secret_key.x_only_public_key(&SECP).0;
        Self {
            policy: Arc::new(Policy {
                owners: config.allowlist_keys.iter().copied().chain([own]).collect(),
                aggregator: config.aggregator_xonly_pk,
                registered,
                limiter: Limiter::new(config.grpc.ratelimit_other_per_min),
                serves_other_entities: serves_other_entities(service),
            }),
        }
    }

    /// Whether `caller` may connect at all, which servers decide during the TLS handshake.
    /// Another entity connects only where it may call a route.
    pub fn admits_connection(&self, caller: &XOnlyPublicKey) -> bool {
        match self.policy.identify(*caller) {
            CallerIdentity::Owner | CallerIdentity::Aggregator => true,
            CallerIdentity::Other => {
                self.policy.serves_other_entities && self.policy.registered.contains(caller)
            }
        }
    }

    /// How many connections `caller` may hold at once, or `None` for our own keys, which are not
    /// limited.
    pub fn max_connections(&self, caller: &XOnlyPublicKey) -> Option<usize> {
        (self.policy.identify(*caller) != CallerIdentity::Owner).then_some(MAX_CONNECTIONS_PER_KEY)
    }
}

impl<S> Layer<S> for AccessLayer {
    type Service = AccessControl<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AccessControl {
            inner,
            policy: self.policy.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AccessControl<S> {
    inner: S,
    policy: Arc<Policy>,
}

impl<S, B> Service<Request<B>> for AccessControl<S>
where
    S: Service<Request<B>, Response = Response<Body>>,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        match self.policy.check(&req) {
            Ok(()) => Box::pin(self.inner.call(req)),
            Err(status) => Box::pin(std::future::ready(Ok(status.into_http()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Adding an RPC without deciding who may call its exact route must fail here.
    #[test]
    fn every_proto_route_has_an_access_entry() {
        let mut found = 0;
        let mut service = None;
        for line in include_str!("../proto/clementine.proto").lines() {
            if let Some(declaration) = line.trim_start().strip_prefix("service ") {
                service = declaration.split_whitespace().next();
                continue;
            }
            let Some(declaration) = line.trim_start().strip_prefix("rpc ") else {
                continue;
            };
            let method = declaration
                .split('(')
                .next()
                .expect("an rpc declaration names a method")
                .trim();
            let service = service.expect("an rpc declaration belongs to a service");
            let path = format!("/clementine.{service}/{method}");
            assert!(
                Access::required(&path).is_some(),
                "{path} is in clementine.proto but the access table does not list it"
            );
            found += 1;
        }
        assert!(found > 20, "parsed only {found} rpc declarations");
    }

    #[test]
    fn only_deposit_signatures_admit_another_entity() {
        let admits_other = |path: &str| {
            Access::required(path)
                .expect("route is listed")
                .admits(CallerIdentity::Other)
        };
        for path in [
            "/clementine.ClementineSigner/SendDepositSignatures",
            "/clementine.ClementineAggregator/SendDepositSignatures",
        ] {
            assert!(admits_other(path), "{path}");
        }
        for path in [
            "/clementine.ClementineSigner/SignDeposit",
            "/clementine.ClementineAggregator/Setup",
            "/clementine.ClementineEntity/GetCurrentStatus",
            "/clementine.ClementineEntity/GetAddresses",
            "/clementine.ClementineAggregator/GetEntityAddresses",
            "/clementine.ClementineAggregator/InternalSendTx",
        ] {
            assert!(!admits_other(path), "{path} must refuse another entity");
        }
    }

    #[test]
    fn only_signers_and_the_aggregator_serve_another_entity() {
        use crate::proto::{
            clementine_aggregator_server, clementine_entity_server, clementine_operator_server,
            clementine_signer_server, clementine_watchtower_server,
        };
        assert!(serves_other_entities(
            clementine_signer_server::SERVICE_NAME
        ));
        assert!(serves_other_entities(
            clementine_aggregator_server::SERVICE_NAME
        ));
        for service in [
            clementine_operator_server::SERVICE_NAME,
            clementine_watchtower_server::SERVICE_NAME,
            clementine_entity_server::SERVICE_NAME,
        ] {
            assert!(!serves_other_entities(service), "{service}");
        }
    }

    #[test]
    fn internal_methods_refuse_the_aggregator() {
        let internal = Access::required("/clementine.ClementineAggregator/InternalSendTx")
            .expect("route is listed");
        assert!(internal.admits(CallerIdentity::Owner));
        assert!(!internal.admits(CallerIdentity::Aggregator));
    }

    #[test]
    fn access_is_decided_by_exact_route() {
        assert_eq!(
            Access::required("/clementine.ClementineSigner/SendDepositSignatures"),
            Some(Access::AnyEntityRateLimited)
        );
        assert_eq!(
            Access::required("/clementine.UnknownService/SendDepositSignatures"),
            None
        );
        assert_eq!(
            Access::required("/clementine.ClementineSigner/UnknownMethod"),
            None
        );
    }
}
