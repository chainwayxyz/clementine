//! SP1 proving and verification: compressed proofs, which guests verify with recursion, and
//! Groth16 proofs, which the challenge guest and the garbled circuits verify.

use std::{
    collections::HashMap,
    env::VarError,
    future::Future,
    mem::{discriminant, Discriminant},
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use bitcoin::Network;
use borsh::BorshSerialize;
use circuits_lib::{
    common::{
        constants::header_chain_program_key,
        groth16::{verify_sp1_groth16, CircuitGroth16Proof, Groth16VerificationKey},
        hashes::calculate_sha256,
        light_client::{light_client_program_key, LightClientCircuitOutput},
        program_key::ProgramKey,
        receipt::{CompressedProof, Journal, Proof, Receipt},
        recursive_proof::RecursiveProof,
        verification_mode::GuestVerificationMode,
    },
    header_chain::BlockHeaderCircuitOutput,
};
use eyre::{eyre, Context, Result};
use sp1_sdk::{
    env::{EnvProver, EnvProvingKey},
    network::{
        proto::auction::{
            network::prover_network_client::ProverNetworkClient, types::GetProversByUptimeRequest,
        },
        utils::get_default_rpc_url_for_mode,
        Address, Error as NetworkError, NetworkMode, B256,
    },
    Elf, HashableKey, LightProver, NetworkProver, ProveRequest, Prover, ProverClient, ProvingKey,
    SP1Proof, SP1ProofMode, SP1ProofWithPublicValues, SP1ProvingKey, SP1PublicValues, SP1Stdin,
    SP1VerifyingKey,
};
use tokio::sync::OnceCell;
use tonic::transport::{ClientTlsConfig, Endpoint};

use crate::{dev_groth16, guests::unsupported};

/// Default request timeout for SP1 network proving calls (seconds).
pub const DEFAULT_NETWORK_TIMEOUT_SECS: u64 = 1800;

/// Delay before waiting again on an accepted SP1 network proof request after a non-terminal error.
const NETWORK_RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// Maximum grace window past the request deadline to keep waiting until the network marks the
/// request `Fulfilled` or `Expired`.
const MAX_POST_DEADLINE_GRACE: Duration = Duration::from_secs(300);

/// Proving backend, selected by SP1's `SP1_PROVER` environment variable.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Backend {
    /// Executes the guests without proving them, and does not check their recursion proofs.
    Mock,
    Cpu,
    /// Succinct's prover network, with `NETWORK_PRIVATE_KEY`.
    Network {
        timeout: Duration,
    },
}

fn network_timeout_from_env() -> Result<Duration> {
    match std::env::var("SP1_NETWORK_TIMEOUT_SECS") {
        Ok(val) => {
            let secs: u64 = val
                .parse()
                .map_err(|err| eyre!("Invalid SP1_NETWORK_TIMEOUT_SECS={val}: {err}"))?;
            eyre::ensure!(
                secs > 0,
                "SP1_NETWORK_TIMEOUT_SECS must be greater than zero"
            );
            Ok(Duration::from_secs(secs))
        }
        Err(VarError::NotPresent) => Ok(Duration::from_secs(DEFAULT_NETWORK_TIMEOUT_SECS)),
        Err(VarError::NotUnicode(_)) => {
            eyre::bail!("SP1_NETWORK_TIMEOUT_SECS is not valid Unicode")
        }
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Public address and optional PROVE credit balance (in wei, 18 decimals) for the configured SP1
/// prover network account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkAccountInfo {
    pub address: String,
    pub prove_balance_wei: Option<String>,
}

impl Backend {
    /// Reads `SP1_PROVER` (default `network`) and `SP1_NETWORK_TIMEOUT_SECS` (default
    /// [`DEFAULT_NETWORK_TIMEOUT_SECS`]). Mainnet does not allow mock proving.
    pub fn from_env(network: Network) -> Result<Self> {
        let timeout = network_timeout_from_env()?;
        let backend = match std::env::var("SP1_PROVER").as_deref() {
            Ok("mock") => Self::Mock,
            Ok("cpu") => Self::Cpu,
            Ok("network") | Err(VarError::NotPresent) => Self::Network { timeout },
            Ok(other) => eyre::bail!("Unsupported SP1_PROVER={other}; use mock, cpu or network"),
            Err(VarError::NotUnicode(_)) => eyre::bail!("SP1_PROVER is not valid Unicode"),
        };
        eyre::ensure!(
            backend != Self::Mock || network != Network::Bitcoin,
            "SP1_PROVER=mock is not allowed on mainnet"
        );
        Ok(backend)
    }

    /// The key of the Groth16 proofs that this backend produces.
    pub fn groth16_key(self) -> Groth16VerificationKey {
        match self {
            Self::Mock => Groth16VerificationKey::DevForTesting,
            Self::Cpu | Self::Network { .. } => Groth16VerificationKey::Production,
        }
    }

    fn network_timeout(self) -> Option<Duration> {
        match self {
            Self::Network { timeout } => Some(timeout),
            Self::Mock | Self::Cpu => None,
        }
    }

    /// Returns the SP1 prover network signer address and PROVE credit balance when using
    /// `Backend::Network` and `NETWORK_PRIVATE_KEY` is set.
    ///
    /// Returns `Ok(None)` for non-network backends or when `NETWORK_PRIVATE_KEY` is unset.
    pub async fn network_account_info(
        self,
        balance_timeout: std::time::Duration,
    ) -> Result<Option<NetworkAccountInfo>> {
        if !matches!(self, Self::Network { .. }) {
            return Ok(None);
        }
        let Some(private_key) = std::env::var("NETWORK_PRIVATE_KEY")
            .ok()
            .filter(|k| !k.is_empty())
        else {
            return Ok(None);
        };
        let signer = sp1_sdk::network::signer::NetworkSigner::local(&private_key)
            .map_err(|_| eyre!("Invalid NETWORK_PRIVATE_KEY"))?;
        let address = signer.address().to_string();
        let network_mode = sp1_sdk::network::NetworkMode::default();
        let rpc_url = std::env::var("NETWORK_RPC_URL")
            .ok()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| sp1_sdk::network::get_default_rpc_url_for_mode(network_mode));
        let client = sp1_sdk::network::NetworkClient::new(signer, rpc_url, network_mode);
        // Run in an abort-on-drop task so a panic inside sp1-sdk's balance parser (on an untrusted
        // network response) becomes a recoverable error, and timeouts/cancellations do not leave a
        // detached retry task running.
        let task = tokio::spawn(async move { client.get_balance().await });
        let _abort = AbortOnDrop(task.abort_handle());
        let prove_balance_wei = match tokio::time::timeout(balance_timeout, task).await {
            Ok(Ok(Ok(balance))) => Some(balance.to_string()),
            Ok(Ok(Err(err))) => {
                tracing::warn!(error = %err, "Failed to query SP1 prover network PROVE balance");
                None
            }
            Ok(Err(join_err)) => {
                tracing::warn!(error = %join_err, "SP1 prover network PROVE balance task failed");
                None
            }
            Err(_) => {
                tracing::warn!("Timed out querying SP1 prover network PROVE balance");
                None
            }
        };
        Ok(Some(NetworkAccountInfo {
            address,
            prove_balance_wei,
        }))
    }

    async fn client(self) -> &'static EnvProver {
        static MOCK: OnceCell<EnvProver> = OnceCell::const_new();
        static CPU: OnceCell<EnvProver> = OnceCell::const_new();
        static NETWORK: OnceCell<EnvProver> = OnceCell::const_new();
        match self {
            Self::Mock => {
                MOCK.get_or_init(|| async {
                    EnvProver::Mock(ProverClient::builder().mock().build().await)
                })
                .await
            }
            Self::Cpu => {
                CPU.get_or_init(|| async {
                    EnvProver::Cpu(ProverClient::builder().cpu().build().await)
                })
                .await
            }
            Self::Network { .. } => {
                NETWORK
                    .get_or_init(|| async {
                        EnvProver::Network(ProverClient::builder().network().build().await)
                    })
                    .await
            }
        }
    }
}

/// A guest ELF and its program key.
#[derive(Clone, Copy, Debug)]
pub struct Guest {
    pub elf: &'static [u8],
    pub key: ProgramKey,
}

/// A Groth16 proof of a guest run with public values `journal`.
#[derive(Clone, Debug)]
pub struct Groth16Receipt {
    pub journal: Vec<u8>,
    pub compressed_proof: [u8; 128],
}

/// Runs `guest` without proving it or checking its recursion proofs.
async fn execute(guest: &Guest, stdin: SP1Stdin) -> Result<Vec<u8>> {
    let (stderr_tx, stderr_rx) = tokio::sync::watch::channel(String::new());
    // Keep SP1's default gas calculation: without it, SDK 6.10 reports exit code 0 even when
    // the guest panics.
    let (public_values, report) = Backend::Mock
        .client()
        .await
        .execute(Elf::Static(guest.elf), stdin)
        .deferred_proof_verification(false)
        .stderr(stderr_tx)
        .await
        .map_err(|e| eyre!("SP1 execution failed: {e}: {}", stderr_rx.borrow().as_str()))?;
    eyre::ensure!(
        report.exit_code == 0,
        "SP1 guest exited with code {}: {}",
        report.exit_code,
        stderr_rx.borrow().as_str()
    );
    Ok(public_values.to_vec())
}

/// Runs an SP1 SDK call on one runtime for the whole process. The SP1 clients are cached for the
/// process. The CPU and network clients spawn background tasks, the CPU node's local workers and
/// the network client's gRPC connection worker, on the runtime of their first call. Each test has
/// its own runtime, and when the runtime of the first test stops, every later call of these
/// clients fails. The mock and light clients spawn no background tasks, so their calls do not
/// need this. Dropping the returned future aborts the call.
#[cfg(any(test, feature = "test-utils"))]
async fn run_sdk<T: Send + 'static>(
    future: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    static SDK_RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Runtime::new().expect("failed to start the SP1 SDK runtime")
    });
    let task = SDK_RUNTIME.spawn(future);
    let _abort = AbortOnDrop(task.abort_handle());
    task.await?
}

/// Runs an SP1 SDK call on the caller's runtime, which lives as long as the process.
#[cfg(not(any(test, feature = "test-utils")))]
async fn run_sdk<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    future.await
}

/// A real backend's setup of one guest.
struct Host {
    client: &'static EnvProver,
    pk: EnvProvingKey,
    unsettled: UnsettledRequests,
}

/// Proof mode and stdin hash of a network proof request.
type RequestKey = (SP1ProofMode, [u8; 32]);

/// Accepted network proof requests that the network has not yet fulfilled or ended. A later call
/// with the same input resumes such a request once instead of paying for the same proof again,
/// for example after the download of a fulfilled proof failed until the wait gave up. A request
/// that does not settle on its resume either, for example one that the network lost, is dropped,
/// so the next call submits a new one.
#[derive(Default)]
struct UnsettledRequests(Mutex<HashMap<RequestKey, B256>>);

impl UnsettledRequests {
    fn key(stdin: &SP1Stdin, mode: SP1ProofMode) -> Result<RequestKey> {
        Ok((mode, calculate_sha256(&bincode::serialize(stdin)?)))
    }

    /// Removes and returns the request for `key`, which is then no longer tracked.
    fn take(&self, key: &RequestKey) -> Option<B256> {
        self.lock().remove(key)
    }

    fn insert(&self, key: RequestKey, request_id: B256) {
        self.lock().insert(key, request_id);
    }

    /// Removes `request_id`, but not a newer request with the same key.
    fn remove(&self, key: &RequestKey, request_id: B256) {
        let mut requests = self.lock();
        if requests.get(key) == Some(&request_id) {
            requests.remove(key);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<RequestKey, B256>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits on `request_id` with [`wait_for_network_proof`], and keeps it until the network
    /// fulfills or ends it, also when the wait gives up or is dropped.
    async fn wait(
        &self,
        prover: &NetworkProver,
        key: RequestKey,
        request_id: B256,
        timeout: Duration,
    ) -> Result<Result<SP1ProofWithPublicValues, NetworkError>> {
        self.insert(key, request_id);
        let result = wait_for_network_proof(prover, request_id, timeout).await;
        if result.is_ok() {
            self.remove(&key, request_id);
        }
        result
    }
}

impl Host {
    /// Concurrent callers share one setup. Fails if the ELF does not have the guest's key.
    async fn get(guest: &Guest, backend: Backend) -> Result<Arc<Self>> {
        type Cache = Mutex<HashMap<(Discriminant<Backend>, [u8; 32]), Arc<OnceCell<Arc<Host>>>>>;
        static HOSTS: LazyLock<Cache> = LazyLock::new(Default::default);
        let cell = HOSTS
            .lock()
            .map_err(|_| eyre!("SP1 host cache poisoned"))?
            .entry((discriminant(&backend), guest.key.groth16))
            .or_default()
            .clone();
        let guest = *guest;
        let host = cell
            .get_or_try_init(|| {
                run_sdk(async move {
                    let client = backend.client().await;
                    let pk = client
                        .setup(Elf::Static(guest.elf))
                        .await
                        .map_err(|e| eyre!("SP1 setup failed: {e}"))?;
                    let vk = pk.verifying_key();
                    eyre::ensure!(
                        vk.hash_u32() == guest.key.recursion
                            && vk.bytes32_raw() == guest.key.groth16,
                        "Guest ELF does not match its program key"
                    );
                    Ok(Arc::new(Self {
                        client,
                        pk,
                        unsettled: UnsettledRequests::default(),
                    }))
                })
            })
            .await?;
        Ok(host.clone())
    }

    async fn prove(
        self: &Arc<Self>,
        stdin: SP1Stdin,
        mode: SP1ProofMode,
        network_timeout: Option<Duration>,
    ) -> Result<SP1ProofWithPublicValues> {
        if matches!(self.client, EnvProver::Cpu(_)) {
            tracing::warn!(
                ?mode,
                "Proving on the local CPU (SP1_PROVER=cpu). Large proofs, such as header chain proofs from genesis, can run out of memory"
            );
        }
        let host = Arc::clone(self);
        run_sdk(async move {
            match (host.client, &host.pk) {
                (EnvProver::Network(prover), EnvProvingKey::Network { pk, .. }) => {
                    let timeout = network_timeout.filter(|t| !t.is_zero()).ok_or_else(|| {
                        eyre!("SP1 network proof timeout must be greater than zero")
                    })?;
                    prove_on_network(prover, pk, &host.unsettled, stdin, mode, timeout).await
                }
                _ => host
                    .client
                    .prove(&host.pk, stdin)
                    .mode(mode)
                    .await
                    .map_err(|e| eyre!("SP1 proving failed: {e}")),
            }
        })
        .await
    }
}

/// Whether the network ended the request without a proof, so waiting on it longer is useless.
/// `RequestTimedOut` only means that the local clock passed the request deadline: the network can
/// still fulfill the request. RPC and other errors are transient status or download failures.
fn is_terminal(err: &NetworkError) -> bool {
    match err {
        NetworkError::RequestExpired { .. }
        | NetworkError::RequestUnfulfillable { .. }
        | NetworkError::RequestReverted { .. }
        | NetworkError::RequestUnexecutable { .. }
        | NetworkError::RequestAuctionTimedOut { .. }
        | NetworkError::SimulationFailed => true,
        NetworkError::RequestTimedOut { .. }
        | NetworkError::RpcError(_)
        | NetworkError::Other(_) => false,
    }
}

/// Proves on Succinct's prover network.
///
/// A prover that took a request and did not deliver it could win the next auction too, so such a
/// request is submitted once more, open only to the network's high-availability provers, like the
/// fallback in the SDK's own `prove`. A request that no prover bid on is not: those provers could
/// already bid on it.
///
/// An unsettled request of an earlier call with the same input is resumed once instead of
/// submitting a new one.
async fn prove_on_network(
    prover: &NetworkProver,
    pk: &SP1ProvingKey,
    unsettled: &UnsettledRequests,
    stdin: SP1Stdin,
    mode: SP1ProofMode,
    timeout: Duration,
) -> Result<SP1ProofWithPublicValues> {
    let key = UnsettledRequests::key(&stdin, mode)?;
    // Taken, not read, so a request is deliberately resumed only once: one the network lost or
    // cannot deliver must not block this input.
    let result = match unsettled.take(&key) {
        Some(request_id) => {
            tracing::info!(%request_id, ?mode, "Resuming unsettled SP1 network proof request");
            wait_for_network_proof(prover, request_id, timeout).await?
        }
        None => {
            let request_id =
                submit_network_request(prover, pk, stdin.clone(), mode, timeout, None).await?;
            unsettled.wait(prover, key, request_id, timeout).await?
        }
    };
    let err = match result {
        Ok(proof) => return Ok(proof),
        Err(err) => err,
    };
    let provers = match err {
        NetworkError::RequestExpired { .. } | NetworkError::RequestUnfulfillable { .. } => {
            high_availability_provers(prover.network_mode()).await
        }
        _ => None,
    };
    let Some(provers) = provers else {
        eyre::bail!("SP1 network proving failed: {err}");
    };
    tracing::warn!(
        %err,
        provers = provers.len(),
        "Resubmitting the SP1 network proof request to the network's high-availability provers"
    );
    let request_id =
        submit_network_request(prover, pk, stdin, mode, timeout, Some(provers)).await?;
    unsettled
        .wait(prover, key, request_id, timeout)
        .await?
        .map_err(|err| eyre!("SP1 network proving failed: {err}"))
}

/// Submits a proof request with a deadline of `timeout`, open only to `whitelist` if given.
async fn submit_network_request(
    prover: &NetworkProver,
    pk: &SP1ProvingKey,
    stdin: SP1Stdin,
    mode: SP1ProofMode,
    timeout: Duration,
    whitelist: Option<Vec<Address>>,
) -> Result<B256> {
    let high_availability_only = whitelist.is_some();
    let request_id = tokio::time::timeout(
        timeout,
        prover
            .prove(pk, stdin)
            .mode(mode)
            .timeout(timeout)
            .whitelist(whitelist)
            .request(),
    )
    .await
    .map_err(|_| {
        eyre!(
            "SP1 network proof submission timed out after {}s",
            timeout.as_secs()
        )
    })?
    .map_err(|e| eyre!("SP1 network proof request failed: {e}"))?;

    tracing::info!(
        %request_id,
        ?mode,
        timeout_secs = timeout.as_secs(),
        high_availability_only,
        "Submitted SP1 network proof request"
    );
    Ok(request_id)
}

/// Waits on an accepted request until the network delivers its proof or ends it, or its deadline
/// plus a grace window passes. The inner error is the one with which the network ended the
/// request.
///
/// Abandoning an accepted request on a transient status or download error, or when the local
/// clock passes the request deadline before the network settles it, would make the duty retry pay
/// for the same proof twice.
async fn wait_for_network_proof(
    prover: &NetworkProver,
    request_id: B256,
    timeout: Duration,
) -> Result<Result<SP1ProofWithPublicValues, NetworkError>> {
    let submitted_at = Instant::now();
    let grace = timeout.min(MAX_POST_DEADLINE_GRACE);
    let wait_budget = timeout.saturating_add(grace);
    loop {
        let remaining = wait_budget.saturating_sub(submitted_at.elapsed());
        eyre::ensure!(
            !remaining.is_zero(),
            "SP1 network proof request {request_id} did not settle within {}s (timeout {}s + {}s grace)",
            wait_budget.as_secs(),
            timeout.as_secs(),
            grace.as_secs()
        );
        // On mainnet, `wait_proof` cancels the request if no prover bids on it within the SDK's
        // default auction timeout, and then returns `RequestAuctionTimedOut`.
        let err = match tokio::time::timeout(
            remaining,
            prover.wait_proof(request_id, Some(remaining), None),
        )
        .await
        {
            Ok(Ok(proof)) => return Ok(Ok(proof)),
            Ok(Err(err)) => err,
            Err(_) => continue,
        };
        match err.downcast::<NetworkError>() {
            Ok(network_err) if is_terminal(&network_err) => return Ok(Err(network_err)),
            Ok(NetworkError::RequestTimedOut { .. }) => tracing::debug!(
                %request_id,
                "SP1 network proof request passed its deadline; waiting for the network to settle it"
            ),
            other => tracing::warn!(
                %request_id,
                err = %other.map_or_else(|err| format!("{err:#}"), |err| err.to_string()),
                "Failed to wait for SP1 network proof request; retrying the same request"
            ),
        }
        tokio::time::sleep(NETWORK_RETRY_INTERVAL).await;
    }
}

/// The network's high-availability provers, or `None` if it lists none or cannot be asked. The
/// SDK does not expose this RPC, so it is called on the RPC address that the SDK uses.
async fn high_availability_provers(mode: NetworkMode) -> Option<Vec<Address>> {
    let provers = async {
        let url =
            std::env::var("NETWORK_RPC_URL").unwrap_or_else(|_| get_default_rpc_url_for_mode(mode));
        let mut endpoint = Endpoint::from_shared(url.clone())?
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(15));
        if url.starts_with("https://") {
            endpoint = endpoint.tls_config(ClientTlsConfig::new().with_enabled_roots())?;
        }
        let response = ProverNetworkClient::new(endpoint.connect_lazy())
            .get_provers_by_uptime(GetProversByUptimeRequest {
                high_availability_only: true,
            })
            .await?;
        eyre::Ok(response.into_inner().provers)
    }
    .await;
    let provers: Vec<Address> = match provers {
        Ok(provers) => provers
            .iter()
            .filter_map(|prover| Address::try_from(prover.as_slice()).ok())
            .collect(),
        Err(err) => {
            tracing::warn!(%err, "Could not get the SP1 network's high-availability provers");
            return None;
        }
    };
    if provers.is_empty() {
        tracing::warn!("The SP1 network lists no high-availability provers");
        return None;
    }
    Some(provers)
}

/// The guest's stdin: the Borsh-encoded `input`, and the proofs of `assumptions`, which the
/// guest verifies with recursion in this order. Mock execution does not check them, so mock
/// receipts need no proof, but they cannot be proven for real.
fn stdin(
    input: &impl BorshSerialize,
    assumptions: &[&Receipt],
    backend: Backend,
) -> Result<SP1Stdin> {
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(borsh::to_vec(input)?);
    for receipt in assumptions {
        match &receipt.inner {
            Proof::Compressed(proof) => {
                let vk: SP1VerifyingKey = bincode::deserialize(&proof.vkey)?;
                let SP1Proof::Compressed(proof) = bincode::deserialize(&proof.proof)? else {
                    eyre::bail!("Expected a compressed SP1 proof");
                };
                stdin.write_proof(*proof, vk.vk);
            }
            Proof::Mock { .. } => eyre::ensure!(
                backend == Backend::Mock,
                "Real SP1 proving needs compressed proofs, not mock receipts"
            ),
        }
    }
    Ok(stdin)
}

/// Proves `guest` on `input` as a compressed proof, which other guests verify with recursion.
pub async fn prove_compressed(
    guest: &Guest,
    input: &impl BorshSerialize,
    assumptions: &[&Receipt],
    backend: Backend,
) -> Result<Receipt> {
    let stdin = stdin(input, assumptions, backend)?;
    if backend == Backend::Mock {
        return Ok(Receipt::mock(
            guest.key.recursion,
            execute(guest, stdin).await?,
        ));
    }
    let host = Host::get(guest, backend).await?;
    let proof = host
        .prove(stdin, SP1ProofMode::Compressed, backend.network_timeout())
        .await?;
    let vk = host.pk.verifying_key();
    let compressed = CompressedProof {
        native_vkey: vk.hash_u32(),
        proof: bincode::serialize(&proof.proof)?,
        vkey: bincode::serialize(vk)?,
    };
    let journal = proof.public_values.to_vec();
    // Never trust the prover's output: the network prover is untrusted.
    verify_compressed(&compressed, &journal, guest.key).await?;
    Ok(Receipt {
        inner: Proof::Compressed(compressed),
        journal: Journal { bytes: journal },
    })
}

/// Proves `guest` on `input` as a Groth16 proof. In mock mode, the proof is a development
/// Groth16 proof, which does not prove execution.
pub async fn prove_groth16(
    guest: &Guest,
    input: &impl BorshSerialize,
    assumptions: &[&Receipt],
    backend: Backend,
) -> Result<Groth16Receipt> {
    let stdin = stdin(input, assumptions, backend)?;
    let (journal, proof) = if backend == Backend::Mock {
        let journal = execute(guest, stdin).await?;
        let proof = dev_groth16::prove(&guest.key.groth16, &journal)?;
        (journal, proof)
    } else {
        let host = Host::get(guest, backend).await?;
        let proof = host
            .prove(stdin, SP1ProofMode::Groth16, backend.network_timeout())
            .await?;
        let SP1Proof::Groth16(groth16) = &proof.proof else {
            eyre::bail!("Expected an SP1 Groth16 proof");
        };
        // The exit code, recursion key root and nonce precede the proof points. The points are
        // checked against the expected values of these below.
        let encoded = hex::decode(&groth16.encoded_proof)?;
        let points = encoded
            .get(96..)
            .and_then(|points| points.try_into().ok())
            .ok_or_else(|| eyre!("Invalid SP1 Groth16 proof length"))?;
        let points = CircuitGroth16Proof::from_seal(points)
            .map_err(|e| eyre!("Invalid SP1 Groth16 proof points: {e}"))?;
        (proof.public_values.to_vec(), points)
    };
    let compressed_proof = proof
        .to_compressed()
        .map_err(|e| eyre!("Failed to compress Groth16 proof: {e}"))?;
    let key = backend.groth16_key();
    // The verifier of the operator kickoff challenge guest, not the SDK's.
    eyre::ensure!(
        verify_sp1_groth16(&compressed_proof, &guest.key.groth16, &journal, key),
        "Groth16 proof of the guest does not verify"
    );
    Ok(Groth16Receipt {
        journal,
        compressed_proof,
    })
}

/// Verifies that `receipt` proves a successful run of `program`. Mock receipts have no proof
/// and are accepted only off mainnet.
pub async fn verify_receipt(
    receipt: &Receipt,
    program: ProgramKey,
    network: Network,
) -> Result<()> {
    match &receipt.inner {
        Proof::Mock { program: executed } => {
            eyre::ensure!(
                network != Network::Bitcoin,
                "Mock receipts are not allowed on mainnet"
            );
            eyre::ensure!(
                *executed == program.recursion,
                "Mock receipt is of another program"
            );
            Ok(())
        }
        Proof::Compressed(proof) => verify_compressed(proof, &receipt.journal.bytes, program).await,
    }
}

/// Verifies that `proof` proves a successful run of `program` with public values `journal`.
async fn verify_compressed(
    proof: &CompressedProof,
    journal: &[u8],
    program: ProgramKey,
) -> Result<()> {
    static LIGHT: OnceCell<LightProver> = OnceCell::const_new();
    let vk: SP1VerifyingKey = bincode::deserialize(&proof.vkey)?;
    eyre::ensure!(
        proof.native_vkey == program.recursion && vk.hash_u32() == program.recursion,
        "Compressed proof is of another program"
    );
    let sp1_proof: SP1Proof = bincode::deserialize(&proof.proof)?;
    eyre::ensure!(
        matches!(sp1_proof, SP1Proof::Compressed(_)),
        "Expected a compressed SP1 proof"
    );
    // SP1's mock prover accepts every proof, so verify with a light prover.
    let prover = LIGHT
        .get_or_init(|| async { ProverClient::builder().light().build().await })
        .await;
    let proof = SP1ProofWithPublicValues::new(
        sp1_proof,
        SP1PublicValues::from(journal),
        prover.version().to_string(),
    );
    // The SDK verifies synchronously, so keep the STARK verification off the async workers.
    tokio::task::spawn_blocking(move || prover.verify(&proof, &vk, None))
        .await
        .map_err(|e| eyre!("Compressed SP1 verification task failed: {e}"))?
        .map_err(|e| eyre!("Compressed SP1 verification failed: {e}"))
}

/// A receipt verified as a proof of its program, with its decoded output.
#[derive(Clone, Debug)]
pub struct Verified<T> {
    receipt: Receipt,
    pub output: T,
}

impl<T> Verified<T> {
    /// How the guest reads the proof. The guest skips mock receipts, which have no proof.
    pub fn guest_proof(&self) -> RecursiveProof {
        let verification_mode = if self.receipt.is_mock() {
            GuestVerificationMode::SkipForTesting
        } else {
            GuestVerificationMode::Verify
        };
        RecursiveProof {
            journal: self.receipt.journal.bytes.clone(),
            verification_mode,
        }
    }

    /// The receipt whose proof the guest verifies with recursion, or `None` for a mock receipt.
    pub fn assumption(&self) -> Option<&Receipt> {
        (!self.receipt.is_mock()).then_some(&self.receipt)
    }

    pub fn into_receipt(self) -> Receipt {
        self.receipt
    }
}

/// Verifies `receipt` as a header chain proof of `network` and decodes its output.
pub async fn verify_header_chain(
    receipt: Receipt,
    network: Network,
) -> Result<Verified<BlockHeaderCircuitOutput>> {
    let program = header_chain_program_key(network).ok_or_else(|| unsupported(network))?;
    verify_receipt(&receipt, program, network).await?;
    let output: BlockHeaderCircuitOutput = borsh::from_slice(&receipt.journal.bytes)
        .wrap_err("failed to deserialize header chain output")?;
    eyre::ensure!(
        output.method_id == program.recursion,
        "header chain output has another method ID"
    );
    Ok(Verified { receipt, output })
}

/// Verifies `receipt` as a light client proof of `network` and decodes its output.
pub async fn verify_light_client(
    receipt: Receipt,
    network: Network,
) -> Result<Verified<LightClientCircuitOutput>> {
    let program = light_client_program_key(network).ok_or_else(|| unsupported(network))?;
    verify_receipt(&receipt, program, network).await?;
    let output: LightClientCircuitOutput = borsh::from_slice(&receipt.journal.bytes)
        .wrap_err("failed to deserialize light client output")?;
    eyre::ensure!(
        output.light_client_proof_method_id == program.recursion,
        "light client output has another method ID"
    );
    Ok(Verified { receipt, output })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_tasks_outlive_the_runtime_of_their_first_call() {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let first = tokio::runtime::Runtime::new().unwrap();
        let task = first
            .block_on(run_sdk(async {
                Ok(tokio::spawn(async move { released.await.is_ok() }))
            }))
            .unwrap();
        drop(first);
        let _ = release.send(());
        let second = tokio::runtime::Runtime::new().unwrap();
        assert!(second
            .block_on(task)
            .expect("the task stopped with the first runtime"));
    }

    #[test]
    fn backend_from_env_parses_and_validates_proof_timeout() {
        let prev_prover = std::env::var_os("SP1_PROVER");
        let prev_timeout = std::env::var_os("SP1_NETWORK_TIMEOUT_SECS");
        let restore = || {
            match &prev_prover {
                Some(v) => std::env::set_var("SP1_PROVER", v),
                None => std::env::remove_var("SP1_PROVER"),
            }
            match &prev_timeout {
                Some(v) => std::env::set_var("SP1_NETWORK_TIMEOUT_SECS", v),
                None => std::env::remove_var("SP1_NETWORK_TIMEOUT_SECS"),
            }
        };

        std::env::set_var("SP1_PROVER", "network");
        std::env::remove_var("SP1_NETWORK_TIMEOUT_SECS");
        let default_res = Backend::from_env(Network::Regtest);

        std::env::set_var("SP1_NETWORK_TIMEOUT_SECS", "1200");
        let custom_res = Backend::from_env(Network::Regtest);

        std::env::set_var("SP1_NETWORK_TIMEOUT_SECS", "0");
        let zero_res = Backend::from_env(Network::Regtest);

        std::env::set_var("SP1_PROVER", "mock");
        std::env::set_var("SP1_NETWORK_TIMEOUT_SECS", "not-a-number");
        let bad_mock_res = Backend::from_env(Network::Regtest);

        restore();

        assert_eq!(
            default_res.unwrap(),
            Backend::Network {
                timeout: Duration::from_secs(DEFAULT_NETWORK_TIMEOUT_SECS),
            }
        );
        assert_eq!(
            custom_res.unwrap(),
            Backend::Network {
                timeout: Duration::from_secs(1200),
            }
        );
        assert!(zero_res.is_err());
        assert!(bad_mock_res.is_err());
    }

    #[test]
    fn network_requests_past_the_local_deadline_are_not_terminal() {
        let id = || vec![1u8; 32];
        for err in [
            NetworkError::RequestExpired { request_id: id() },
            NetworkError::RequestUnfulfillable { request_id: id() },
            NetworkError::RequestReverted { request_id: id() },
            NetworkError::RequestUnexecutable { request_id: id() },
            NetworkError::RequestAuctionTimedOut { request_id: id() },
            NetworkError::SimulationFailed,
        ] {
            assert!(is_terminal(&err), "{err}");
        }
        assert!(!is_terminal(&NetworkError::RequestTimedOut {
            request_id: id()
        }));
    }

    #[test]
    fn unsettled_requests_are_resumed_only_for_the_same_input() {
        let stdin = |input: &[u8]| {
            let mut stdin = SP1Stdin::new();
            stdin.write_vec(input.to_vec());
            stdin
        };
        let key = UnsettledRequests::key(&stdin(b"a"), SP1ProofMode::Compressed).unwrap();
        assert_eq!(
            key,
            UnsettledRequests::key(&stdin(b"a"), SP1ProofMode::Compressed).unwrap()
        );
        assert_ne!(
            key,
            UnsettledRequests::key(&stdin(b"b"), SP1ProofMode::Compressed).unwrap()
        );
        assert_ne!(
            key,
            UnsettledRequests::key(&stdin(b"a"), SP1ProofMode::Groth16).unwrap()
        );

        let requests = UnsettledRequests::default();
        let (older, newer) = (B256::repeat_byte(1), B256::repeat_byte(2));
        requests.insert(key, older);
        requests.insert(key, newer);
        requests.remove(&key, older);
        assert_eq!(requests.take(&key), Some(newer));
        assert_eq!(requests.take(&key), None);
    }

    #[tokio::test]
    async fn non_network_backends_report_no_sp1_network_account() {
        let timeout = std::time::Duration::from_secs(1);
        assert_eq!(
            Backend::Mock.network_account_info(timeout).await.unwrap(),
            None
        );
        assert_eq!(
            Backend::Cpu.network_account_info(timeout).await.unwrap(),
            None
        );
    }
}
