//! Shared Bitcoin regtest process fixture.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bitcoincore_rpc::RpcApi;
use clementine_config::FinalityDepth;
use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;

use crate::{ExtendedBitcoinRpc, RetryConfig};

/// Ports used only when `BITCOIN_RPC_DEBUG` is set (Bitcoin Core's default regtest ports).
const DEBUG_RPC_PORT: u16 = 18443;
const DEBUG_P2P_PORT: u16 = 18444;
const START_ATTEMPTS: usize = 5;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for an isolated Bitcoin regtest node.
pub struct RegtestNodeConfig {
    /// RPC username. Isolated nodes replace this with per-attempt credentials.
    pub rpc_user: SecretString,
    /// RPC password. Isolated nodes replace this with per-attempt credentials.
    pub rpc_password: SecretString,
    /// Finality depth of the clients connected to the node, see [`ExtendedBitcoinRpc::connect`].
    pub finality_depth: FinalityDepth,
    /// Whether the node should expose a P2P listener.
    pub enable_p2p: bool,
    /// Number of initial blocks to mine after creating the admin wallet.
    pub initial_blocks: Option<u64>,
    /// Additional `bitcoind` command-line arguments.
    pub extra_args: Vec<String>,
    /// Always spawn a new process, even when `BITCOIN_RPC_DEBUG` is set.
    pub force_fresh: bool,
}

impl RegtestNodeConfig {
    /// Creates a fixture configuration with no P2P listener or initial mining.
    pub fn new(
        rpc_user: SecretString,
        rpc_password: SecretString,
        finality_depth: FinalityDepth,
    ) -> Self {
        Self {
            rpc_user,
            rpc_password,
            finality_depth,
            enable_p2p: false,
            initial_blocks: None,
            extra_args: Vec::new(),
            force_fresh: false,
        }
    }
}

/// Running Bitcoin regtest node that terminates its child process when dropped.
pub struct RegtestNode {
    child: Option<Child>,
    rpc: ExtendedBitcoinRpc,
    node_rpc_url: String,
    wallet_rpc_url: String,
    rpc_user: SecretString,
    rpc_password: SecretString,
    p2p_port: Option<u16>,
    log_file: Option<PathBuf>,
    hold_on_drop: bool,
    _data_dir: Option<TempDir>,
}

impl RegtestNode {
    /// Returns the wallet-scoped RPC client.
    pub fn rpc(&self) -> &ExtendedBitcoinRpc {
        &self.rpc
    }

    /// Returns the P2P listen port when `enable_p2p` was set.
    pub fn p2p_port(&self) -> Option<u16> {
        self.p2p_port
    }

    /// Returns the node RPC URL.
    pub fn node_rpc_url(&self) -> &str {
        &self.node_rpc_url
    }

    /// Returns the admin wallet RPC URL.
    pub fn wallet_rpc_url(&self) -> &str {
        &self.wallet_rpc_url
    }

    /// Returns the RPC username selected for this node.
    pub fn rpc_user(&self) -> &SecretString {
        &self.rpc_user
    }

    /// Returns the RPC password selected for this node.
    pub fn rpc_password(&self) -> &SecretString {
        &self.rpc_password
    }
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        if self._data_dir.is_none() {
            if let Some(log_file) = &self.log_file {
                tracing::info!(
                    log_file = %log_file.display(),
                    "Test Bitcoin regtest logs are available"
                );
            }
        }

        if self.hold_on_drop {
            tracing::warn!(
                log_file = ?self.log_file,
                "Suspending the test to allow inspection of bitcoind. Ctrl-C to exit"
            );
            std::thread::sleep(Duration::from_secs(u64::MAX));
        }

        if let Some(mut child) = self.child.take() {
            if let Err(error) = child.kill() {
                tracing::warn!(?error, "Failed to terminate test bitcoind");
            }
            if let Err(error) = child.wait() {
                tracing::warn!(?error, "Failed to reap test bitcoind");
            }
        }
    }
}

/// Starts an isolated regtest node.
///
/// When `BITCOIN_RPC_DEBUG` is non-empty, this connects to an existing node on
/// the debug RPC/P2P ports (18443/18444) or starts one there and keeps it
/// running on drop for inspection.
pub async fn start_regtest_node(config: RegtestNodeConfig) -> Result<RegtestNode, String> {
    let debug = !config.force_fresh
        && std::env::var("BITCOIN_RPC_DEBUG").is_ok_and(|value| !value.is_empty());
    let max_attempts = if debug { 1 } else { START_ATTEMPTS };
    let mut last_error = String::new();

    for attempt in 1..=max_attempts {
        match start_regtest_node_attempt(&config, debug).await {
            Ok(node) => return Ok(node),
            Err(error) => {
                last_error = error;
                if attempt < max_attempts {
                    tracing::warn!(
                        attempt,
                        max_attempts,
                        error = %last_error,
                        "Failed to create Bitcoin regtest RPC; retrying with fresh ports"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    Err(format!(
        "Failed to create Bitcoin regtest RPC after {max_attempts} attempts: {last_error}"
    ))
}

async fn start_regtest_node_attempt(
    config: &RegtestNodeConfig,
    debug: bool,
) -> Result<RegtestNode, String> {
    let rpc_port = if debug {
        DEBUG_RPC_PORT
    } else {
        available_port()?
    };
    let node_rpc_url = format!("http://127.0.0.1:{rpc_port}");
    let wallet_rpc_url = format!("{node_rpc_url}/wallet/admin");

    if debug && TcpListener::bind(("127.0.0.1", rpc_port)).is_err() {
        let rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: wallet_rpc_url.clone(),
                user: config.rpc_user.clone(),
                password: config.rpc_password.clone(),
            },
            config.finality_depth,
            None,
        )
        .await
        .map_err(|error| format!("Failed to connect to existing debug bitcoind: {error:?}"))?;
        return Ok(RegtestNode {
            child: None,
            rpc,
            node_rpc_url,
            wallet_rpc_url,
            rpc_user: config.rpc_user.clone(),
            rpc_password: config.rpc_password.clone(),
            p2p_port: config.enable_p2p.then_some(DEBUG_P2P_PORT),
            log_file: None,
            hold_on_drop: false,
            _data_dir: None,
        });
    }

    let data_dir = TempDir::new()
        .map_err(|error| format!("Failed to create temporary bitcoind directory: {error}"))?;
    let (rpc_user, rpc_password) = if debug {
        (config.rpc_user.clone(), config.rpc_password.clone())
    } else {
        unique_credentials(&data_dir)
    };
    let p2p_port = if config.enable_p2p {
        Some(if debug {
            DEBUG_P2P_PORT
        } else {
            distinct_available_port(rpc_port)?
        })
    } else {
        None
    };

    let mut args = vec![
        "-regtest".to_string(),
        format!("-datadir={}", data_dir.path().display()),
        format!("-listen={}", u8::from(config.enable_p2p)),
        format!("-rpcport={rpc_port}"),
        format!("-rpcuser={}", rpc_user.expose_secret()),
        format!("-rpcpassword={}", rpc_password.expose_secret()),
        "-wallet=admin".to_string(),
        // The datadir is temporary, so the wallet need not wait for disk syncs.
        "-unsafesqlitesync=1".to_string(),
        "-txindex=1".to_string(),
        "-txospenderindex=1".to_string(),
        "-fallbackfee=0.00001".to_string(),
        "-rpcallowip=0.0.0.0/0".to_string(),
        // Core 32 serves 16 RPC clients by default. The test actors keep more connections open,
        // and the extra clients wait until Core drops an idle one after 30 s.
        "-rpcmaxconnections=512".to_string(),
        "-maxtxfee=5".to_string(),
    ];
    if let Some(p2p_port) = p2p_port {
        args.push(format!("-port={p2p_port}"));
    }
    args.extend(config.extra_args.iter().cloned());

    let log_file = data_dir.path().join("debug.log");
    let stderr_file = data_dir.path().join("stderr.log");
    let stderr = std::fs::File::create(&stderr_file)
        .map_err(|error| format!("Failed to create bitcoind stderr log: {error}"))?;
    let process = Command::new("bitcoind")
        .args(&args)
        .arg(format!("-debuglogfile={}", log_file.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .map_err(|error| format!("Failed to start bitcoind: {error}"))?;

    // Declared after data_dir so failures terminate bitcoind before removing its directory.
    let mut child_guard = ChildGuard(Some(process));
    if debug {
        tracing::warn!(log_file = %log_file.display(), "Bitcoind logs are available");
    }

    let node_rpc = wait_for_rpc(
        &mut child_guard,
        &node_rpc_url,
        &rpc_user,
        &rpc_password,
        config.finality_depth,
        &stderr_file,
    )
    .await?;
    let network_info = node_rpc
        .get_network_info()
        .await
        .map_err(|error| format!("Failed to get network info: {error:?}"))?;
    tracing::info!("Using bitcoind version: {}", network_info.version);

    node_rpc
        .create_wallet("admin", None, None, None, None)
        .await
        .map_err(|error| format!("Failed to create wallet: {error:?}"))?;
    let wallet_rpc = ExtendedBitcoinRpc::connect(
        &clementine_config::BitcoinRpcConfig {
            url: wallet_rpc_url.clone(),
            user: rpc_user.clone(),
            password: rpc_password.clone(),
        },
        config.finality_depth,
        None,
    )
    .await
    .map_err(|error| format!("Failed to connect to admin wallet RPC: {error:?}"))?;

    if let Some(initial_blocks) = config.initial_blocks.filter(|blocks| *blocks > 0) {
        let address = wallet_rpc
            .get_new_address(None, None)
            .await
            .map_err(|error| format!("Failed to get mining address: {error:?}"))?;
        wallet_rpc
            .generate_to_address(initial_blocks, address.assume_checked_ref())
            .await
            .map_err(|error| format!("Failed to generate initial blocks: {error:?}"))?;
    }

    let child = child_guard.0.take();
    let data_dir = if debug {
        let _ = data_dir.keep();
        None
    } else {
        Some(data_dir)
    };

    Ok(RegtestNode {
        child,
        rpc: wallet_rpc,
        node_rpc_url,
        wallet_rpc_url,
        rpc_user,
        rpc_password,
        p2p_port,
        log_file: Some(log_file),
        hold_on_drop: debug,
        _data_dir: data_dir,
    })
}

async fn wait_for_rpc(
    child_guard: &mut ChildGuard,
    rpc_url: &str,
    rpc_user: &SecretString,
    rpc_password: &SecretString,
    finality_depth: FinalityDepth,
    stderr_file: &Path,
) -> Result<ExtendedBitcoinRpc, String> {
    let started = Instant::now();
    let retry = RetryConfig::new(50, Duration::from_millis(100), 1, 2, false);

    loop {
        match ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: rpc_url.to_owned(),
                user: rpc_user.clone(),
                password: rpc_password.clone(),
            },
            finality_depth,
            Some(retry.clone()),
        )
        .await
        {
            Ok(rpc) => return Ok(rpc),
            Err(error) => {
                let Some(child) = child_guard.0.as_mut() else {
                    return Err("Lost ownership of bitcoind during startup".to_string());
                };
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let stderr = std::fs::read_to_string(stderr_file).unwrap_or_default();
                        return Err(format!(
                            "bitcoind exited before RPC became ready ({status}); stderr: {}",
                            stderr.trim()
                        ));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Err(format!("Failed to check bitcoind process status: {error}"));
                    }
                }

                if started.elapsed() >= STARTUP_TIMEOUT {
                    return Err(format!(
                        "Bitcoin RPC did not become ready within {STARTUP_TIMEOUT:?}: {error:?}"
                    ));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn unique_credentials(data_dir: &TempDir) -> (SecretString, SecretString) {
    let nonce = data_dir
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            name.chars()
                .filter(|character| character.is_ascii_alphanumeric())
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| std::process::id().to_string());
    let credential = format!("admin{nonce}");
    (credential.clone().into(), credential.into())
}

fn distinct_available_port(other_port: u16) -> Result<u16, String> {
    loop {
        let port = available_port()?;
        if port != other_port {
            return Ok(port);
        }
    }
}

fn available_port() -> Result<u16, String> {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|error| format!("Failed to reserve a localhost port: {error}"))
}
