//! # Citrea Related Utilities

pub mod state;

use crate::protocol::deposit::DepositData;

use crate::config::SecurityCouncil;
use alloy::{
    eips::eip1559::Eip1559Estimation,
    network::EthereumWallet,
    primitives::{Address as EvmAddress, Bytes, FixedBytes, U256, U64},
    providers::{
        fillers::{
            ChainIdFiller, FillProvider, GasFiller, JoinFill, NonceFiller, SimpleNonceManager,
            WalletFiller,
        },
        Provider as _, ProviderBuilder, RootProvider,
    },
    rpc::client::ClientBuilder,
    signers::{local::PrivateKeySigner, Signer},
    sol,
    transports::http::{reqwest::Url, Http, HttpTransportSettings},
};
use bitcoin::{
    consensus::Encodable,
    hashes::{sha256, Hash as BitcoinHash},
    OutPoint, Transaction, TxOut, XOnlyPublicKey,
};
use circuits_lib::common::{receipt::Receipt, storage_proof::CitreaStorageProof};
use clementine_errors::BridgeError;
use eyre::Context;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::proc_macros::rpc;
use std::{fmt::Debug, time::Duration};
use tonic::async_trait;

#[cfg(test)]
pub const SATS_TO_WEI_MULTIPLIER: u64 = 10_000_000_000;
/// Citrea genesis `Bridge` proxy. Bridge upgrades keep this address.
pub const BRIDGE_CONTRACT_ADDRESS: &str = "0x3100000000000000000000000000000000000002";
/// Maximum buffered HTTP response body from the Citrea EVM RPC.
const MAX_CITREA_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum buffered HTTP response body from the Citrea light client prover RPC.
/// SP1 6.10.0 compressed proofs are ~1.23 MiB raw (~1.51 MiB verifier max), which hex-encode to
/// ~2.5–3.0 MiB in `LightClientProofResponse`; 10 MiB matches Citrea's server default with headroom.
const MAX_CITREA_LCP_RPC_RESPONSE_BYTES: u32 = 10 * 1024 * 1024;
/// Chain ID of the Citrea regtest chain that e2e tests run.
const CITREA_REGTEST_CHAIN_ID: u32 = 5655;
/// CREATE2 address of the e2e `ClementineActors` proxy deployment. Its owner and proxy admin
/// keys are public, so only the Citrea regtest chain may use it.
pub const E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS: &str =
    "0xc06be169fb8a7f5fe71f01058d0d9a212bbafeec";
#[cfg(test)]
pub const CLEMENTINE_ACTORS_CREATE2_DEPLOYER_ADDRESS: &str =
    "0x4e59b44847b379578588920cA78FbF26c0B4956C";
#[cfg(test)]
pub const CLEMENTINE_ACTORS_IMPLEMENTATION_CREATE2_SALT: [u8; 32] =
    hex_literal::hex!("daf6c86121d7cb05f67ed8e6f22f260729b6f064298b78cf83dfadf2a4a51c0c");
#[cfg(test)]
pub const CLEMENTINE_ACTORS_IMPLEMENTATION_CREATION_CODE_HASH: [u8; 32] =
    hex_literal::hex!("13c933661c2d4f306056c02facbd67eb8fec72d3195691b6e7aa03915a0de25e");
#[cfg(test)]
pub const CLEMENTINE_ACTORS_PROXY_CREATE2_SALT: [u8; 32] =
    hex_literal::hex!("7d60586865401c3c89db646669b1599ec6258cd88ddd57c1856986123fed21b5");
#[cfg(test)]
pub const CLEMENTINE_ACTORS_PROXY_CREATION_CODE_HASH: [u8; 32] =
    hex_literal::hex!("fd55e70b2ecaacc45353655292861e51d699dceeba16c317e0c661ba2f60bc73");

#[cfg(test)]
pub const LIGHT_CLIENT_ADDRESS: &str = "0x3100000000000000000000000000000000000001";

#[cfg(test)]
#[derive(Clone, Debug)]
pub struct TestClementineActorSet {
    pub bridge_version: u16,
    pub security_council: SecurityCouncil,
    pub signers: Vec<XOnlyPublicKey>,
    pub candidate_operators: Vec<XOnlyPublicKey>,
    pub operator_collaterals: Vec<(XOnlyPublicKey, OutPoint)>,
    pub candidate_watchtowers: Vec<XOnlyPublicKey>,
}

/// Returns the `ClementineActors` proxy address for a Citrea chain.
///
/// Production addresses are not determined yet. They depend on the production owner,
/// maintainer, proxy admin, bridge version, and security council. Add one arm per chain once
/// its registry is deployed.
pub fn clementine_actors_contract_address(citrea_chain_id: u32) -> Result<EvmAddress, BridgeError> {
    match citrea_chain_id {
        CITREA_REGTEST_CHAIN_ID => Ok(E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS
            .parse()
            .expect("e2e ClementineActors address must be valid")),
        _ => Err(BridgeError::ConfigError(format!(
            "ClementineActors address is not determined for Citrea chain {citrea_chain_id}"
        ))),
    }
}

pub(crate) fn parse_contract_xonly_keys<I, B>(
    label: &str,
    keys: I,
) -> Result<Vec<XOnlyPublicKey>, BridgeError>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    keys.into_iter()
        .map(|key| {
            XOnlyPublicKey::from_slice(key.as_ref())
                .wrap_err_with(|| format!("Failed to convert {label} bytes to x-only public key"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

/// Parses the valid x-only keys and skips the others, for lists that keep every key ever added so
/// that one bad entry cannot make the rest unusable.
fn valid_contract_xonly_keys<I, B>(label: &str, keys: I) -> Vec<XOnlyPublicKey>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    keys.into_iter()
        .filter_map(|key| {
            let key = key.as_ref();
            XOnlyPublicKey::from_slice(key)
                .inspect_err(|e| {
                    tracing::warn!("Skipping invalid {label} key {}: {e}", hex::encode(key))
                })
                .ok()
        })
        .collect()
}

pub(crate) fn xonly_to_contract_key(key: XOnlyPublicKey) -> FixedBytes<32> {
    FixedBytes::from(key.serialize())
}

pub(crate) fn transaction_for_clementine_actors(
    transaction: &Transaction,
) -> Result<ClementineActors::Transaction, BridgeError> {
    let version = (transaction.version.0 as u32).to_le_bytes();
    let flag: u16 = 1;
    let vin = [
        vec![transaction.input.len() as u8],
        transaction
            .input
            .iter()
            .flat_map(bitcoin::consensus::serialize)
            .collect::<Vec<u8>>(),
    ]
    .concat();
    let vout = [
        vec![transaction.output.len() as u8],
        transaction
            .output
            .iter()
            .flat_map(bitcoin::consensus::serialize)
            .collect::<Vec<u8>>(),
    ]
    .concat();
    let witness = transaction
        .input
        .iter()
        .map(|input| {
            let mut raw = Vec::new();
            input
                .witness
                .consensus_encode(&mut raw)
                .wrap_err("failed to encode transaction witness")?;
            Ok::<Vec<u8>, BridgeError>(raw)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<u8>>();
    let locktime: [u8; 4] = bitcoin::consensus::serialize(&transaction.lock_time)
        .try_into()
        .map_err(|_| eyre::eyre!("Bitcoin locktime did not encode to 4 bytes"))?;

    Ok(ClementineActors::Transaction {
        version: FixedBytes::from(version),
        flag: FixedBytes::from(flag),
        vin: Bytes::copy_from_slice(&vin),
        vout: Bytes::copy_from_slice(&vout),
        witness: Bytes::copy_from_slice(&witness),
        locktime: FixedBytes::from(locktime),
    })
}

fn sha_script_pubkeys_for_source(source_txout: &TxOut) -> Result<FixedBytes<32>, BridgeError> {
    let mut enc_script_pubkeys = sha256::Hash::engine();
    source_txout
        .script_pubkey
        .consensus_encode(&mut enc_script_pubkeys)
        .wrap_err("failed to encode source script pubkey")?;
    Ok(FixedBytes::from(
        sha256::Hash::from_engine(enc_script_pubkeys).to_byte_array(),
    ))
}

#[cfg(test)]
pub(crate) fn operator_collateral_outpoint_bytes(outpoint: OutPoint) -> Result<Bytes, BridgeError> {
    let mut encoded = Vec::with_capacity(36);
    outpoint
        .consensus_encode(&mut encoded)
        .wrap_err("failed to encode operator collateral outpoint")?;
    if encoded.len() != 36 {
        return Err(eyre::eyre!(
            "operator collateral outpoint encoded to {} bytes, expected 36",
            encoded.len()
        )
        .into());
    }
    Ok(Bytes::from(encoded))
}

pub(crate) fn operator_collateral_outpoint_from_bytes(
    bytes: &[u8],
) -> Result<OutPoint, BridgeError> {
    if bytes.len() != 36 {
        return Err(eyre::eyre!(
            "ClementineActors operator collateral outpoint encoded to {} bytes, expected 36",
            bytes.len()
        )
        .into());
    }
    bitcoin::consensus::deserialize(bytes)
        .wrap_err("failed to decode operator collateral outpoint")
        .map_err(Into::into)
}

// Codegen from ABI file to interact with the contract.
sol!(
    #[allow(missing_docs)]
    #[sol(rpc)]
    #[derive(Debug)]
    BRIDGE_CONTRACT,
    "../contracts/out/Bridge.sol/Bridge.json"
);

sol!(
    #[allow(missing_docs)]
    #[sol(rpc)]
    #[derive(Debug)]
    CLEMENTINE_ACTORS_CONTRACT,
    "../contracts/out/ClementineActors.sol/ClementineActors.json"
);

#[async_trait]
pub trait CitreaClientT: Send + Sync + Debug + Clone + 'static {
    /// # Parameters
    ///
    /// - `citrea_rpc_url`: URL of the Citrea RPC.
    /// - `light_client_prover_url`: URL of the Citrea light client prover RPC.
    /// - `chain_id`: Citrea's EVM chain id.
    /// - `secret_key`: EVM secret key used for Citrea transactions. If not
    ///   given, a random key is used for read-only clients.
    /// - `max_fee_per_gas`: highest max fee per gas, in wei, of transactions
    ///   signed with `secret_key`.
    async fn new(
        citrea_rpc_url: String,
        light_client_prover_url: String,
        chain_id: u32,
        secret_key: Option<PrivateKeySigner>,
        timeout: Option<Duration>,
        max_fee_per_gas: u128,
    ) -> Result<Self, BridgeError>;

    /// Fetches the untrusted LCP receipt for a canonical L1 block.
    ///
    /// The block hash lets test providers construct a receipt for the same block
    /// production receipts must attest to. Callers must still verify that binding.
    async fn get_light_client_receipt(
        &self,
        l1_height: u64,
        l1_block_hash: bitcoin::BlockHash,
    ) -> Result<Option<Receipt>, BridgeError>;

    /// Fetches the untrusted last L1 height scanned by the LCP.
    async fn get_last_scanned_l1_height(&self) -> Result<u64, BridgeError>;

    /// Reports whether a test client is intentionally simulating an LCP outage.
    #[cfg(test)]
    async fn is_lcp_unavailable(&self) -> bool {
        false
    }

    async fn validate_deposit_contract_state(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError>;

    /// Returns signer x-only public keys from the Bridge contract, in contract order.
    async fn get_signers(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError>;

    /// Returns currently active operator x-only public keys from ClementineActors.
    async fn get_active_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError>;

    /// Returns every actor key the contracts know: the Bridge signers and all operators and
    /// watchtowers ClementineActors has registered, disabled ones included. Registered operator
    /// and watchtower keys that are not valid x-only keys are skipped.
    async fn get_registered_keys(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError>;

    /// Returns the collateral outpoint registered for `operator_key` in ClementineActors, if any.
    ///
    /// This is an unauthenticated Citrea RPC read. Trust-sensitive callers must verify collateral
    /// against an LCP checkpoint via [`crate::citrea::state::CitreaStateResolver::verified_operator_collateral`].
    async fn find_operator_collateral(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<Option<OutPoint>, BridgeError>;

    /// Returns the collateral outpoint registered for `operator_key` in ClementineActors.
    ///
    /// This is an unauthenticated Citrea RPC read; see [`Self::find_operator_collateral`].
    async fn get_operator_collateral(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<OutPoint, BridgeError> {
        self.find_operator_collateral(operator_key)
            .await?
            .ok_or_else(|| {
                eyre::eyre!(
                    "ClementineActors has no collateral outpoint for operator {operator_key}"
                )
                .into()
            })
    }

    /// Validates that an operator is eligible for setup as a candidate or active actor.
    async fn validate_eligible_operator(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError>;

    /// Validates that a watchtower is eligible for setup as a candidate or active actor.
    async fn validate_eligible_watchtower(
        &self,
        watchtower_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError>;

    /// Returns the current security council from ClementineActors.
    async fn get_security_council(&self) -> Result<SecurityCouncil, BridgeError>;

    /// Returns the nonce of this client's next Citrea transaction.
    ///
    /// Citrea's `pending` nonce ignores its mempool, so sent transactions that are not mined yet
    /// are not counted.
    async fn next_nonce(&self) -> Result<u64, BridgeError>;

    /// Submits a completed garbled setup proof transaction to ClementineActors
    /// if it is not already present in contract state. The contract checks the
    /// circuit script against the operator's registered collateral outpoint.
    ///
    /// Sends with `nonce` if given, otherwise the provider fills the nonce. Returns whether a
    /// transaction was sent.
    async fn prove_garbled_setup(
        &self,
        completed_circuit_generated_tx: &Transaction,
        operator_key: XOnlyPublicKey,
        watchtower_key: XOnlyPublicKey,
        source_txout: &TxOut,
        nonce: Option<u64>,
    ) -> Result<bool, BridgeError>;

    /// Test hook used by the mock Citrea client to model on-chain actor state.
    #[cfg(test)]
    async fn set_test_contract_state_from_deposit_data(
        _citrea_rpc_url: String,
        _light_client_prover_url: String,
        _chain_id: u32,
        _timeout: Option<Duration>,
        _deposit_data: &DepositData,
        _active_operators: Vec<XOnlyPublicKey>,
    ) -> Result<(), BridgeError> {
        Ok(())
    }

    /// Test hook used by the mock Citrea client to model on-chain actor membership.
    #[cfg(test)]
    async fn set_test_clementine_actor_set(
        _citrea_rpc_url: String,
        _light_client_prover_url: String,
        _chain_id: u32,
        _timeout: Option<Duration>,
        _actor_set: TestClementineActorSet,
    ) -> Result<(), BridgeError> {
        Ok(())
    }

    /// Returns the `ClementineActors` contract address bound to this client.
    fn actors_contract_address(&self) -> EvmAddress;

    /// Fetches untrusted raw storage proofs for `contract_address` in requested-key order.
    async fn get_raw_storage_proofs(
        &self,
        contract_address: EvmAddress,
        l2_height: u64,
        storage_keys: Vec<[u8; 32]>,
    ) -> Result<Vec<CitreaStorageProof>, BridgeError>;

    /// Returns the current L2 block height from Citrea.
    ///
    /// # Returns
    ///
    /// - [`Result<u32, BridgeError>`]: Current L2 block height, or an error if the request fails or the value doesn't fit in u32.
    async fn get_current_l2_block_height(&self) -> Result<u32, BridgeError>;
}

/// Citrea client is responsible for interacting with the Citrea EVM and Citrea
/// RPC.
#[derive(Clone, Debug)]
pub struct CitreaClient {
    pub light_client_prover_client: HttpClient,
    /// Address of the key that signs this client's Citrea transactions.
    pub wallet_address: alloy::primitives::Address,
    pub contract: CitreaContract,
    pub actors_contract: ClementineActorsContract,
    max_fee_per_gas: u128,
}

impl CitreaClient {
    /// Returns the Citrea RPC's EIP-1559 fee estimate, lowered to `max_fee_per_gas`.
    ///
    /// The Citrea RPC is not trusted, and alloy's `GasFiller` uses its fee estimate unchanged,
    /// so sends must set these fees. The RPC's gas estimate needs no cap, because unused gas is
    /// refunded.
    async fn capped_eip1559_fees(&self) -> Result<Eip1559Estimation, BridgeError> {
        let estimate = self
            .actors_contract
            .provider()
            .estimate_eip1559_fees()
            .await
            .wrap_err("Failed to estimate Citrea EIP-1559 fees")?;
        let fees = cap_eip1559_fees(estimate, self.max_fee_per_gas);
        if fees.max_fee_per_gas < estimate.max_fee_per_gas {
            tracing::warn!(
                estimated_max_fee_per_gas = estimate.max_fee_per_gas,
                max_fee_per_gas = self.max_fee_per_gas,
                "Citrea RPC fee estimate exceeds CITREA_MAX_FEE_PER_GAS_WEI, using the cap"
            );
        }
        Ok(fees)
    }
}

/// Lowers both EIP-1559 fees to at most `max_fee_per_gas`.
fn cap_eip1559_fees(estimate: Eip1559Estimation, max_fee_per_gas: u128) -> Eip1559Estimation {
    let max_fee_per_gas = estimate.max_fee_per_gas.min(max_fee_per_gas);
    Eip1559Estimation {
        max_fee_per_gas,
        max_priority_fee_per_gas: estimate.max_priority_fee_per_gas.min(max_fee_per_gas),
    }
}

#[async_trait]
impl CitreaClientT for CitreaClient {
    fn actors_contract_address(&self) -> EvmAddress {
        *self.actors_contract.address()
    }

    async fn get_raw_storage_proofs(
        &self,
        contract_address: EvmAddress,
        l2_height: u64,
        storage_keys: Vec<[u8; 32]>,
    ) -> Result<Vec<CitreaStorageProof>, BridgeError> {
        if storage_keys.is_empty() {
            return Ok(Vec::new());
        }
        let response = self
            .contract
            .provider()
            .get_proof(
                contract_address,
                storage_keys.iter().copied().map(FixedBytes::from).collect(),
            )
            .number(l2_height)
            .await
            .wrap_err("Failed to get storage proofs from Citrea RPC")?;
        if response.address != contract_address {
            return Err(eyre::eyre!(
                "Storage proof address mismatch: expected {contract_address}, got {}",
                response.address
            )
            .into());
        }
        if response.storage_proof.len() != storage_keys.len() {
            return Err(eyre::eyre!(
                "Expected {} storage proofs, got {}",
                storage_keys.len(),
                response.storage_proof.len()
            )
            .into());
        }

        let mut remaining: Vec<CitreaStorageProof> = response
            .storage_proof
            .into_iter()
            .map(|proof| CitreaStorageProof {
                key: proof.key.as_b256().0,
                value: proof.value,
                proof: proof.proof,
            })
            .collect();
        let mut ordered = Vec::with_capacity(storage_keys.len());
        for key in storage_keys {
            let position = remaining
                .iter()
                .position(|proof| proof.key == key)
                .ok_or_else(|| {
                    eyre::eyre!(
                        "Storage proof response is missing requested key 0x{}",
                        hex::encode(key)
                    )
                })?;
            ordered.push(remaining.swap_remove(position));
        }
        Ok(ordered)
    }

    async fn new(
        citrea_rpc_url: String,
        light_client_prover_url: String,
        chain_id: u32,
        secret_key: Option<PrivateKeySigner>,
        timeout: Option<Duration>,
        max_fee_per_gas: u128,
    ) -> Result<Self, BridgeError> {
        let citrea_rpc_url = Url::parse(&citrea_rpc_url).wrap_err("Can't parse Citrea RPC URL")?;
        let light_client_prover_url =
            Url::parse(&light_client_prover_url).wrap_err("Can't parse Citrea LCP RPC URL")?;
        let secret_key = secret_key.unwrap_or(PrivateKeySigner::random());

        let key = secret_key.with_chain_id(Some(chain_id.into()));

        let wallet_address = key.address();

        tracing::info!("Wallet address: {}", key.address());

        let timeout = timeout.unwrap_or(Duration::from_secs(60));
        let http_client = alloy::transports::http::reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .wrap_err("Failed to create Citrea HTTP client")?;
        let transport = Http::with_client(http_client, citrea_rpc_url).with_settings(
            HttpTransportSettings::new().with_max_response_size(MAX_CITREA_RPC_RESPONSE_BYTES),
        );
        let is_local = transport.guess_local();
        let rpc_client = ClientBuilder::default().transport(transport, is_local);
        // Alloy's default cached nonce manager never resyncs, so one failed send would leave
        // every later transaction behind a nonce gap. Citrea's `pending` nonce ignores its
        // mempool, so a caller that sends again before its last transaction is mined must set
        // the nonce itself.
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .with_gas_estimation()
            .with_simple_nonce_management()
            .fetch_chain_id()
            .wallet(EthereumWallet::from(key))
            .connect_client(rpc_client);

        tracing::info!("Provider created");

        let contract = BRIDGE_CONTRACT::new(
            BRIDGE_CONTRACT_ADDRESS
                .parse()
                .expect("Correct contract address"),
            provider.clone(),
        );
        let actors_contract_address = clementine_actors_contract_address(chain_id)?;
        let rpc_chain_id = provider
            .get_chain_id()
            .await
            .wrap_err("Failed to get Citrea chain ID")?;
        if rpc_chain_id != u64::from(chain_id) {
            return Err(BridgeError::ConfigError(format!(
                "CITREA_CHAIN_ID is {chain_id}, but the Citrea RPC serves chain {rpc_chain_id}"
            )));
        }
        let actors_contract = CLEMENTINE_ACTORS_CONTRACT::new(actors_contract_address, provider);

        tracing::info!("Contracts created");

        let light_client_prover_client = HttpClientBuilder::default()
            .request_timeout(timeout)
            .max_response_size(MAX_CITREA_LCP_RPC_RESPONSE_BYTES)
            .build(light_client_prover_url)
            .wrap_err("Failed to create Citrea LCP RPC client")?;

        tracing::info!("Citrea LCP RPC client created");

        Ok(CitreaClient {
            light_client_prover_client,
            wallet_address,
            contract,
            actors_contract,
            max_fee_per_gas,
        })
    }

    async fn get_light_client_receipt(
        &self,
        l1_height: u64,
        _l1_block_hash: bitcoin::BlockHash,
    ) -> Result<Option<Receipt>, BridgeError> {
        let proof_result = self
            .light_client_prover_client
            .get_light_client_proof_by_l1_height(l1_height)
            .await
            .wrap_err("Failed to get light client proof")?;
        tracing::debug!(
            l1_height,
            found = proof_result.is_some(),
            "Fetched Citrea LCP receipt"
        );

        proof_result
            .map(|proof_result| {
                borsh::from_slice(&proof_result.proof)
                    .wrap_err("Failed to deserialize light client proof from Citrea LCP")
                    .map_err(Into::into)
            })
            .transpose()
    }

    async fn get_last_scanned_l1_height(&self) -> Result<u64, BridgeError> {
        let height = self
            .light_client_prover_client
            .get_last_scanned_l1_height()
            .await
            .wrap_err("Failed to get last scanned L1 height from Citrea LCP")?;
        height
            .try_into()
            .wrap_err("Citrea LCP last scanned L1 height does not fit u64")
            .map_err(Into::into)
    }

    async fn next_nonce(&self) -> Result<u64, BridgeError> {
        self.actors_contract
            .provider()
            .get_transaction_count(self.wallet_address)
            .pending()
            .await
            .wrap_err("Failed to get Citrea wallet nonce")
            .map_err(Into::into)
    }

    async fn prove_garbled_setup(
        &self,
        completed_circuit_generated_tx: &Transaction,
        operator_key: XOnlyPublicKey,
        watchtower_key: XOnlyPublicKey,
        source_txout: &TxOut,
        nonce: Option<u64>,
    ) -> Result<bool, BridgeError> {
        let operator_key = xonly_to_contract_key(operator_key);
        let watchtower_key = xonly_to_contract_key(watchtower_key);
        if self
            .actors_contract
            .garbledSetups(operator_key, watchtower_key)
            .call()
            .await
            .wrap_err("Failed to query ClementineActors garbled setup status")?
        {
            tracing::debug!("ClementineActors garbled setup is already proven for operator {operator_key} and watchtower {watchtower_key}");
            return Ok(false);
        }

        let circuit_generated_tx =
            transaction_for_clementine_actors(completed_circuit_generated_tx)?;
        let sha_script_pubkeys = sha_script_pubkeys_for_source(source_txout)?;
        let fees = self.capped_eip1559_fees().await?;
        let mut call = self
            .actors_contract
            .proveGarbledSetup(
                circuit_generated_tx,
                operator_key,
                watchtower_key,
                U256::from(source_txout.value.to_sat()),
                sha_script_pubkeys,
            )
            .max_fee_per_gas(fees.max_fee_per_gas)
            .max_priority_fee_per_gas(fees.max_priority_fee_per_gas);
        if let Some(nonce) = nonce {
            call = call.nonce(nonce);
        }
        let pending = call
            .send()
            .await
            .wrap_err("Failed to send ClementineActors proveGarbledSetup transaction")?;
        tracing::debug!(
            tx_hash = %pending.tx_hash(),
            "Submitted ClementineActors proveGarbledSetup transaction"
        );
        Ok(true)
    }

    async fn validate_deposit_contract_state(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        let contract_signers = self.get_signers().await?;
        let deposit_signers = deposit_data.get_signer_xonly_pks();
        if contract_signers != deposit_signers {
            return Err(eyre::eyre!(
                "deposit signer order does not match Bridge contract signers: contract={contract_signers:?}, deposit={deposit_signers:?}"
            )
            .into());
        }

        if self
            .actors_contract
            .signingPaused()
            .call()
            .await
            .wrap_err("Failed to get ClementineActors signing pause state")?
        {
            return Err(eyre::eyre!("ClementineActors signing is paused").into());
        }

        let contract_bridge_version = self
            .actors_contract
            .bridgeVersion()
            .call()
            .await
            .wrap_err("Failed to get ClementineActors bridge version")?;
        if contract_bridge_version != U256::from(deposit_data.bridge_version) {
            return Err(eyre::eyre!(
                "deposit bridge version does not match ClementineActors: contract={contract_bridge_version}, deposit={}",
                deposit_data.bridge_version
            )
            .into());
        }

        let contract_security_council = self.get_security_council().await?;
        if contract_security_council.threshold() != deposit_data.security_council.threshold() {
            return Err(eyre::eyre!(
                "deposit security council threshold does not match ClementineActors: contract={}, deposit={}",
                contract_security_council.threshold(),
                deposit_data.security_council.threshold()
            )
            .into());
        }

        if contract_security_council.pks() != deposit_data.security_council.pks() {
            return Err(eyre::eyre!(
                "deposit security council does not match ClementineActors: contract={:?}, deposit={:?}",
                contract_security_council.pks(),
                deposit_data.security_council.pks()
            )
            .into());
        }

        Ok(())
    }

    async fn get_signers(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "Bridge signer",
            self.contract
                .getSigners()
                .call()
                .await
                .wrap_err("Failed to get Bridge signer set")?,
        )
    }

    async fn get_active_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        parse_contract_xonly_keys(
            "ClementineActors active operator",
            self.actors_contract
                .getActiveOperators()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors active operators")?,
        )
    }

    async fn get_registered_keys(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let operators = self
            .actors_contract
            .getKnownOperators()
            .call()
            .await
            .wrap_err("Failed to get ClementineActors known operators")?;
        let watchtowers = self
            .actors_contract
            .getKnownWatchtowers()
            .call()
            .await
            .wrap_err("Failed to get ClementineActors known watchtowers")?;
        let mut keys = self.get_signers().await?;
        keys.extend(valid_contract_xonly_keys(
            "ClementineActors known operator",
            operators,
        ));
        keys.extend(valid_contract_xonly_keys(
            "ClementineActors known watchtower",
            watchtowers,
        ));
        Ok(keys)
    }

    async fn find_operator_collateral(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<Option<OutPoint>, BridgeError> {
        let encoded = self
            .actors_contract
            .operatorCollateralOutpoints(xonly_to_contract_key(operator_key))
            .call()
            .await
            .wrap_err("Failed to get ClementineActors operator collateral outpoint")?;
        if encoded.is_empty() {
            return Ok(None);
        }
        operator_collateral_outpoint_from_bytes(&encoded).map(Some)
    }

    async fn validate_eligible_operator(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let contract_key = xonly_to_contract_key(operator_key);
        let is_candidate = self
            .actors_contract
            .isCandidateOperator(contract_key)
            .call()
            .await
            .wrap_err("Failed to get ClementineActors candidate operator state")?;
        let is_active = self
            .actors_contract
            .isActiveOperator(contract_key)
            .call()
            .await
            .wrap_err("Failed to get ClementineActors active operator state")?;
        if !is_candidate && !is_active {
            return Err(eyre::eyre!(
                "operator {operator_key} is neither a candidate nor active in ClementineActors"
            )
            .into());
        }
        Ok(())
    }

    async fn validate_eligible_watchtower(
        &self,
        watchtower_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let contract_key = xonly_to_contract_key(watchtower_key);
        let is_candidate = self
            .actors_contract
            .isCandidateWatchtower(contract_key)
            .call()
            .await
            .wrap_err("Failed to get ClementineActors candidate watchtower state")?;
        let is_active = self
            .actors_contract
            .isActiveWatchtower(contract_key)
            .call()
            .await
            .wrap_err("Failed to get ClementineActors active watchtower state")?;
        if !is_candidate && !is_active {
            return Err(eyre::eyre!(
                "watchtower {watchtower_key} is neither a candidate nor active in ClementineActors"
            )
            .into());
        }
        Ok(())
    }

    async fn get_security_council(&self) -> Result<SecurityCouncil, BridgeError> {
        let threshold = self
            .actors_contract
            .securityCouncilThreshold()
            .call()
            .await
            .wrap_err("Failed to get ClementineActors security council threshold")?;
        let threshold = u32::try_from(threshold)
            .wrap_err("ClementineActors security council threshold does not fit u32")?;
        let pks = parse_contract_xonly_keys(
            "ClementineActors security council",
            self.actors_contract
                .getSecurityCouncil()
                .call()
                .await
                .wrap_err("Failed to get ClementineActors security council")?,
        )?;
        Ok(SecurityCouncil::new(pks, threshold)
            .wrap_err("ClementineActors security council is invalid")?)
    }

    async fn get_current_l2_block_height(&self) -> Result<u32, BridgeError> {
        let block_number = self
            .contract
            .provider()
            .get_block_number()
            .await
            .wrap_err("Failed to get L2 block height from Citrea RPC")?;
        Ok(u32::try_from(block_number)
            .wrap_err_with(|| format!("L2 block height {block_number} exceeds u32::MAX"))?)
    }
}

#[rpc(client, namespace = "lightClientProver")]
trait LightClientProverRpc {
    /// Generate state transition data for the given L1 block height, and return the data as a borsh serialized hex string.
    #[method(name = "getLightClientProofByL1Height")]
    async fn get_light_client_proof_by_l1_height(
        &self,
        l1_height: u64,
    ) -> RpcResult<Option<LightClientProofResponse>>;
}

/// The part of Citrea's `LightClientProofResponse` that Clementine reads.
#[derive(Debug, serde::Deserialize)]
struct LightClientProofResponse {
    /// Borsh-serialized SP1 proof envelope, a [`Receipt`], sent as 0x-prefixed hex.
    proof: Bytes,
}

#[rpc(client, namespace = "ledger")]
trait LedgerRpc {
    #[method(name = "getLastScannedL1Height")]
    async fn get_last_scanned_l1_height(&self) -> RpcResult<U64>;
}

// Ugly typedefs.
type CitreaProvider = FillProvider<
    JoinFill<
        JoinFill<
            JoinFill<
                JoinFill<alloy::providers::Identity, GasFiller>,
                NonceFiller<SimpleNonceManager>,
            >,
            ChainIdFiller,
        >,
        WalletFiller<EthereumWallet>,
    >,
    RootProvider,
>;

type CitreaContract = BRIDGE_CONTRACT::BRIDGE_CONTRACTInstance<CitreaProvider>;
type ClementineActorsContract =
    CLEMENTINE_ACTORS_CONTRACT::CLEMENTINE_ACTORS_CONTRACTInstance<CitreaProvider>;

#[cfg(test)]
mod tests {
    use super::{
        cap_eip1559_fees, CitreaClient, CitreaClientT, CITREA_REGTEST_CHAIN_ID,
        MAX_CITREA_RPC_RESPONSE_BYTES,
    };
    use alloy::eips::eip1559::Eip1559Estimation;
    use bridge_circuit_host::sp1::verify_light_client;
    use circuits_lib::common::{
        light_client::{LatestDaState, LightClientCircuitOutput, REGTEST_LIGHT_CLIENT_PROGRAM_KEY},
        receipt::Receipt,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mock_lcp_receipt() -> Receipt {
        let output = LightClientCircuitOutput {
            l2_state_root: [1; 32],
            lcp_state_root: [0; 32],
            light_client_proof_method_id: REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion,
            latest_da_state: LatestDaState::default(),
            last_l2_height: 1,
            last_sequencer_commitment_index: 0,
        };
        let journal = borsh::to_vec(&output).expect("mock LCP journal encodes");
        Receipt::mock(REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion, journal)
    }

    #[test]
    fn eip1559_fees_are_capped() {
        let fees = |max_fee_per_gas, max_priority_fee_per_gas| Eip1559Estimation {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        };
        assert_eq!(cap_eip1559_fees(fees(80, 10), 100), fees(80, 10));
        assert_eq!(cap_eip1559_fees(fees(500, 10), 100), fees(100, 10));
        assert_eq!(cap_eip1559_fees(fees(500, 400), 100), fees(100, 100));
        assert_eq!(cap_eip1559_fees(fees(80, 90), 100), fees(80, 80));
    }

    #[tokio::test]
    async fn mock_lcp_receipt_is_rejected_on_mainnet() {
        let err = verify_light_client(mock_lcp_receipt(), bitcoin::Network::Bitcoin)
            .await
            .expect_err("mock LCP is not allowed on mainnet");
        assert!(format!("{err:#}").contains("not allowed on mainnet"));
    }

    #[tokio::test]
    async fn mock_lcp_receipt_decodes_off_mainnet() {
        verify_light_client(mock_lcp_receipt(), bitcoin::Network::Regtest)
            .await
            .expect("mock non-mainnet LCP journal should decode without proof verification");
    }

    #[tokio::test]
    async fn citrea_rpc_rejects_oversized_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local test listener");
        let addr = listener.local_addr().expect("local listener address");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept connection");
            let mut req_buf = [0u8; 4096];
            let _ = stream.read(&mut req_buf).await;

            let headers = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n";
            if stream.write_all(headers.as_bytes()).await.is_err() {
                return;
            }
            let chunk = vec![b' '; 64 * 1024];
            let chunk_header = format!("{:x}\r\n", chunk.len());
            let chunks_needed = (MAX_CITREA_RPC_RESPONSE_BYTES / chunk.len()) + 2;
            for _ in 0..chunks_needed {
                if stream.write_all(chunk_header.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });

        let url = format!("http://{addr}");
        let err = CitreaClient::new(
            url.clone(),
            url,
            CITREA_REGTEST_CHAIN_ID,
            None,
            Some(Duration::from_secs(5)),
            1,
        )
        .await
        .expect_err("oversized Citrea RPC response must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("response body exceeds"),
            "unexpected error: {msg}"
        );
        let _ = server.await;
    }
}
