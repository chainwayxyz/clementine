use crate::{
    citrea::{
        CitreaClientT, TestClementineActorSet, BRIDGE_CONTRACT_ADDRESS,
        E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS,
    },
    config::{SecurityCouncil, DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI},
    garbled_setup::circuit_generated::extract_completed_circuit_generated_source_signatures,
    protocol::deposit::DepositData,
    protocol::tx::circuit_generated::challenge_path_source_script,
};
use alloy::{
    primitives::{Address as EvmAddress, Bytes, U256},
    signers::local::PrivateKeySigner,
};
use bitcoin::consensus::Encodable as _;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Message;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{ControlBlock, TapLeafHash};
use bitcoin::{
    BlockHash, OutPoint, Script, TapSighashType, Transaction, TxOut, Txid, XOnlyPublicKey,
};
use circuits_lib::common::{
    light_client::{LatestDaState, LightClientCircuitOutput, REGTEST_LIGHT_CLIENT_PROGRAM_KEY},
    receipt::Receipt,
    storage_proof::{
        citrea_storage_key_hash_for_address, deposit_storage_key,
        deposit_txid_to_index_storage_key, operator_collateral_storage_keys,
        withdrawal_txid_storage_key, withdrawal_vout_storage_key, CitreaStorageProof,
    },
};
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use eyre::Context;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};
use tokio::sync::{Mutex, RwLock};
use tonic::async_trait;
use tx_builder::script::SpendableScript;

pub struct Deposit {
    idx: u32,
    height: u64,
    move_txid: Txid,
}

pub struct Withdrawal {
    idx: u32,
    height: u64,
    utxo: OutPoint,
}

#[derive(Clone, Debug)]
pub struct MockCitreaContractState {
    pub signing_paused: bool,
    pub bridge_version: u16,
    pub security_council: SecurityCouncil,
    pub signers: Vec<XOnlyPublicKey>,
    pub candidate_operators: Vec<XOnlyPublicKey>,
    pub candidate_watchtowers: Vec<XOnlyPublicKey>,
    pub active_operators: Vec<XOnlyPublicKey>,
    pub active_watchtowers: Vec<XOnlyPublicKey>,
    pub disabled_operators: Vec<XOnlyPublicKey>,
    pub disabled_watchtowers: Vec<XOnlyPublicKey>,
    pub operator_collaterals: HashMap<XOnlyPublicKey, OutPoint>,
}

impl MockCitreaContractState {
    pub fn new(
        bridge_version: u16,
        security_council: SecurityCouncil,
        mut signers: Vec<XOnlyPublicKey>,
        candidate_operators: Vec<XOnlyPublicKey>,
        candidate_watchtowers: Vec<XOnlyPublicKey>,
    ) -> Self {
        signers.sort_unstable();
        Self {
            signing_paused: false,
            bridge_version,
            security_council,
            signers,
            candidate_operators,
            candidate_watchtowers,
            active_operators: vec![],
            active_watchtowers: vec![],
            disabled_operators: vec![],
            disabled_watchtowers: vec![],
            operator_collaterals: HashMap::new(),
        }
    }

    pub fn from_actor_set(actor_set: TestClementineActorSet) -> Result<Self, BridgeError> {
        let mut state = Self::new(
            actor_set.bridge_version,
            actor_set.security_council,
            actor_set.signers,
            actor_set.candidate_operators,
            actor_set.candidate_watchtowers,
        );
        state.operator_collaterals = actor_set.operator_collaterals.into_iter().collect();
        state.validate()?;
        Ok(state)
    }

    pub fn from_deposit_data(
        deposit_data: &DepositData,
        active_operators: Vec<XOnlyPublicKey>,
    ) -> Self {
        Self::new(
            deposit_data.bridge_version,
            deposit_data.security_council.clone(),
            deposit_data.get_signer_xonly_pks(),
            active_operators,
            vec![],
        )
    }

    fn validate(&self) -> Result<(), BridgeError> {
        validate_canonical_signers(&self.signers)?;
        validate_unique_keys("mock candidate operators", &self.candidate_operators)?;
        validate_unique_keys("mock candidate watchtowers", &self.candidate_watchtowers)?;
        validate_unique_keys("mock active operators", &self.active_operators)?;
        validate_unique_keys("mock active watchtowers", &self.active_watchtowers)?;
        validate_unique_keys("mock disabled operators", &self.disabled_operators)?;
        validate_unique_keys("mock disabled watchtowers", &self.disabled_watchtowers)?;

        for operator in &self.active_operators {
            if !self.candidate_operators.contains(operator) {
                return Err(
                    eyre::eyre!("mock active operator {operator} is not a candidate").into(),
                );
            }
            if self.disabled_operators.contains(operator) {
                return Err(eyre::eyre!("mock active operator {operator} is disabled").into());
            }
        }

        for watchtower in &self.active_watchtowers {
            if !self.candidate_watchtowers.contains(watchtower) {
                return Err(
                    eyre::eyre!("mock active watchtower {watchtower} is not a candidate").into(),
                );
            }
            if self.disabled_watchtowers.contains(watchtower) {
                return Err(eyre::eyre!("mock active watchtower {watchtower} is disabled").into());
            }
        }

        Ok(())
    }

    fn validate_eligible_operator(&self, operator_key: XOnlyPublicKey) -> Result<(), BridgeError> {
        if self.disabled_operators.contains(&operator_key) {
            return Err(eyre::eyre!("mock operator {operator_key} is disabled").into());
        }
        if !self.candidate_operators.contains(&operator_key) {
            return Err(eyre::eyre!("mock operator {operator_key} is unknown").into());
        }
        Ok(())
    }

    fn validate_eligible_watchtower(
        &self,
        watchtower_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        if self.disabled_watchtowers.contains(&watchtower_key) {
            return Err(eyre::eyre!("mock watchtower {watchtower_key} is disabled").into());
        }
        if !self.candidate_watchtowers.contains(&watchtower_key) {
            return Err(eyre::eyre!("mock watchtower {watchtower_key} is unknown").into());
        }
        Ok(())
    }

    fn set_deposit_contract_data(
        &mut self,
        deposit_data: &DepositData,
        active_operators: Vec<XOnlyPublicKey>,
    ) -> Result<(), BridgeError> {
        self.bridge_version = deposit_data.bridge_version;
        self.security_council = deposit_data.security_council.clone();
        self.signers = deposit_data.get_signer_xonly_pks();

        for operator in active_operators {
            append_unique(&mut self.candidate_operators, operator);
            append_unique(&mut self.active_operators, operator);
        }

        self.validate()
    }

    fn set_actor_candidates(
        &mut self,
        actor_set: TestClementineActorSet,
    ) -> Result<(), BridgeError> {
        self.bridge_version = actor_set.bridge_version;
        self.security_council = actor_set.security_council;
        self.signers = actor_set.signers;
        self.signers.sort_unstable();
        self.candidate_operators = actor_set.candidate_operators;
        self.operator_collaterals = actor_set.operator_collaterals.into_iter().collect();
        self.candidate_watchtowers = actor_set.candidate_watchtowers;
        self.active_operators.retain(|operator| {
            self.candidate_operators.contains(operator)
                && !self.disabled_operators.contains(operator)
        });
        self.active_watchtowers.retain(|watchtower| {
            self.candidate_watchtowers.contains(watchtower)
                && !self.disabled_watchtowers.contains(watchtower)
        });
        self.validate()
    }

    fn activate_proven_actor_subset(
        &mut self,
        garbled_setups: &HashSet<(XOnlyPublicKey, XOnlyPublicKey)>,
    ) -> Result<(), BridgeError> {
        let mut active_operators = self
            .candidate_operators
            .iter()
            .copied()
            .filter(|operator| !self.disabled_operators.contains(operator))
            .filter(|operator| {
                self.candidate_watchtowers.iter().any(|watchtower| {
                    !self.disabled_watchtowers.contains(watchtower)
                        && garbled_setups.contains(&(*operator, *watchtower))
                })
            })
            .collect::<Vec<_>>();
        let mut active_watchtowers = self
            .candidate_watchtowers
            .iter()
            .copied()
            .filter(|watchtower| !self.disabled_watchtowers.contains(watchtower))
            .filter(|watchtower| {
                self.candidate_operators.iter().any(|operator| {
                    !self.disabled_operators.contains(operator)
                        && garbled_setups.contains(&(*operator, *watchtower))
                })
            })
            .collect::<Vec<_>>();

        loop {
            let operator_count = active_operators.len();
            let watchtower_count = active_watchtowers.len();
            active_operators.retain(|operator| {
                active_watchtowers
                    .iter()
                    .all(|watchtower| garbled_setups.contains(&(*operator, *watchtower)))
            });
            active_watchtowers.retain(|watchtower| {
                active_operators
                    .iter()
                    .all(|operator| garbled_setups.contains(&(*operator, *watchtower)))
            });
            if active_operators.len() == operator_count
                && active_watchtowers.len() == watchtower_count
            {
                break;
            }
        }

        if !active_operators.is_empty() && !active_watchtowers.is_empty() {
            self.active_operators = active_operators;
            self.active_watchtowers = active_watchtowers;
        }

        self.validate()
    }
}

fn validate_canonical_signers(signers: &[XOnlyPublicKey]) -> Result<(), BridgeError> {
    if signers.is_empty() {
        return Err(eyre::eyre!("mock Bridge signers cannot be empty").into());
    }
    for pair in signers.windows(2) {
        if pair[1] <= pair[0] {
            return Err(eyre::eyre!(
                "mock Bridge signers must be strictly ascending: {} follows {}",
                pair[1],
                pair[0]
            )
            .into());
        }
    }
    Ok(())
}

fn validate_unique_keys(label: &str, keys: &[XOnlyPublicKey]) -> Result<(), BridgeError> {
    let mut seen = HashSet::new();
    for key in keys {
        if !seen.insert(*key) {
            return Err(eyre::eyre!("{label} contain duplicate key {key}").into());
        }
    }
    Ok(())
}

fn append_unique(keys: &mut Vec<XOnlyPublicKey>, key: XOnlyPublicKey) {
    if !keys.contains(&key) {
        keys.push(key);
    }
}

/// Applies the `ClementineActors.proveGarbledSetup` transaction checks: one input, a four-item
/// witness spending `expected_script`, and watchtower and operator signatures over the
/// script-path sighash of `source_txout`.
fn verify_circuit_generated_tx(
    tx: &Transaction,
    expected_script: &Script,
    operator_key: XOnlyPublicKey,
    watchtower_key: XOnlyPublicKey,
    source_txout: &TxOut,
) -> Result<(), BridgeError> {
    let [input] = tx.input.as_slice() else {
        return Err(eyre::eyre!("circuit-generated tx must have exactly one input").into());
    };
    let witness = &input.witness;
    if witness.len() != 4 {
        return Err(eyre::eyre!("circuit-generated witness must have 4 items").into());
    }
    if &witness[2] != expected_script.as_bytes() {
        return Err(eyre::eyre!(
            "circuit-generated leaf script does not match mock ClementineActors state"
        )
        .into());
    }
    let (operator_sig, watchtower_sig) =
        extract_completed_circuit_generated_source_signatures(witness)?;
    let leaf_version = ControlBlock::decode(&witness[3])
        .wrap_err("invalid circuit-generated control block")?
        .leaf_version;
    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(source_txout)),
            TapLeafHash::from_script(expected_script, leaf_version),
            TapSighashType::Default,
        )
        .wrap_err("failed to compute circuit-generated sighash")?;
    let message = Message::from(sighash);
    SECP.verify_schnorr(&watchtower_sig, &message, &watchtower_key)
        .wrap_err("invalid watchtower signature on circuit-generated tx")?;
    SECP.verify_schnorr(&operator_sig, &message, &operator_key)
        .wrap_err("invalid operator signature on circuit-generated tx")?;
    Ok(())
}

pub struct MockCitreaStorage {
    #[allow(dead_code)]
    name: String,
    deposits: Vec<Deposit>,
    num_deposits: u32,
    withdrawals: Vec<Withdrawal>,
    latest_bridge_update_height: Option<u64>,
    latest_lcp_height: Option<u64>,
    lcp_available: bool,
    contract_state: Option<MockCitreaContractState>,
    garbled_setups: HashSet<(XOnlyPublicKey, XOnlyPublicKey)>,
}

impl MockCitreaStorage {
    pub fn new(name: String) -> Self {
        Self {
            name,
            deposits: vec![],
            num_deposits: 0,
            withdrawals: vec![],
            latest_bridge_update_height: None,
            latest_lcp_height: None,
            lcp_available: true,
            contract_state: None,
            garbled_setups: HashSet::new(),
        }
    }

    /// Records a Bridge update while requiring mock state changes to follow L1 order.
    fn record_bridge_update(&mut self, height: u64) {
        assert!(
            self.latest_bridge_update_height
                .is_none_or(|latest_height| height >= latest_height),
            "mock Bridge update at height {height} precedes latest update height {:?}",
            self.latest_bridge_update_height
        );
        self.latest_bridge_update_height = Some(height);
    }

    /// Materializes the mock Bridge and ClementineActors slots written by the requested L2 height.
    fn storage_values_at(&self, height: u64) -> HashMap<([u8; 20], [u8; 32]), U256> {
        let bridge: EvmAddress = BRIDGE_CONTRACT_ADDRESS
            .parse()
            .expect("hardcoded Bridge address must be valid");
        let bridge = bridge.into_array();
        let actors: EvmAddress = E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS
            .parse()
            .expect("hardcoded ClementineActors address must be valid");
        let actors = actors.into_array();

        let mut values = HashMap::new();
        for deposit in self
            .deposits
            .iter()
            .filter(|deposit| deposit.height <= height)
        {
            let move_txid = deposit.move_txid.to_byte_array();
            values.insert(
                (bridge, deposit_storage_key(deposit.idx)),
                U256::from_be_bytes(move_txid),
            );
            values.insert(
                (bridge, deposit_txid_to_index_storage_key(move_txid)),
                U256::from(deposit.idx) + U256::from(1),
            );
        }
        for withdrawal in self
            .withdrawals
            .iter()
            .filter(|withdrawal| withdrawal.height <= height)
        {
            values.insert(
                (bridge, withdrawal_txid_storage_key(withdrawal.idx)),
                U256::from_be_bytes(withdrawal.utxo.txid.to_byte_array()),
            );
            let mut encoded_vout = [0_u8; 32];
            encoded_vout[28..].copy_from_slice(&withdrawal.utxo.vout.to_le_bytes());
            values.insert(
                (bridge, withdrawal_vout_storage_key(withdrawal.idx)),
                U256::from_be_bytes(encoded_vout),
            );
        }
        if let Some(contract_state) = &self.contract_state {
            for (operator_key, outpoint) in &contract_state.operator_collaterals {
                let mut encoded = Vec::with_capacity(36);
                outpoint
                    .consensus_encode(&mut encoded)
                    .expect("OutPoint consensus encoding into Vec cannot fail");
                let [len_key, data0_key, data1_key] =
                    operator_collateral_storage_keys(operator_key.serialize());
                values.insert((actors, len_key), U256::from(36 * 2 + 1));
                let data0: [u8; 32] = encoded[..32].try_into().expect("32-byte txid");
                values.insert((actors, data0_key), U256::from_be_bytes(data0));
                let mut data1 = [0_u8; 32];
                data1[..4].copy_from_slice(&encoded[32..36]);
                let data1_u256 = U256::from_be_bytes(data1);
                if data1_u256 != U256::ZERO {
                    values.insert((actors, data1_key), data1_u256);
                }
            }
        }
        values
    }
}

/// Builds the same JMT representation consumed by production proof verification.
fn mock_storage_tree(
    values: &HashMap<([u8; 20], [u8; 32]), U256>,
) -> Result<(jmt::mock::MockTreeStore, jmt::RootHash), BridgeError> {
    let store = jmt::mock::MockTreeStore::default();
    let tree = jmt::JellyfishMerkleTree::<_, sha2::Sha256>::new(&store);
    let (root, batch) = tree
        .put_value_set(
            values.iter().map(|((address, key), value)| {
                (
                    citrea_storage_key_hash_for_address(*address, *key),
                    Some(value.as_le_bytes().to_vec()),
                )
            }),
            0,
        )
        .map_err(|error| eyre::eyre!("failed to build mock Citrea storage tree: {error:?}"))?;
    store
        .write_tree_update_batch(batch)
        .map_err(|error| eyre::eyre!("failed to write mock Citrea storage tree: {error:?}"))?;
    Ok((store, root))
}

type SharedMockCitreaStorage = Arc<RwLock<MockCitreaStorage>>;
type MockCitreaStorageRegistry = HashMap<String, Weak<RwLock<MockCitreaStorage>>>;

static MOCK_CITREA_GLOBAL: LazyLock<Mutex<MockCitreaStorageRegistry>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A mock implementation of the CitreaClientTrait. This implementation is used
/// for testing purposes and will generate dummy values. Don't use this in
/// citrea-e2e tests, use the real client.
#[derive(Clone)]
pub struct MockCitreaClient {
    storage: SharedMockCitreaStorage,
}

impl std::fmt::Debug for MockCitreaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MockCitreaClient")
    }
}

impl MockCitreaClient {
    /// A snapshot of the mock contract state; fails before it is initialized.
    async fn contract_state(&self) -> Result<MockCitreaContractState, BridgeError> {
        self.storage
            .read()
            .await
            .contract_state
            .clone()
            .ok_or_else(|| eyre::eyre!("Mock Citrea contract state is not initialized").into())
    }

    /// Connects to the mock Citrea database that `config.citrea_rpc_url` names.
    pub async fn from_config(config: &crate::config::BridgeConfig) -> Result<Self, BridgeError> {
        <Self as CitreaClientT>::new(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            None,
            config.citrea_request_timeout,
            config.citrea_max_fee_per_gas,
        )
        .await
    }

    pub async fn set_contract_state(
        &mut self,
        contract_state: MockCitreaContractState,
    ) -> Result<(), BridgeError> {
        contract_state.validate()?;
        self.storage.write().await.contract_state = Some(contract_state);
        Ok(())
    }

    pub async fn set_contract_state_from_deposit_data(
        &mut self,
        deposit_data: &DepositData,
        active_operators: Vec<XOnlyPublicKey>,
    ) -> Result<(), BridgeError> {
        let mut storage = self.storage.write().await;
        match storage.contract_state.as_mut() {
            Some(contract_state) => {
                contract_state.set_deposit_contract_data(deposit_data, active_operators)?;
            }
            None => {
                let mut contract_state =
                    MockCitreaContractState::from_deposit_data(deposit_data, vec![]);
                contract_state.set_deposit_contract_data(deposit_data, active_operators)?;
                storage.contract_state = Some(contract_state);
            }
        };
        Ok(())
    }
}

#[async_trait]
impl CitreaClientT for MockCitreaClient {
    #[cfg(test)]
    async fn set_test_contract_state_from_deposit_data(
        citrea_rpc_url: String,
        light_client_prover_url: String,
        chain_id: u32,
        timeout: Option<Duration>,
        deposit_data: &DepositData,
        active_operators: Vec<XOnlyPublicKey>,
    ) -> Result<(), BridgeError> {
        let mut client = Self::new(
            citrea_rpc_url,
            light_client_prover_url,
            chain_id,
            None,
            timeout,
            DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI,
        )
        .await?;
        client
            .set_contract_state_from_deposit_data(deposit_data, active_operators)
            .await?;
        Ok(())
    }

    #[cfg(test)]
    async fn set_test_clementine_actor_set(
        citrea_rpc_url: String,
        light_client_prover_url: String,
        chain_id: u32,
        timeout: Option<Duration>,
        actor_set: TestClementineActorSet,
    ) -> Result<(), BridgeError> {
        let client = Self::new(
            citrea_rpc_url,
            light_client_prover_url,
            chain_id,
            None,
            timeout,
            DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI,
        )
        .await?;
        let mut storage = client.storage.write().await;
        match storage.contract_state.as_mut() {
            Some(contract_state) => contract_state.set_actor_candidates(actor_set)?,
            None => {
                storage.contract_state = Some(MockCitreaContractState::from_actor_set(actor_set)?)
            }
        }
        Ok(())
    }

    fn actors_contract_address(&self) -> EvmAddress {
        E2E_CLEMENTINE_ACTORS_CONTRACT_ADDRESS
            .parse()
            .expect("e2e ClementineActors address must be valid")
    }

    async fn get_raw_storage_proofs(
        &self,
        contract_address: EvmAddress,
        l2_height: u64,
        storage_keys: Vec<[u8; 32]>,
    ) -> Result<Vec<CitreaStorageProof>, BridgeError> {
        let address = contract_address.into_array();
        let values = self.storage.read().await.storage_values_at(l2_height);
        let (store, _) = mock_storage_tree(&values)?;
        let tree = jmt::JellyfishMerkleTree::<_, sha2::Sha256>::new(&store);
        storage_keys
            .into_iter()
            .map(|key| {
                let value = values.get(&(address, key)).copied().unwrap_or(U256::ZERO);
                let (_, proof) = tree
                    .get_with_proof(citrea_storage_key_hash_for_address(address, key), 0)
                    .map_err(|error| {
                        eyre::eyre!("failed to build mock Citrea storage proof: {error:?}")
                    })?;
                let marker = if values.contains_key(&(address, key)) {
                    b"y"
                } else {
                    b"n"
                };
                Ok(CitreaStorageProof {
                    key,
                    value,
                    proof: vec![
                        Bytes::from(
                            borsh::to_vec(&proof)
                                .wrap_err("failed to encode mock Citrea storage proof")?,
                        ),
                        Bytes::copy_from_slice(marker),
                    ],
                })
            })
            .collect()
    }

    /// Connects a database with the given URL which is stored in
    /// `citrea_rpc_url`. Other parameters are dumped.
    async fn new(
        citrea_rpc_url: String,
        _light_client_prover_url: String,
        _chain_id: u32,
        _secret_key: Option<PrivateKeySigner>,
        _timeout: Option<Duration>,
        _max_fee_per_gas: u128,
    ) -> Result<Self, BridgeError> {
        tracing::info!(
            "Using the mock Citrea client ({citrea_rpc_url}), beware that data returned from this client is not real"
        );
        if citrea_rpc_url.is_empty() {
            return Err(eyre::eyre!(
                "citrea_rpc_url is empty, please use create_mock_citrea_database to create a mock citrea client"
            )
            .into());
        }

        let mut global = MOCK_CITREA_GLOBAL.lock().await;
        if let Some(storage) = global.get(&citrea_rpc_url) {
            let storage = storage
                .upgrade()
                .expect("Mock Citrea storage dropped while its URL remains registered");
            return Ok(MockCitreaClient { storage });
        }

        let storage = Arc::new(RwLock::new(MockCitreaStorage::new(citrea_rpc_url.clone())));
        global.insert(citrea_rpc_url, Arc::downgrade(&storage));
        Ok(MockCitreaClient { storage })
    }

    async fn get_light_client_receipt(
        &self,
        l1_height: u64,
        l1_block_hash: BlockHash,
    ) -> Result<Option<Receipt>, BridgeError> {
        let storage_values = {
            let storage = self.storage.read().await;
            if !storage.lcp_available {
                return Err(eyre::eyre!("mock Citrea LCP is unavailable").into());
            }
            if storage
                .latest_lcp_height
                .is_some_and(|latest| l1_height > latest)
            {
                return Ok(None);
            }
            storage.storage_values_at(l1_height)
        };

        let l2_state_root = mock_storage_tree(&storage_values)?.1 .0;

        let output = LightClientCircuitOutput {
            l2_state_root,
            lcp_state_root: [0_u8; 32],
            light_client_proof_method_id: REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion,
            latest_da_state: LatestDaState {
                block_hash: l1_block_hash.to_byte_array(),
                block_height: l1_height,
                ..Default::default()
            },
            last_l2_height: l1_height,
            last_sequencer_commitment_index: 0,
        };
        let journal = borsh::to_vec(&output).wrap_err("Couldn't encode mock LCP output")?;
        Ok(Some(Receipt::mock(
            REGTEST_LIGHT_CLIENT_PROGRAM_KEY.recursion,
            journal,
        )))
    }

    async fn get_last_scanned_l1_height(&self) -> Result<u64, BridgeError> {
        let storage = self.storage.read().await;
        if !storage.lcp_available {
            return Err(eyre::eyre!("mock Citrea LCP is unavailable").into());
        }
        Ok(storage.latest_lcp_height.unwrap_or(u64::MAX))
    }

    async fn is_lcp_unavailable(&self) -> bool {
        !self.storage.read().await.lcp_available
    }

    async fn validate_deposit_contract_state(
        &self,
        deposit_data: &DepositData,
    ) -> Result<(), BridgeError> {
        let contract_state = self.contract_state().await?;

        if contract_state.signing_paused {
            return Err(eyre::eyre!("Mock ClementineActors signing is paused").into());
        }
        if contract_state.bridge_version != deposit_data.bridge_version {
            return Err(eyre::eyre!(
                "deposit bridge version does not match mock ClementineActors: contract={}, deposit={}",
                contract_state.bridge_version,
                deposit_data.bridge_version
            )
            .into());
        }
        if contract_state.security_council != deposit_data.security_council {
            return Err(eyre::eyre!(
                "deposit security council does not match mock ClementineActors: contract={:?}, deposit={:?}",
                contract_state.security_council,
                deposit_data.security_council
            )
            .into());
        }

        let contract_signers = &contract_state.signers;
        let deposit_signers = deposit_data.get_signer_xonly_pks();
        if contract_signers != &deposit_signers {
            return Err(eyre::eyre!(
                "deposit signer order does not match mock Bridge signers: contract={contract_signers:?}, deposit={deposit_signers:?}"
            )
            .into());
        }

        contract_state.validate()
    }

    async fn get_signers(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let contract_state = self.contract_state().await?;
        contract_state.validate()?;
        Ok(contract_state.signers)
    }

    async fn get_active_operators(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let contract_state = self.contract_state().await?;
        contract_state.validate()?;
        Ok(contract_state.active_operators)
    }

    async fn get_registered_keys(&self) -> Result<Vec<XOnlyPublicKey>, BridgeError> {
        let contract_state = self.contract_state().await?;
        Ok(contract_state
            .signers
            .iter()
            .chain(&contract_state.candidate_operators)
            .chain(&contract_state.candidate_watchtowers)
            .copied()
            .collect())
    }

    async fn find_operator_collateral(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<Option<OutPoint>, BridgeError> {
        let storage = self.storage.read().await;
        Ok(storage
            .contract_state
            .as_ref()
            .and_then(|state| state.operator_collaterals.get(&operator_key).copied()))
    }

    async fn validate_eligible_operator(
        &self,
        operator_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let contract_state = self.contract_state().await?;
        contract_state.validate_eligible_operator(operator_key)
    }

    async fn validate_eligible_watchtower(
        &self,
        watchtower_key: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        let contract_state = self.contract_state().await?;
        contract_state.validate_eligible_watchtower(watchtower_key)
    }

    async fn get_security_council(&self) -> Result<SecurityCouncil, BridgeError> {
        let contract_state = self.contract_state().await?;
        Ok(contract_state.security_council)
    }

    async fn next_nonce(&self) -> Result<u64, BridgeError> {
        Ok(0)
    }

    async fn prove_garbled_setup(
        &self,
        completed_circuit_generated_tx: &Transaction,
        operator_key: XOnlyPublicKey,
        watchtower_key: XOnlyPublicKey,
        source_txout: &TxOut,
        _nonce: Option<u64>,
    ) -> Result<bool, BridgeError> {
        let mut storage = self.storage.write().await;
        let contract_state = storage
            .contract_state
            .as_mut()
            .ok_or_else(|| eyre::eyre!("Mock Citrea contract state is not initialized"))?;
        contract_state.validate_eligible_operator(operator_key)?;
        contract_state.validate_eligible_watchtower(watchtower_key)?;
        let registered = contract_state
            .operator_collaterals
            .get(&operator_key)
            .copied()
            .ok_or_else(|| {
                eyre::eyre!(
                    "mock ClementineActors has no collateral outpoint for operator {operator_key}"
                )
            })?;
        let expected_script = challenge_path_source_script(
            contract_state.bridge_version,
            registered,
            operator_key,
            watchtower_key,
            &contract_state.security_council,
        )
        .to_script_buf();
        verify_circuit_generated_tx(
            completed_circuit_generated_tx,
            &expected_script,
            operator_key,
            watchtower_key,
            source_txout,
        )?;
        let newly_proven = storage
            .garbled_setups
            .insert((operator_key, watchtower_key));
        let garbled_setups = storage.garbled_setups.clone();
        storage
            .contract_state
            .as_mut()
            .expect("mock contract state was just checked")
            .activate_proven_actor_subset(&garbled_setups)?;
        Ok(newly_proven)
    }

    async fn get_current_l2_block_height(&self) -> Result<u32, BridgeError> {
        Ok(0)
    }
}

impl MockCitreaClient {
    /// Makes mock LCP RPC methods succeed or return an availability error.
    pub async fn set_lcp_available(&self, available: bool) {
        self.storage.write().await.lcp_available = available;
    }

    /// Limits mock LCP availability to checkpoints at or below `height`.
    pub async fn set_latest_lcp_height(&self, height: u64) {
        self.storage.write().await.latest_lcp_height = Some(height);
    }

    /// Disables a watchtower in the mock ClementineActors state.
    pub async fn disable_watchtower(&self, watchtower: XOnlyPublicKey) -> Result<(), BridgeError> {
        let mut storage = self.storage.write().await;
        let contract_state = storage
            .contract_state
            .as_mut()
            .ok_or_else(|| eyre::eyre!("Mock Citrea contract state is not initialized"))?;
        contract_state
            .active_watchtowers
            .retain(|key| *key != watchtower);
        append_unique(&mut contract_state.disabled_watchtowers, watchtower);
        contract_state.validate()
    }

    /// Pushes a deposit move txid to the given height.
    pub async fn insert_deposit_move_txid(&mut self, height: u64, txid: Txid) {
        let mut storage = self.storage.write().await;
        storage.record_bridge_update(height);
        let idx = storage.num_deposits;
        storage.num_deposits = storage
            .num_deposits
            .checked_add(1)
            .expect("mock Bridge deposit index overflow");

        tracing::debug!("Inserting deposit move txid {txid:?} at height {height} with index {idx}");
        storage.deposits.push(Deposit {
            idx,
            height,
            move_txid: txid,
        });
    }

    /// Registers a replacement move txid for an existing deposit index at the given height,
    /// modelling the Bridge's overwrite of `depositTxIds[idx]` while the superseded move's
    /// append-only reverse mapping stays intact.
    pub async fn replace_deposit_move_txid(&mut self, height: u64, idx: u32, txid: Txid) {
        let mut storage = self.storage.write().await;
        storage.record_bridge_update(height);
        assert!(
            storage
                .deposits
                .iter()
                .any(|deposit| deposit.idx == idx && deposit.height <= height),
            "replacement move txid at index {idx} must follow an earlier deposit"
        );

        tracing::debug!(
            "Replacing deposit move txid at index {idx} with {txid:?} at height {height}"
        );
        storage.deposits.push(Deposit {
            idx,
            height,
            move_txid: txid,
        });
    }

    /// Pushes a withdrawal utxo and its index to the given height.
    pub async fn insert_withdrawal_utxo(&mut self, height: u64, utxo: OutPoint) {
        let mut storage = self.storage.write().await;
        storage.record_bridge_update(height);
        let idx = storage.withdrawals.len() as u32;

        tracing::debug!("Inserting withdrawal utxo {utxo:?} at height {height} with index {idx}");
        storage.withdrawals.push(Withdrawal { idx, height, utxo });
    }
}

#[cfg(test)]
mod actor_state_tests {
    use super::*;
    use clementine_primitives::SECP;

    fn xonly(byte: u8) -> XOnlyPublicKey {
        bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32])
            .expect("test secret key should be valid")
            .x_only_public_key(&SECP)
            .0
    }

    fn security_council() -> SecurityCouncil {
        SecurityCouncil::new(vec![xonly(9)], 1).expect("valid security council")
    }

    #[test]
    fn mock_candidates_are_not_active_until_setup_is_proven() {
        let operator_0 = xonly(1);
        let operator_1 = xonly(2);
        let watchtower_0 = xonly(3);
        let watchtower_1 = xonly(4);
        let mut state = MockCitreaContractState::new(
            0,
            security_council(),
            vec![xonly(8)],
            vec![operator_0, operator_1],
            vec![watchtower_0, watchtower_1],
        );

        assert!(state.active_operators.is_empty());
        assert!(state.active_watchtowers.is_empty());
        state.validate_eligible_operator(operator_0).unwrap();
        state.validate_eligible_watchtower(watchtower_0).unwrap();

        let garbled_setups =
            HashSet::from([(operator_0, watchtower_0), (operator_1, watchtower_0)]);
        state.activate_proven_actor_subset(&garbled_setups).unwrap();

        assert_eq!(state.active_operators, vec![operator_0, operator_1]);
        assert_eq!(state.active_watchtowers, vec![watchtower_0]);
    }

    #[test]
    fn mock_disabled_candidates_do_not_validate_or_activate() {
        let operator_0 = xonly(1);
        let operator_1 = xonly(2);
        let watchtower = xonly(3);
        let mut state = MockCitreaContractState::new(
            0,
            security_council(),
            vec![xonly(8)],
            vec![operator_0, operator_1],
            vec![watchtower],
        );
        state.disabled_operators.push(operator_0);

        assert!(state.validate_eligible_operator(operator_0).is_err());
        let garbled_setups = HashSet::from([(operator_0, watchtower), (operator_1, watchtower)]);
        state.activate_proven_actor_subset(&garbled_setups).unwrap();

        assert_eq!(state.active_operators, vec![operator_1]);
        assert_eq!(state.active_watchtowers, vec![watchtower]);
    }

    #[tokio::test]
    async fn set_test_clementine_actor_set_stores_collaterals_on_first_init() {
        let operator = xonly(1);
        let collateral = OutPoint::new(Txid::from_byte_array([9; 32]), 1);
        let url = format!(
            "mock://set-test-clementine-actor-set-collaterals-{}",
            std::thread::current().name().unwrap_or("unnamed")
        );
        let client = MockCitreaClient::new(
            url.clone(),
            "unused".into(),
            1,
            None,
            None,
            DEFAULT_CITREA_MAX_FEE_PER_GAS_WEI,
        )
        .await
        .unwrap();
        MockCitreaClient::set_test_clementine_actor_set(
            url,
            "unused".into(),
            1,
            None,
            TestClementineActorSet {
                bridge_version: 0,
                security_council: security_council(),
                signers: vec![xonly(8)],
                candidate_operators: vec![operator],
                operator_collaterals: vec![(operator, collateral)],
                candidate_watchtowers: vec![xonly(3)],
            },
        )
        .await
        .unwrap();
        assert_eq!(
            client.get_operator_collateral(operator).await.unwrap(),
            collateral
        );
    }
}
