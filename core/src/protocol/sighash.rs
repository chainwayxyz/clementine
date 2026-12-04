//! # Sighash Builder
//!
//! This module provides functions and types for constructing signature hashes (sighashes) for the transactions in the Clementine bridge protocol.
//! Sighash is the message that is signed by the private key of the signer.
//!
//! ## Responsibilities
//!
//! - Calculate the number of required signatures for various protocol roles and transaction types.
//! - Generate ordered sighash sets for all protocol-required signatures for a deposit, for both signers and operators.
//! - Provide types for tracking signature requirements and spend paths.
//!
//! ## Key Types for Signatures
//!
//! - [`TapTweakData`] - Describes the spend path (key or script) and any required tweak data.
//!
//! For more on sighash types, see: <https://developer.bitcoin.org/devguide/transactions.html?highlight=sighash#signature-hash-types>

use crate::config::BridgeConfig;
use crate::protocol::create::BatchName;
use crate::protocol::deposit::DepositData;
use crate::protocol::ids::{KickoffId, TransactionType};
use crate::protocol::tx::kickoff::KickoffInput;
use crate::protocol::tx::reimburse::ReimburseInput;
use crate::protocol::{
    build_batch, build_batch_cached, ChallengePathBuildData, GarblingSetupBuildContext,
    KickoffSharedContext, OperatorBuildData, SigningSighash, TxCache, TxCacheExt,
};
use crate::protocol::{signed_kickoff_count, signed_kickoff_ids};
use bitcoin::{OutPoint, Txid};
use clementine_errors::BridgeError;
use clementine_extended_rpc::Spender;
use std::collections::BTreeMap;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct SetupSignatureSighash {
    pub txid: bitcoin::Txid,
    pub vin: u32,
    pub signing_sighash: SigningSighash,
}

fn collect_setup_actor_sighashes(
    txhandlers: &BTreeMap<TransactionType, crate::protocol::TxHandler>,
    actor_xonly_pk: bitcoin::XOnlyPublicKey,
) -> Result<Vec<SetupSignatureSighash>, BridgeError> {
    let mut sighashes = Vec::new();
    for txhandler in txhandlers.values() {
        for vin in 0..txhandler.input_count() {
            let input = txhandler.input_for_index(vin)?;
            let actor_signs = txhandler
                .signature_keys_for_input(input)?
                .is_some_and(|signers| signers.keys.contains(&actor_xonly_pk));
            if !actor_signs {
                continue;
            }
            let signing_sighash = txhandler.signing_sighash_for_input(input)?;
            sighashes.push(SetupSignatureSighash {
                txid: txhandler.txid(),
                vin: vin as u32,
                signing_sighash,
            });
        }
    }
    Ok(sighashes)
}

fn create_setup_sighashes(
    paramset: &'static crate::config::protocol::ProtocolParamset,
    challenge_path: ChallengePathBuildData,
    batch: BatchName,
    actor_xonly_pk: bitcoin::XOnlyPublicKey,
) -> Result<Vec<SetupSignatureSighash>, BridgeError> {
    let mut ctx = GarblingSetupBuildContext::new(paramset, challenge_path);
    collect_setup_actor_sighashes(&build_batch(&mut ctx, &batch)?, actor_xonly_pk)
}

pub fn create_operator_setup_sighashes(
    paramset: &'static crate::config::protocol::ProtocolParamset,
    challenge_path: ChallengePathBuildData,
) -> Result<Vec<SetupSignatureSighash>, BridgeError> {
    let operator_xonly_pk = challenge_path.participating_operator.xonly_pk;
    create_setup_sighashes(
        paramset,
        challenge_path,
        BatchName::SetupOperatorRequested,
        operator_xonly_pk,
    )
}

pub fn create_watchtower_setup_sighashes(
    paramset: &'static crate::config::protocol::ProtocolParamset,
    challenge_path: ChallengePathBuildData,
) -> Result<Vec<SetupSignatureSighash>, BridgeError> {
    let watchtower_xonly_pk = challenge_path.participating_watchtower.xonly_pk;
    create_setup_sighashes(
        paramset,
        challenge_path,
        BatchName::SetupWatchtowerRequested,
        watchtower_xonly_pk,
    )
}

impl BridgeConfig {
    pub fn get_num_required_signer_sigs_for_operator(&self) -> usize {
        signed_kickoff_count(self.protocol_paramset())
    }

    /// Returns the total number of signer signatures in one operator bundle.
    pub fn get_num_required_total_signer_sigs_for_operator(
        &self,
        deposit_data: &DepositData,
    ) -> usize {
        self.get_num_required_signer_sigs_for_operator() * deposit_data.get_num_signers()
    }
}

/// information about the spend path that is needed to sign the utxo.
pub use clementine_primitives::TapTweakData;

/// One deposit-signed kickoff: the Reimburse sighash the signers sign, and the canonical
/// kickoff that sighash commits to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignedKickoff {
    pub kickoff_id: KickoffId,
    /// Signer sighash of `Reimburse(kickoff_id)`'s deposit input.
    pub reimburse_sighash: SigningSighash,
    /// Round or extended-round output the kickoff spends.
    pub connector: OutPoint,
    /// Canonical kickoff txid. Reimburse commits to it.
    pub txid: Txid,
}

impl SignedKickoff {
    /// Whether this kickoff's own canonical txid is the confirmed or mempool spender of its
    /// connector.
    pub(crate) fn is_seen(&self, spenders: &HashMap<OutPoint, Spender>) -> bool {
        spenders.get(&self.connector).map(Spender::txid) == Some(self.txid)
    }
}

/// Signer-signed kickoffs for one operator/deposit pair, in signature-stream order.
///
/// See [clementine whitepaper](https://citrea.xyz/clementine_whitepaper.pdf) for details on the transactions.
///
/// The order is every regular kickoff, then the selected extended kickoffs, per round.
/// Only the `SIGHASH_NONE` Reimburse input is hashed, so the reimbursement output is built
/// unspendable and every node gets the same sighashes wherever the operator is actually paid.
pub(crate) fn create_signed_kickoffs(
    config: &BridgeConfig,
    deposit_data: DepositData,
    operator: OperatorBuildData,
) -> Result<Vec<SignedKickoff>, BridgeError> {
    let paramset = config.protocol_paramset();
    let operator_xonly_pk = operator.xonly_pk();
    let mut kickoff_shared = KickoffSharedContext::for_deposit(
        paramset,
        operator.for_output_independent_sighashes(),
        deposit_data.clone(),
    )?;

    let mut cache = TxCache::new();
    let txhandlers = build_batch_cached(
        &mut kickoff_shared,
        &BatchName::DepositSignerRequested,
        &mut cache,
    )?;

    let expected_ids = signed_kickoff_ids(
        paramset,
        deposit_data.get_deposit_outpoint(),
        operator_xonly_pk,
    );
    let mut kickoffs = Vec::with_capacity(txhandlers.len());
    for (tx_type, txhandler) in &txhandlers {
        let &TransactionType::Reimburse(kickoff_id) = tx_type else {
            return Err(eyre::eyre!(
                "deposit signer batch contained unexpected transaction {tx_type:?}"
            )
            .into());
        };
        let kickoff = cache.get_required(TransactionType::Kickoff(kickoff_id))?;
        kickoffs.push(SignedKickoff {
            kickoff_id,
            reimburse_sighash: txhandler
                .signing_sighash_for_input(ReimburseInput::DepositInMove)?,
            connector: *kickoff
                .spendable_for_input(KickoffInput::Round)?
                .get_prev_outpoint(),
            txid: kickoff.txid(),
        });
    }

    if !kickoffs
        .iter()
        .map(|kickoff| kickoff.kickoff_id)
        .eq(expected_ids.into_keys())
    {
        return Err(eyre::eyre!("built signer sighashes do not match signed kickoff IDs").into());
    }

    Ok(kickoffs)
}

#[cfg(test)]
mod bridge_contract_change_tests {
    use super::*;
    use crate::garbled_setup::{
        protocol::{
            Digest, GarbledSetupIdentity, GarbledSetupParticipantRole, SourceBoundGarbledSetup,
        },
        state::{messages::SetupPayloadVariant, GarbledState, PersistedSetupEntropy},
    };
    use crate::{
        actor::Actor,
        database::Database,
        protocol::create::{all_slashes, operator_freeze_spends},
        protocol::deposit::{
            canonicalize_signers, BaseDepositData, DepositInfo, DepositType, OperatorData,
        },
        protocol::ids::{RoundIdx, TransactionType},
        protocol::{BuildContextView, RoundBuildContext, TxCache, TxCacheExt},
        test::common::citrea::MockCitreaClient,
        test::common::{
            create_actors, create_regtest_rpc, create_test_config_with_thread_name,
            get_deposit_address, run_single_deposit,
            setup_aggregator_with_source_confirmation_retry, test_actors::TestActors,
            test_security_council,
        },
    };
    use bincode;
    use bitcoin::hashes::{sha256, Hash, HashEngine};
    use bitcoin::{Block, BlockHash, Txid, XOnlyPublicKey};
    use bitcoincore_rpc::RpcApi;
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use clementine_primitives::{EVMAddress, SECP};
    use std::fs::File;

    pub const DEPOSIT_STATE_FILE_PATH: &str = "src/test/data/deposit_state.bincode";

    fn fixture_wallet_funding_blocks(config: &BridgeConfig) -> u64 {
        // Coinbase maturity plus finality so the fixture chain can spend and HCP can start.
        101 + u64::from(config.finality_depth.get())
    }

    fn assert_bridge_contract_fixture_actor_counts(config: &BridgeConfig) {
        assert_eq!(
            config.test_params.all_signers_secret_keys.len(),
            2,
            "bridge contract fixture expects two default signers"
        );
        assert_eq!(
            config.test_params.all_watchtower_secret_keys.len(),
            2,
            "bridge contract fixture expects two default watchtowers"
        );
        assert_eq!(
            config.test_params.all_operators_secret_keys.len(),
            2,
            "bridge contract fixture expects two default operators"
        );
    }

    fn secret_keys_to_xonly_pks(
        secret_keys: &[bitcoin::secp256k1::SecretKey],
    ) -> Vec<XOnlyPublicKey> {
        secret_keys
            .iter()
            .map(|sk| sk.x_only_public_key(&SECP).0)
            .collect()
    }

    fn collect_operator_configs(actors: &TestActors<MockCitreaClient>) -> Vec<BridgeConfig> {
        (0..actors.get_num_operators())
            .map(|operator_idx| {
                actors
                    .get_operator_by_index(operator_idx)
                    .expect("operator should exist")
                    .config
                    .clone()
            })
            .collect()
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct SignerSighashHashes {
        signer_sighash_hash: sha256::Hash,
        kickoff_txid_hash: sha256::Hash,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct SetupEntropyFixture {
        operator_index: usize,
        watchtower_index: usize,
        source_outpoint: bitcoin::OutPoint,
        operator_entropy: [u8; 32],
        watchtower_entropy: [u8; 32],
    }

    #[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
    struct GarbledSetupPayloadHashFixture {
        operator_index: usize,
        watchtower_index: usize,
        operator_garbled_commitment_hash: Digest,
        watchtower_challenge_hash: Digest,
        operator_garbled_response_hash: Digest,
        watchtower_assert_presignatures_hash: Digest,
    }

    /// Replay inputs and expected transaction outputs generated by
    /// `generate_deposit_state()`.
    ///
    /// `blocks` intentionally stop before setup/deposit replay spends the source
    /// and deposit UTXOs. The test loads this pre-replay chain, reruns setup,
    /// then reruns the deposit.
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct DepositChainState {
        blocks: Vec<Block>,
        deposit_info: DepositInfo,
        deposit_blockhash: BlockHash,
        move_txid: Txid,
        operators: Vec<OperatorData>,
        setup_entropies: Vec<SetupEntropyFixture>,
        garbled_setup_payload_hashes: Vec<GarbledSetupPayloadHashFixture>,
        kickoff_stream_txid_hash: sha256::Hash,
        signer_sighash_hash: sha256::Hash,
        round_txid_hash: sha256::Hash,
        challenge_path_tx_hash: sha256::Hash,
    }

    async fn collect_chain_blocks(rpc: &ExtendedBitcoinRpc) -> Vec<Block> {
        let height = rpc
            .get_current_chain_height()
            .await
            .expect("current chain height should be available");
        let mut blocks = Vec::new();
        for i in 1..=height {
            let (blockhash, _) = rpc
                .get_block_info_by_height(i as u64)
                .await
                .expect("block info should be available");
            let block = rpc
                .get_block(&blockhash)
                .await
                .expect("block should be available");
            blocks.push(block);
        }
        blocks
    }

    fn fixture_setup_identity(
        config: &BridgeConfig,
        operator: &OperatorData,
        watchtower_xonly_pk: XOnlyPublicKey,
    ) -> GarbledSetupIdentity {
        GarbledSetupIdentity::new(
            config.protocol_paramset().bridge_version,
            operator.xonly_pk,
            watchtower_xonly_pk,
            operator.collateral_funding_outpoint,
            test_security_council(config),
        )
    }

    /// Loads one participant's completed fixture setup.
    async fn fixture_setup_state(
        participant_config: &BridgeConfig,
        db: &Database,
        bridge_version: u16,
        operator_xonly_pk: XOnlyPublicKey,
        watchtower_xonly_pk: XOnlyPublicKey,
    ) -> GarbledState {
        db.get_garbled_setup_state_for_identity(
            None,
            bridge_version,
            &participant_config.security_council,
            operator_xonly_pk,
            watchtower_xonly_pk,
        )
        .await
        .expect("fixture setup state query should succeed")
        .expect("fixture setup state should exist")
    }

    async fn collect_fixture_setup_entropies(
        config: &BridgeConfig,
        actors: &TestActors<MockCitreaClient>,
        operators: &[OperatorData],
        watchtower_xonly_pks: &[XOnlyPublicKey],
    ) -> Vec<SetupEntropyFixture> {
        let bridge_version = config.protocol_paramset().bridge_version;
        let mut fixtures = Vec::new();

        for (operator_index, operator) in operators.iter().enumerate() {
            let operator_actor = actors
                .get_operator_by_index(operator_index)
                .expect("fixture operator should exist");
            let operator_db = Database::new(&operator_actor.config)
                .await
                .expect("operator database should initialize");

            for (watchtower_index, watchtower_xonly_pk) in watchtower_xonly_pks.iter().enumerate() {
                let watchtower_actor = actors
                    .get_watchtower_by_index(watchtower_index)
                    .expect("fixture watchtower should exist");
                let watchtower_db = Database::new(&watchtower_actor.config)
                    .await
                    .expect("watchtower database should initialize");
                let operator_state = fixture_setup_state(
                    &operator_actor.config,
                    &operator_db,
                    bridge_version,
                    operator.xonly_pk,
                    *watchtower_xonly_pk,
                )
                .await;
                let watchtower_state = fixture_setup_state(
                    &watchtower_actor.config,
                    &watchtower_db,
                    bridge_version,
                    operator.xonly_pk,
                    *watchtower_xonly_pk,
                )
                .await;
                assert_eq!(
                    operator_state.source_outpoint(),
                    watchtower_state.source_outpoint()
                );
                fixtures.push(SetupEntropyFixture {
                    operator_index,
                    watchtower_index,
                    source_outpoint: *operator_state.source_outpoint(),
                    operator_entropy: *operator_state.setup_entropy().as_bytes(),
                    watchtower_entropy: *watchtower_state.setup_entropy().as_bytes(),
                });
            }
        }
        fixtures
    }

    async fn fixture_setup_payload_hash(
        db: &Database,
        source_outpoint: bitcoin::OutPoint,
        variant: SetupPayloadVariant,
    ) -> Digest {
        db.get_garbled_setup_payload_hash(None, source_outpoint, variant)
            .await
            .expect("fixture setup payload hash query should succeed")
            .unwrap_or_else(|| {
                panic!(
                    "fixture setup should contain {} payload metadata",
                    variant.as_str()
                )
            })
    }

    /// Collects exact hashes of the garbling commitment, challenge, and response.
    async fn collect_fixture_setup_payload_hashes(
        actors: &TestActors<MockCitreaClient>,
        setup_entropies: &[SetupEntropyFixture],
    ) -> Vec<GarbledSetupPayloadHashFixture> {
        let mut fixtures = Vec::with_capacity(setup_entropies.len());

        for setup in setup_entropies {
            let operator_actor = actors
                .get_operator_by_index(setup.operator_index)
                .expect("fixture operator should exist");
            let operator_db = Database::new(&operator_actor.config)
                .await
                .expect("operator database should initialize");
            let watchtower_actor = actors
                .get_watchtower_by_index(setup.watchtower_index)
                .expect("fixture watchtower should exist");
            let watchtower_db = Database::new(&watchtower_actor.config)
                .await
                .expect("watchtower database should initialize");

            fixtures.push(GarbledSetupPayloadHashFixture {
                operator_index: setup.operator_index,
                watchtower_index: setup.watchtower_index,
                operator_garbled_commitment_hash: fixture_setup_payload_hash(
                    &watchtower_db,
                    setup.source_outpoint,
                    SetupPayloadVariant::OperatorGarbledCommitment,
                )
                .await,
                watchtower_challenge_hash: fixture_setup_payload_hash(
                    &operator_db,
                    setup.source_outpoint,
                    SetupPayloadVariant::WatchtowerChallenge,
                )
                .await,
                operator_garbled_response_hash: fixture_setup_payload_hash(
                    &watchtower_db,
                    setup.source_outpoint,
                    SetupPayloadVariant::OperatorGarbledResponse,
                )
                .await,
                watchtower_assert_presignatures_hash: fixture_setup_payload_hash(
                    &operator_db,
                    setup.source_outpoint,
                    SetupPayloadVariant::WatchtowerAssertPreSignatures,
                )
                .await,
            });
        }

        fixtures
    }

    /// Seeds one participant DB with the entropy needed to replay a setup.
    async fn seed_fixture_setup_state(
        db: &Database,
        setup: &SourceBoundGarbledSetup,
        role: GarbledSetupParticipantRole,
        entropy: [u8; 32],
        paramset: &'static crate::config::protocol::ProtocolParamset,
    ) {
        db.upsert_garbled_setup_state_intro(
            None,
            &setup.identity,
            &setup.source_utxo(paramset),
            role.as_str(),
            &PersistedSetupEntropy::from_bytes(entropy),
        )
        .await
        .expect("fixture setup entropy should persist");
    }

    async fn seed_fixture_setup_entropies(
        config: &BridgeConfig,
        actors: &TestActors<MockCitreaClient>,
        operators: &[OperatorData],
        watchtower_xonly_pks: &[XOnlyPublicKey],
        fixtures: &[SetupEntropyFixture],
    ) {
        let paramset = config.protocol_paramset();

        for fixture in fixtures {
            let operator = operators
                .get(fixture.operator_index)
                .expect("fixture entropy operator index should exist");
            let watchtower_xonly_pk = *watchtower_xonly_pks
                .get(fixture.watchtower_index)
                .expect("fixture entropy watchtower index should exist");
            let operator_actor = actors
                .get_operator_by_index(fixture.operator_index)
                .expect("fixture operator should exist");
            let identity = fixture_setup_identity(config, operator, watchtower_xonly_pk);
            let setup = SourceBoundGarbledSetup {
                source_outpoint: fixture.source_outpoint,
                identity,
            };

            let operator_db = Database::new(&operator_actor.config)
                .await
                .expect("operator database should initialize");
            seed_fixture_setup_state(
                &operator_db,
                &setup,
                GarbledSetupParticipantRole::Operator,
                fixture.operator_entropy,
                paramset,
            )
            .await;

            let watchtower_actor = actors
                .get_watchtower_by_index(fixture.watchtower_index)
                .expect("fixture watchtower should exist");
            let watchtower_db = Database::new(&watchtower_actor.config)
                .await
                .expect("watchtower database should initialize");
            seed_fixture_setup_state(
                &watchtower_db,
                &setup,
                GarbledSetupParticipantRole::Watchtower,
                fixture.watchtower_entropy,
                paramset,
            )
            .await;
        }
    }

    async fn create_deposit_fixture(
        config: &BridgeConfig,
        rpc: &ExtendedBitcoinRpc,
        signer_xonly_pks: &[XOnlyPublicKey],
    ) -> DepositInfo {
        let evm_address = EVMAddress([1u8; 20]);
        let actor = Actor::new(config.secret_key, config.protocol_paramset().network);
        let (deposit_address, _) =
            get_deposit_address(config, evm_address, signer_xonly_pks.to_vec())
                .expect("deposit address should be created");
        let deposit_outpoint = rpc
            .send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
            .await
            .expect("deposit UTXO should be funded");

        DepositInfo {
            deposit_outpoint,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: actor.address.as_unchecked().to_owned(),
            }),
        }
    }

    fn blocks_contain_txid(blocks: &[Block], txid: Txid) -> bool {
        blocks
            .iter()
            .any(|block| block.txdata.iter().any(|tx| tx.compute_txid() == txid))
    }

    fn hash_chunks<I, B>(chunks: I) -> sha256::Hash
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let mut engine = sha256::Hash::engine();
        for chunk in chunks {
            engine.input(chunk.as_ref());
        }
        sha256::Hash::from_engine(engine)
    }

    /// The challenge-path transactions of one setup, including the BurnChallenges its burn seed
    /// picks.
    fn challenge_path_transaction_types(ctx: &GarblingSetupBuildContext) -> Vec<TransactionType> {
        let mut tx_types = vec![
            TransactionType::CircuitGenerated,
            TransactionType::PostChallenge,
            TransactionType::Assert,
            TransactionType::AssertTimeout,
            TransactionType::Disprove(0),
        ];
        for round in RoundIdx::iter(ctx.params().num_round_txs) {
            tx_types.extend([
                TransactionType::FreezeRound(round),
                TransactionType::BurnConnectors(round),
            ]);
            tx_types
                .extend(operator_freeze_spends(ctx, round).expect("freeze spends should resolve"));
            tx_types.extend(all_slashes(round));
        }
        tx_types
    }

    fn hash_typed_txids(txhandlers: TxCache) -> sha256::Hash {
        let mut engine = sha256::Hash::engine();
        for (tx_type, txhandler) in txhandlers {
            let entry = bincode::serialize(&(tx_type, txhandler.txid().to_byte_array()))
                .expect("typed txid should serialize");
            engine.input(&entry);
        }
        sha256::Hash::from_engine(engine)
    }

    /// To make the [`test_bridge_contract_change`] test work if breaking changes are expected, run this test again.
    /// Read [`test_bridge_contract_change`] test doc for more details.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "Run this to generate fresh deposit state data, in case any breaking change occurs to deposits"]
    async fn generate_deposit_state() {
        let mut config = create_test_config_with_thread_name().await;
        assert_bridge_contract_fixture_actor_counts(&config);
        config.test_params.generate_to_address = false;

        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let funding_address = rpc
            .get_new_address(None, None)
            .await
            .expect("funding address should be available");
        let funding_blocks = fixture_wallet_funding_blocks(&config);
        rpc.generate_to_address(funding_blocks, funding_address.assume_checked_ref())
            .await
            .expect("regtest wallet should be funded");

        let actors = create_actors::<MockCitreaClient>(&config).await;
        let funding_rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: actors.aggregator.config.bitcoin_rpc.url.clone(),
                ..config.bitcoin_rpc.clone()
            },
            config.finality_depth,
            None,
        )
        .await
        .expect("aggregator wallet RPC should connect");
        let mut operators = Vec::new();
        for operator_idx in 0..actors.get_num_operators() {
            operators.push(
                actors
                    .get_operator_data(operator_idx)
                    .await
                    .expect("operator params should be readable"),
            );
        }
        let mut signer_xonly_pks =
            secret_keys_to_xonly_pks(&config.test_params.all_signers_secret_keys);
        canonicalize_signers(&mut signer_xonly_pks)
            .expect("fixture signers should be canonicalizable");
        let watchtower_xonly_pks =
            secret_keys_to_xonly_pks(&config.test_params.all_watchtower_secret_keys);
        let deposit_info = create_deposit_fixture(&config, &funding_rpc, &signer_xonly_pks).await;

        // Setup creates the source UTXOs, mines them to finality on regtest, and retries.
        // Capture the chain immediately afterward, before the deposit flow mines setup spends.
        let setup_signer_xonly_pks =
            setup_aggregator_with_source_confirmation_retry(&config, &funding_rpc, &actors)
                .await
                .expect("garbled setup should succeed");
        assert_eq!(setup_signer_xonly_pks, signer_xonly_pks);
        let setup_entropies =
            collect_fixture_setup_entropies(&config, &actors, &operators, &watchtower_xonly_pks)
                .await;
        let garbled_setup_payload_hashes =
            collect_fixture_setup_payload_hashes(&actors, &setup_entropies).await;

        let deposit_blockhash = rpc
            .get_blockhash_of_tx(&deposit_info.deposit_outpoint.txid)
            .await
            .expect("deposit blockhash should be available");
        let blocks = collect_chain_blocks(&rpc).await;

        let (actual_deposit_info, move_txid, actual_deposit_blockhash, setup_signer_xonly_pks) =
            run_single_deposit::<MockCitreaClient>(
                &mut config,
                funding_rpc.clone(),
                None,
                &actors,
                Some(deposit_info.deposit_outpoint),
            )
            .await
            .expect("single deposit should succeed");

        assert_eq!(actual_deposit_info, deposit_info);
        assert_eq!(actual_deposit_blockhash, deposit_blockhash);
        assert_eq!(setup_signer_xonly_pks, signer_xonly_pks);
        assert!(
            blocks_contain_txid(&blocks, deposit_info.deposit_outpoint.txid),
            "saved fixture blocks must contain the deposit tx"
        );
        assert!(
            !blocks_contain_txid(&blocks, move_txid),
            "saved fixture blocks must stop before MoveToVault is mined"
        );

        let operator_configs = collect_operator_configs(&actors);
        let signer_sighash_hashes = calculate_signer_sighash_hashes(
            deposit_info.clone(),
            setup_signer_xonly_pks.clone(),
            watchtower_xonly_pks.clone(),
            &operators,
            &actors.aggregator.config,
        )
        .await;
        let round_txid_hash = calculate_round_txid_hash(&config, &operators);
        let challenge_path_tx_hash =
            calculate_challenge_path_tx_hash(&operator_configs, &operators, &watchtower_xonly_pks)
                .await;

        let deposit_state = DepositChainState {
            blocks,
            deposit_blockhash,
            move_txid,
            deposit_info,
            operators,
            setup_entropies,
            garbled_setup_payload_hashes,
            kickoff_stream_txid_hash: signer_sighash_hashes.kickoff_txid_hash,
            signer_sighash_hash: signer_sighash_hashes.signer_sighash_hash,
            round_txid_hash,
            challenge_path_tx_hash,
        };

        // save to file
        let file =
            File::create(DEPOSIT_STATE_FILE_PATH).expect("deposit state file should be creatable");
        bincode::serialize_into(file, &deposit_state)
            .expect("deposit state should serialize to file");
    }

    async fn load_deposit_state(rpc: &ExtendedBitcoinRpc) -> DepositChainState {
        tracing::debug!(
            "Current chain height: {}",
            rpc.get_current_chain_height()
                .await
                .expect("current chain height should be available")
        );
        let file = File::open(DEPOSIT_STATE_FILE_PATH).expect("deposit state file should exist");
        let deposit_state: DepositChainState =
            bincode::deserialize_from(file).expect("deposit state should deserialize");
        assert!(
            blocks_contain_txid(
                &deposit_state.blocks,
                deposit_state.deposit_info.deposit_outpoint.txid
            ),
            "saved fixture blocks do not contain deposit tx"
        );
        assert!(
            !blocks_contain_txid(&deposit_state.blocks, deposit_state.move_txid),
            "saved fixture blocks contain MoveToVault tx"
        );

        // submit blocks to current rpc
        for block in &deposit_state.blocks {
            rpc.submit_block(block)
                .await
                .expect("block submission should succeed");
        }
        deposit_state
    }

    fn calculate_round_txid_hash(
        operator_config: &BridgeConfig,
        operators: &[OperatorData],
    ) -> sha256::Hash {
        let paramset = operator_config.protocol_paramset();
        let mut round_txids = Vec::new();

        for operator_data in operators {
            for round_idx in RoundIdx::iter(paramset.num_round_txs) {
                let mut ctx =
                    RoundBuildContext::new(paramset, operator_data.presigning_build_data());
                let txhandlers =
                    build_batch(&mut ctx, &BatchName::Tx(TransactionType::Round(round_idx)))
                        .expect("round tx should build");
                let round_txid = txhandlers
                    .get_required(TransactionType::Round(round_idx))
                    .expect("round tx should be present")
                    .txid();
                round_txids.push(round_txid.to_byte_array());
            }
        }

        hash_chunks(round_txids)
    }

    async fn calculate_challenge_path_tx_hash(
        operator_configs: &[BridgeConfig],
        operators: &[OperatorData],
        watchtower_xonly_pks: &[XOnlyPublicKey],
    ) -> sha256::Hash {
        assert_eq!(
            operator_configs.len(),
            operators.len(),
            "operator configs and data should be aligned"
        );
        let mut engine = sha256::Hash::engine();

        for (operator_config, operator_data) in operator_configs.iter().zip(operators) {
            let paramset = operator_config.protocol_paramset();
            let db = Database::new(operator_config)
                .await
                .expect("test database should initialize");
            for watchtower_xonly_pk in watchtower_xonly_pks {
                let setup_state = db
                    .get_garbled_setup_state_for_identity(
                        None,
                        paramset.bridge_version,
                        &operator_config.security_council,
                        operator_data.xonly_pk,
                        *watchtower_xonly_pk,
                    )
                    .await
                    .expect("garbled setup state query should succeed")
                    .expect("garbled setup state should exist");
                assert!(
                    setup_state.completed_circuit_generated_tx().is_some(),
                    "garbled setup state should include completed CircuitGenerated tx"
                );

                let mut setup_ctx = GarblingSetupBuildContext::new(
                    paramset,
                    setup_state.to_challenge_path_build_data(),
                );
                let tx_types = challenge_path_transaction_types(&setup_ctx);
                let tx_hash = hash_typed_txids(
                    build_batch(&mut setup_ctx, &BatchName::Txs(tx_types))
                        .expect("challenge path txs should build"),
                );
                engine.input(&tx_hash.to_byte_array());
            }
        }

        sha256::Hash::from_engine(engine)
    }

    /// Calculates stable hashes from the signer pre-sign sighashes for a deposit.
    async fn calculate_signer_sighash_hashes(
        deposit_info: DepositInfo,
        signer_xonly_pks: Vec<XOnlyPublicKey>,
        _watchtower_xonly_pks: Vec<XOnlyPublicKey>,
        operators: &[OperatorData],
        operator_config: &BridgeConfig,
    ) -> SignerSighashHashes {
        let deposit_data = DepositData::new(
            operator_config.protocol_paramset().bridge_version,
            deposit_info,
            signer_xonly_pks,
            test_security_council(operator_config),
        )
        .expect("test deposit data should be valid");

        let mut signer_sighash_bytes = Vec::new();
        let mut kickoff_txid_bytes = Vec::new();
        for operator in operators {
            let build_data = operator
                .presigning_build_data()
                .for_output_independent_sighashes();
            let kickoffs =
                create_signed_kickoffs(operator_config, deposit_data.clone(), build_data)
                    .expect("signed kickoffs should build");

            for kickoff in kickoffs {
                signer_sighash_bytes.push(kickoff.reimburse_sighash.sighash.to_byte_array());
                kickoff_txid_bytes.push(kickoff.txid.to_byte_array());
            }
        }

        SignerSighashHashes {
            signer_sighash_hash: hash_chunks(signer_sighash_bytes),
            kickoff_txid_hash: hash_chunks(kickoff_txid_bytes),
        }
    }

    /// Test for checking if signer sighashes changed due to code changes.
    /// If this test fails, the code contains breaking changes that needs replacement deposits on deployment.
    /// It is also possible that round tx's are changed, which is a bigger issue. In addition to replacement deposits,
    /// the collaterals of operators that created at least round 1 are unusable.
    ///
    /// Its also possible for this test to fail if default config is changed(for example num_signers, operators, etc).
    ///
    /// To make the test work if breaking changes are expected, run generate_deposit_state() test again
    /// and it will get updated with the current values. Run following command:
    /// cargo test --all-features generate_deposit_state -- --ignored
    /// If test_bridge_contract_change failed on github CI, CI also uploads the deposit state file as an artifact, so it can be downloaded
    /// and committed to the repo.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_bridge_contract_change() {
        let mut config = create_test_config_with_thread_name().await;
        assert_bridge_contract_fixture_actor_counts(&config);
        let operator_secret_keys = config.test_params.all_operators_secret_keys.clone();
        let watchtower_xonly_pks =
            secret_keys_to_xonly_pks(&config.test_params.all_watchtower_secret_keys);

        // do not generate to address
        config.test_params.generate_to_address = false;

        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let deposit_state = load_deposit_state(&rpc).await;

        assert_eq!(
            deposit_state.operators.len(),
            operator_secret_keys.len(),
            "saved fixture operator count does not match default operator count"
        );
        config.test_params.all_operators_secret_keys.clear();

        // Mine enough mature coinbases for create_actors to fund every actor wallet.
        let address = rpc
            .get_new_address(None, None)
            .await
            .expect("Failed to get new address");

        rpc.generate_to_address(
            fixture_wallet_funding_blocks(&config),
            address.assume_checked_ref(),
        )
        .await
        .expect("Failed to generate blocks");

        let mut actors = create_actors::<MockCitreaClient>(&config).await;
        for (operator_idx, operator_data) in deposit_state.operators.iter().enumerate() {
            actors
                .add_operator(
                    operator_secret_keys[operator_idx],
                    Some(operator_data.collateral_funding_outpoint),
                )
                .await
                .expect("saved operator should be recreated");
        }
        seed_fixture_setup_entropies(
            &config,
            &actors,
            &deposit_state.operators,
            &watchtower_xonly_pks,
            &deposit_state.setup_entropies,
        )
        .await;
        let replay_rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: actors.aggregator.config.bitcoin_rpc.url.clone(),
                ..config.bitcoin_rpc.clone()
            },
            config.finality_depth,
            None,
        )
        .await
        .expect("aggregator wallet RPC should connect");
        let (deposit_info, move_txid, deposit_blockhash, signer_xonly_pks) =
            run_single_deposit::<MockCitreaClient>(
                &mut config,
                replay_rpc,
                None,
                &actors,
                Some(deposit_state.deposit_info.deposit_outpoint),
            )
            .await
            .expect("single deposit should succeed");

        // sanity checks, these should be equal if the deposit state saved is still valid
        // if not a new deposit state needs to be generated
        assert_eq!(move_txid, deposit_state.move_txid);
        assert_eq!(deposit_blockhash, deposit_state.deposit_blockhash);
        assert_eq!(deposit_info, deposit_state.deposit_info);

        let operator_configs = collect_operator_configs(&actors);
        let signer_sighash_hashes = calculate_signer_sighash_hashes(
            deposit_info.clone(),
            signer_xonly_pks.clone(),
            watchtower_xonly_pks.clone(),
            &deposit_state.operators,
            &actors.aggregator.config,
        )
        .await;
        let round_txid_hash = calculate_round_txid_hash(&config, &deposit_state.operators);
        let challenge_path_tx_hash = calculate_challenge_path_tx_hash(
            &operator_configs,
            &deposit_state.operators,
            &watchtower_xonly_pks,
        )
        .await;
        let garbled_setup_payload_hashes =
            collect_fixture_setup_payload_hashes(&actors, &deposit_state.setup_entropies).await;

        // If this fails, the bridge contract is changed.
        assert_eq!(
            garbled_setup_payload_hashes, deposit_state.garbled_setup_payload_hashes,
            "garbled setup commitment, challenge, or response payloads do not match the previous values"
        );
        assert_eq!(
            signer_sighash_hashes.signer_sighash_hash, deposit_state.signer_sighash_hash,
            "signer sighashes do not match the previous values"
        );
        assert_eq!(
            signer_sighash_hashes.kickoff_txid_hash, deposit_state.kickoff_stream_txid_hash,
            "Kickoff txids from deposit signing do not match the previous values"
        );
        assert_eq!(
            round_txid_hash, deposit_state.round_txid_hash,
            "Round txids do not match the previous values"
        );
        assert_eq!(
            challenge_path_tx_hash, deposit_state.challenge_path_tx_hash,
            "Challenge path transactions do not match the previous values"
        );
    }
}

#[cfg(test)]
mod kickoff_commit_tests {
    use std::collections::HashMap;

    use bitcoin::hashes::Hash;
    use bitcoin::{Address, Network, OutPoint, Txid, XOnlyPublicKey};
    use clementine_primitives::{EVMAddress, KickoffSlot, RoundIdx, SECP};

    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::config::SecurityCouncil;
    use crate::protocol::deposit::{BaseDepositData, DepositData, DepositInfo, DepositType};
    use crate::protocol::round_chain::round_chain_layout;
    use crate::protocol::OperatorBuildData;
    use crate::test::common::test_xonly_pk;

    use super::create_signed_kickoffs;

    fn sample_operator() -> OperatorBuildData {
        OperatorBuildData::presigning(
            test_xonly_pk(9),
            OutPoint {
                txid: Txid::from_byte_array([8; 32]),
                vout: 0,
            },
        )
    }

    fn sample_deposit(operator: XOnlyPublicKey, outpoint_byte: u8) -> DepositData {
        DepositData::new(
            REGTEST_PARAMSET.bridge_version,
            DepositInfo {
                deposit_outpoint: OutPoint {
                    txid: Txid::from_byte_array([outpoint_byte; 32]),
                    vout: 0,
                },
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([outpoint_byte; 20]),
                    recovery_taproot_address: Address::p2tr(
                        &SECP,
                        test_xonly_pk(4),
                        None,
                        Network::Regtest,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            vec![operator],
            SecurityCouncil::new(vec![test_xonly_pk(8)], 1).expect("valid security council"),
        )
        .expect("test deposit data should be valid")
    }

    fn layout_connector(
        round: &crate::protocol::round_chain::RoundConnectors,
        slot: KickoffSlot,
    ) -> OutPoint {
        match slot {
            KickoffSlot::Regular(index) => round.connectors[index * 2],
            KickoffSlot::Extended(index) => round.extended_connectors[index * 2],
        }
    }

    #[test]
    fn signed_kickoff_commits_match_the_round_connectors() {
        let operator = sample_operator();
        let config = crate::config::BridgeConfig::default_regtest_config();
        let deposit = sample_deposit(operator.xonly_pk(), 2);
        let kickoffs = create_signed_kickoffs(&config, deposit, operator.clone())
            .expect("signed kickoffs should build");
        let layout = round_chain_layout(&operator, config.protocol_paramset())
            .expect("round chain should build");

        for kickoff in &kickoffs {
            let round = layout
                .rounds
                .iter()
                .find(|round| round.round == kickoff.kickoff_id.round)
                .expect("layout includes the kickoff round");
            assert_eq!(
                kickoff.connector,
                layout_connector(round, kickoff.kickoff_id.slot),
                "spender query must use the kickoff connector, not the reimbursement connector"
            );
        }
    }

    #[test]
    fn only_this_deposits_canonical_kickoff_is_a_hit() {
        use clementine_extended_rpc::{Spender, SpenderRef};

        let operator = sample_operator();
        let config = crate::config::BridgeConfig::default_regtest_config();
        let this_deposit = create_signed_kickoffs(
            &config,
            sample_deposit(operator.xonly_pk(), 2),
            operator.clone(),
        )
        .expect("this deposit should build");
        let other_deposit =
            create_signed_kickoffs(&config, sample_deposit(operator.xonly_pk(), 3), operator)
                .expect("other deposit should build");

        let target = this_deposit
            .iter()
            .find(|kickoff| {
                kickoff.kickoff_id.round == RoundIdx::new(1)
                    && kickoff.kickoff_id.slot == KickoffSlot::Regular(0)
            })
            .expect("regular kickoff of round 1 is signed");
        let other = other_deposit
            .iter()
            .find(|kickoff| kickoff.kickoff_id == target.kickoff_id)
            .expect("the other deposit signs the same slot");
        assert_eq!(target.connector, other.connector);
        assert_ne!(target.txid, other.txid);

        let unspent = HashMap::new();
        assert!(!target.is_seen(&unspent));

        let mut spent_by_other = HashMap::new();
        spent_by_other.insert(target.connector, Spender::Mempool(other.txid));
        assert!(!target.is_seen(&spent_by_other));

        let mut spent_by_this_mempool = HashMap::new();
        spent_by_this_mempool.insert(target.connector, Spender::Mempool(target.txid));
        assert!(target.is_seen(&spent_by_this_mempool));

        let mut spent_by_this_confirmed = HashMap::new();
        spent_by_this_confirmed.insert(
            target.connector,
            Spender::Confirmed(SpenderRef {
                txid: target.txid,
                height: 100,
                blockhash: bitcoin::BlockHash::all_zeros(),
            }),
        );
        assert!(target.is_seen(&spent_by_this_confirmed));
    }
}
