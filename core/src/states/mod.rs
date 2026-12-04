//! State manager module
//!
//! The state manager holds the state machines that track operator collateral, operator kickoffs,
//! and garbled challenges. It asks Bitcoin Core which watched outpoints have been spent, rather than reading
//! full blocks, and applies the resulting events to each machine.

use crate::config::BridgeConfig;
use crate::database::{Database, DatabaseTransaction};
use crate::states::chain::SpendCache;
use crate::states::context::StateContext;
use crate::task::errors::RecentTaskErrors;
use crate::task::TaskVariant;
use bitcoin::{OutPoint, XOnlyPublicKey};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
pub mod any_machine;
mod chain;
pub mod context;
pub mod db;
pub mod duty;
pub mod duty_runner;
mod event;
pub mod garbled_challenge;
pub mod kickoff_watcher;
pub(crate) mod machine;
mod matcher;
pub mod round;
pub mod task;

pub use clementine_errors::StateMachineError;
pub use duty::{Duty, DutyHandler, DutyTx};

use crate::states::any_machine::AnyMachine;
use crate::states::machine::{StateMachine, StateMachineCore};

/// How many events one machine may apply in a single advance before we call it a loop.
const MAX_EVENTS_PER_ADVANCE: usize = 250_000;

/// State manager stores the state machines.
/// It is responsible for following:
///     - Persisting current state of the state machines to the database.
///     - Collecting new [`SystemEvent`](crate::events::SystemEvent)s from the message queue and
///       passing them to the state machines,
///           thus updating the state machines.
#[derive(Debug)]
pub struct StateManager {
    pub db: Database,
    /// Every machine this entity runs, each with its own position in the chain.
    machines: Vec<AnyMachine>,
    config: BridgeConfig,
    rpc: ExtendedBitcoinRpc,
    spends: SpendCache,
    /// Where a machine that fails to advance is recorded. The other machines still advance.
    task_errors: RecentTaskErrors,
}

impl StateManager {
    /// Context for an event that did not come from the chain.
    pub fn new_request_context(&self) -> context::StateContext {
        context::StateContext::for_request(self.config.clone(), self.rpc.clone())
    }

    pub async fn new(
        db: Database,
        rpc: ExtendedBitcoinRpc,
        config: BridgeConfig,
        task_errors: RecentTaskErrors,
    ) -> eyre::Result<Self> {
        let mut mgr = Self {
            db,
            config,
            machines: Vec::new(),
            spends: SpendCache::new(rpc.clone()),
            rpc,
            task_errors,
        };

        mgr.reload_state_manager_from_db().await?;
        Ok(mgr)
    }

    /// Loads every state machine, each at the height it was last written at.
    ///
    /// This method should be called when initializing the StateManager, and to drop in-memory
    /// changes that were never committed.
    ///
    /// # Errors
    /// Returns a `BridgeError` if the database operation fails
    pub async fn reload_state_manager_from_db(&mut self) -> Result<(), BridgeError> {
        let mut dbtx = self.db.begin_transaction().await?;

        let mut machines = self
            .load_machines::<round::RoundStateMachine>(&mut dbtx)
            .await?
            .into_iter()
            .map(AnyMachine::Round)
            .collect::<Vec<_>>();
        let round_count = machines.len();

        machines.extend(
            self.load_machines::<kickoff_watcher::KickoffWatcher>(&mut dbtx)
                .await?
                .into_iter()
                .map(AnyMachine::KickoffWatcher),
        );
        let kickoff_watcher_count = machines.len() - round_count;

        machines.extend(
            self.load_machines::<garbled_challenge::GarbledChallengeStateMachine>(&mut dbtx)
                .await?
                .into_iter()
                .map(AnyMachine::GarbledChallenge),
        );

        dbtx.commit().await?;

        tracing::info!(
            round_machines = round_count,
            kickoff_watchers = kickoff_watcher_count,
            garbled_challenge_machines = machines.len() - round_count - kickoff_watcher_count,
            lowest_scanned_through = machines.iter().map(AnyMachine::scanned_through).min(),
            "Loaded state machines from the database"
        );

        self.machines = machines;

        Ok(())
    }

    /// Loads every persisted machine of one kind, as it was when it was last written.
    async fn load_machines<M>(
        &self,
        dbtx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    ) -> Result<Vec<StateMachine<M>>, BridgeError>
    where
        M: StateMachineCore + serde::de::DeserializeOwned,
    {
        self.db
            .load_state_machines(Some(dbtx), M::MACHINE_TYPE)
            .await?
            .iter()
            .map(|record| {
                tracing::debug!(
                    machine_type = M::MACHINE_TYPE,
                    machine_key = %record.machine_key,
                    scanned_through = %record.scanned_through,
                    state = %record.state_json,
                    "Loaded state machine"
                );
                StateMachine::from_snapshot(&record.state_json, record.scanned_through).map_err(
                    |error| {
                        eyre::eyre!(
                            "Failed to deserialize {} machine with key {}: {error}",
                            M::MACHINE_TYPE,
                            record.machine_key
                        )
                        .into()
                    },
                )
            })
            .collect()
    }

    /// Advances every machine through `finalized_height` in one scan.
    pub async fn advance_machines(&mut self, finalized_height: u32) -> Result<(), BridgeError> {
        let watched = self.watched_outpoints();
        self.spends.resolve(finalized_height, &watched).await?;

        let mut finished = Vec::new();
        for index in 0..self.machines.len() {
            if self.machines[index].is_idle() {
                continue;
            }
            if let Err(error) = self.advance_machine(index, finalized_height).await {
                let machine = self.machines[index].describe();
                tracing::error!(%machine, "State machine failed to advance against the scan: {error:?}");
                self.task_errors
                    .record(TaskVariant::StateManager, &format!("{machine}: {error:?}"));
                continue;
            }
            finished.push(index);
        }

        self.save_cursors(&finished, finalized_height).await?;
        self.spends
            .retain_watched(&self.watched_outpoints().into_iter().collect());
        Ok(())
    }

    fn watched_outpoints(&self) -> Vec<OutPoint> {
        let mut outpoints = self
            .machines
            .iter()
            .flat_map(AnyMachine::watched_outpoints)
            .collect::<Vec<_>>();
        outpoints.sort();
        outpoints.dedup();
        outpoints
    }

    /// Applies everything this machine has and commits it once.
    ///
    /// Applied to a copy and swapped in only when the transaction commits, so a failure anywhere
    /// leaves both the database and the caller's machine untouched.
    async fn advance_machine(
        &mut self,
        index: usize,
        finalized_height: u32,
    ) -> Result<(), BridgeError> {
        let mut advanced = self.machines[index].clone();
        let mut context = self.new_request_context();
        let mut applied = 0;

        loop {
            let watched = advanced.watched_outpoints();
            self.spends.resolve(finalized_height, &watched).await?;
            let view = self.spends.view_of(&watched);

            if !advanced.apply_next_event(&view, &mut context).await? {
                break;
            }
            applied += 1;
            if applied > MAX_EVENTS_PER_ADVANCE {
                return Err(eyre::eyre!(
                    "{} still had events after {MAX_EVENTS_PER_ADVANCE}, so a matcher reinstalls itself",
                    advanced.describe()
                )
                .into());
            }
        }
        if applied == 0 {
            return Ok(());
        }

        advanced.set_scanned_through(finalized_height);
        let mut dbtx = self.db.begin_transaction().await?;
        self.save_machine(&advanced, &context, &mut dbtx).await?;
        dbtx.commit().await?;

        self.machines[index] = advanced;
        Ok(())
    }

    /// Writes `scanned_through` for every machine that finished this pass, including ones that
    /// matched nothing.
    async fn save_cursors(
        &mut self,
        finished: &[usize],
        finalized_height: u32,
    ) -> Result<(), BridgeError> {
        if finished.is_empty() {
            return Ok(());
        }

        let mut dbtx = self.db.begin_transaction().await?;
        for &index in finished {
            let machine = &self.machines[index];
            self.db
                .advance_state_machine_progress(
                    &mut dbtx,
                    machine.machine_type(),
                    &machine.machine_key(),
                    finalized_height,
                )
                .await?;
        }
        dbtx.commit().await?;

        for &index in finished {
            self.machines[index].set_scanned_through(finalized_height);
        }
        Ok(())
    }

    /// Adds a machine with no scan progress and writes it in the caller's transaction.
    async fn add_machine(
        &mut self,
        machine: AnyMachine,
        context: &StateContext,
        dbtx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        tracing::info!(
            machine = %machine.describe(),
            scanned_through = machine.scanned_through(),
            "Tracking a new state machine"
        );
        self.save_machine(&machine, context, dbtx).await?;
        self.machines.push(machine);
        Ok(())
    }

    /// Replaces an existing tracked machine with a fresh snapshot and writes it in the caller's
    /// transaction.
    async fn replace_machine(
        &mut self,
        machine: AnyMachine,
        context: &StateContext,
        dbtx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        tracing::info!(
            machine = %machine.describe(),
            scanned_through = machine.scanned_through(),
            "Resetting state machine"
        );
        self.save_machine(&machine, context, dbtx).await?;
        let index = self
            .machines
            .iter()
            .position(|existing| {
                existing.machine_type() == machine.machine_type()
                    && existing.machine_key() == machine.machine_key()
            })
            .expect("replace_machine called for an existing machine");
        self.machines[index] = machine;
        Ok(())
    }

    /// Writes one machine and the duties it queued into the caller's transaction.
    async fn save_machine(
        &self,
        machine: &AnyMachine,
        context: &StateContext,
        dbtx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        self.db
            .save_state_machine(dbtx, &machine.to_record()?)
            .await?;

        self.db.enqueue_duties(dbtx, context.duties()).await
    }

    fn find_round_machine(&self, operator_xonly_pk: XOnlyPublicKey) -> Option<usize> {
        self.machines.iter().position(|machine| {
            machine
                .as_round()
                .is_some_and(|round| round.operator_data.xonly_pk == operator_xonly_pk)
        })
    }

    /// Whether a machine of the same kind and key as `machine` is already running.
    fn tracks(&self, machine: &AnyMachine) -> bool {
        self.machines.iter().any(|existing| {
            existing.machine_type() == machine.machine_type()
                && existing.machine_key() == machine.machine_key()
        })
    }

    fn tracks_garbled_challenge(&self, source_outpoint: OutPoint) -> bool {
        self.machines.iter().any(|machine| {
            machine
                .as_garbled_challenge()
                .is_some_and(|challenge| challenge.matches_key(source_outpoint))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::{Actor, WinternitzDerivationPath};
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::config::SecurityCouncil;
    use crate::events::SystemEvent;
    use crate::garbled_setup::protocol::{GarbledSetupIdentity, GarbledSetupParticipantRole};
    use crate::garbled_setup::state::GarbledState;
    use crate::garbled_setup::test_helpers::test_setup_entropy;
    use crate::protocol::{
        build_batch, BatchName, ChallengePathBuildContext, ChallengePathBuildData,
        ChallengePathParticipantData, TxCacheExt,
    };
    use crate::test::common::{
        create_regtest_rpc, create_test_config_with_thread_name, initialize_database,
    };
    use bitcoin::consensus::encode;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
    use bitcoincore_rpc::json::CreateRawTransactionInput;
    use bitcoincore_rpc::RpcApi;
    use clementine_primitives::UTXO;
    use std::collections::HashMap;

    fn actor(byte: u8) -> Actor {
        Actor::new(
            SecretKey::from_slice(&[byte; 32]).unwrap(),
            REGTEST_PARAMSET.network,
        )
    }

    fn sample_setup_with_source(operator_byte: u8, source_outpoint: OutPoint) -> GarbledState {
        let operator = actor(operator_byte);
        let watchtower = actor(99);
        let security_council = SecurityCouncil::new(vec![actor(5).xonly_pk, actor(6).xonly_pk], 2)
            .expect("valid security council");
        let operator_collateral_outpoint = OutPoint {
            txid: Txid::from_byte_array([operator_byte; 32]),
            vout: 7,
        };
        let source_utxo = UTXO {
            outpoint: source_outpoint,
            txout: TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new(),
            },
        };
        let wt_path = WinternitzDerivationPath::for_challenge_path_source(source_utxo.outpoint);
        let mut challenge_path = ChallengePathBuildData::new(
            REGTEST_PARAMSET.bridge_version,
            ChallengePathParticipantData {
                xonly_pk: operator.xonly_pk,
            },
            ChallengePathParticipantData {
                xonly_pk: watchtower.xonly_pk,
            },
            operator_collateral_outpoint,
            source_utxo,
            security_council.clone(),
            watchtower
                .derive_winternitz_pk(wt_path, &REGTEST_PARAMSET)
                .unwrap(),
            Some(watchtower.xonly_pk),
            vec![[7u8; 20]],
            Some([9u8; 32]),
        );
        challenge_path.source_utxo.txout.script_pubkey =
            challenge_path.expected_source_txout().script_pubkey;
        let mut build_context =
            ChallengePathBuildContext::new(&REGTEST_PARAMSET, challenge_path.clone());
        let txs = build_batch(
            &mut build_context,
            &BatchName::Txs(vec![
                clementine_primitives::TransactionType::CircuitGenerated,
                clementine_primitives::TransactionType::PostChallenge,
                clementine_primitives::TransactionType::Assert,
                clementine_primitives::TransactionType::AssertTimeout,
                clementine_primitives::TransactionType::Disprove(0),
            ]),
        )
        .unwrap();
        let circuit_generated = txs
            .get_required(clementine_primitives::TransactionType::CircuitGenerated)
            .unwrap();
        let identity = GarbledSetupIdentity::new(
            REGTEST_PARAMSET.bridge_version,
            operator.xonly_pk,
            watchtower.xonly_pk,
            operator_collateral_outpoint,
            security_council,
        );
        GarbledState::from_persisted(
            identity,
            challenge_path.source_utxo.clone(),
            GarbledSetupParticipantRole::Operator,
            test_setup_entropy(),
            challenge_path.watchtower_challenge_winternitz_pk,
            watchtower.xonly_pk,
            challenge_path.burn_seed.unwrap(),
            challenge_path.disprove_hashes,
            None,
            Some(circuit_generated.transaction().clone()),
        )
    }

    async fn insert_generated_setup_pair(db: &Database, state: &GarbledState) {
        let challenge_path = state.to_challenge_path_build_data();
        let source = &challenge_path.source_utxo;
        db.upsert_garbled_setup_source_binding(None, state.identity(), source)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO garbled_setup_states (
                source_outpoint, local_role, setup_entropy,
                watchtower_winternitz_public_key, assert_adaptor_key, burn_seed, disprove_hashes,
                active, completed_circuit_generated_tx
            )
            VALUES ($1, 'operator', $2, $3, $4, $5, $6, true, $7)",
        )
        .bind(encode::serialize(&source.outpoint))
        .bind(state.setup_entropy().as_bytes().to_vec())
        .bind(borsh::to_vec(&challenge_path.watchtower_challenge_winternitz_pk).unwrap())
        .bind(
            challenge_path
                .required_assert_adaptor_key()
                .unwrap()
                .serialize()
                .to_vec(),
        )
        .bind(challenge_path.burn_seed.unwrap().to_vec())
        .bind(borsh::to_vec(&challenge_path.disprove_hashes).unwrap())
        .bind(bitcoin::consensus::encode::serialize(
            state
                .completed_circuit_generated_tx()
                .expect("test generated setup state must include completed tx"),
        ))
        .execute(&db.get_pool())
        .await
        .unwrap();
    }

    /// A dispatched duty is a row in the state manager's own transaction: invisible until that
    /// transaction commits, and runnable afterwards.
    #[tokio::test(flavor = "multi_thread")]
    async fn dispatched_duty_commits_with_the_state_manager_transaction() {
        let mut config = create_test_config_with_thread_name().await;
        initialize_database(&config).await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let db = Database::new(&config).await.unwrap();
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();
        let manager = StateManager::new(db.clone(), rpc, config, RecentTaskErrors::default())
            .await
            .unwrap();
        let mut context = manager.new_request_context();

        context.dispatch_duty(Duty::QueueEndRound {
            round_idx: crate::protocol::ids::RoundIdx(3),
        });
        assert_eq!(
            db.duty_backlog().await.unwrap().pending,
            0,
            "a queued duty must not reach the runner before it is written"
        );

        let mut dbtx = db.begin_transaction().await.unwrap();
        db.enqueue_duties(&mut dbtx, context.duties())
            .await
            .unwrap();
        assert_eq!(
            db.duty_backlog().await.unwrap().pending,
            0,
            "an uncommitted duty must not be visible to the runner"
        );
        dbtx.commit().await.unwrap();

        let queued = db.next_due_duty().await.unwrap().expect("a due duty");
        assert!(matches!(
            queued.duty,
            Duty::QueueEndRound { round_idx } if round_idx == crate::protocol::ids::RoundIdx(3)
        ));
    }

    /// Creates a manager and a confirmed source UTXO its challenge machines can be built from.
    async fn test_manager(
        config: &mut BridgeConfig,
    ) -> (Database, ExtendedBitcoinRpc, StateManager) {
        initialize_database(config).await;
        let db = Database::new(config).await.unwrap();
        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();
        let manager = StateManager::new(
            db.clone(),
            rpc.clone(),
            config.clone(),
            RecentTaskErrors::default(),
        )
        .await
        .unwrap();
        (db, rpc, manager)
    }

    /// Adds a garbled challenge machine for a freshly funded source UTXO.
    async fn add_challenge_machine(
        manager: &mut StateManager,
        db: &Database,
        rpc: &ExtendedBitcoinRpc,
        operator_byte: u8,
    ) -> OutPoint {
        let source_outpoint = rpc
            .send_to_address(&actor(operator_byte).address, Amount::from_sat(1_000))
            .await
            .unwrap();
        rpc.mine_blocks(1).await.unwrap();
        install_challenge_machine(manager, db, source_outpoint, operator_byte).await;
        source_outpoint
    }

    async fn install_challenge_machine(
        manager: &mut StateManager,
        db: &Database,
        source_outpoint: OutPoint,
        operator_byte: u8,
    ) {
        let record = sample_setup_with_source(operator_byte, source_outpoint);
        insert_generated_setup_pair(db, &record).await;

        let mut dbtx = db.begin_transaction().await.unwrap();
        manager
            .handle_event(
                SystemEvent::NewGarbledChallenge { source_outpoint },
                &mut dbtx,
            )
            .await
            .unwrap();
        dbtx.commit().await.unwrap();
    }

    /// Wallet-signed spend of `prevout`. The machine watches the outpoint, not the script.
    async fn wallet_spend(
        rpc: &ExtendedBitcoinRpc,
        prevout: OutPoint,
        value: Amount,
    ) -> Transaction {
        let address = rpc.get_new_wallet_address().await.unwrap();
        let mut outputs = HashMap::new();
        outputs.insert(address.to_string(), value);
        let raw_tx = rpc
            .create_raw_transaction(
                &[CreateRawTransactionInput {
                    txid: prevout.txid,
                    vout: prevout.vout,
                    sequence: None,
                    weight: None,
                }],
                &outputs,
                None,
                Some(false),
            )
            .await
            .unwrap();
        let signed = rpc
            .sign_raw_transaction_with_wallet(&raw_tx, None, None)
            .await
            .unwrap();
        assert!(
            signed.complete,
            "wallet failed to sign: {:?}",
            signed.errors
        );
        signed.transaction().unwrap()
    }

    fn challenge_state(
        manager: &StateManager,
        source_outpoint: OutPoint,
    ) -> garbled_challenge::State {
        manager
            .machines
            .iter()
            .find(|machine| {
                machine
                    .as_garbled_challenge()
                    .is_some_and(|challenge| challenge.matches_key(source_outpoint))
            })
            .expect("machine for this source")
            .as_garbled_challenge()
            .expect("a garbled challenge machine")
            .state()
            .clone()
    }

    fn machine_height(manager: &StateManager, source_outpoint: OutPoint) -> u32 {
        manager
            .machines
            .iter()
            .find(|machine| {
                machine
                    .as_garbled_challenge()
                    .is_some_and(|challenge| challenge.matches_key(source_outpoint))
            })
            .expect("machine for this source")
            .scanned_through()
    }

    fn machine_mut(manager: &mut StateManager, source_outpoint: OutPoint) -> &mut AnyMachine {
        manager
            .machines
            .iter_mut()
            .find(|machine| {
                machine
                    .as_garbled_challenge()
                    .is_some_and(|challenge| challenge.matches_key(source_outpoint))
            })
            .expect("machine for this source")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_garbled_challenge_event_creates_the_machine_once() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;

        let source_outpoint = add_challenge_machine(&mut manager, &db, &rpc, 1).await;
        assert_eq!(manager.machines.len(), 1);

        let mut dbtx = db.begin_transaction().await.unwrap();
        manager
            .handle_event(
                SystemEvent::NewGarbledChallenge { source_outpoint },
                &mut dbtx,
            )
            .await
            .unwrap();
        assert_eq!(manager.machines.len(), 1);
    }

    /// A machine created far below the tip reaches it in a single `advance_machines` call.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lagging_machine_reaches_the_tip_in_one_scan() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;

        rpc.mine_blocks(80).await.unwrap();
        let at_tip = add_challenge_machine(&mut manager, &db, &rpc, 1).await;
        let lagging = add_challenge_machine(&mut manager, &db, &rpc, 2).await;

        let target = config
            .finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .expect("regtest is past the finality depth");
        machine_mut(&mut manager, lagging).set_scanned_through(0);

        manager.advance_machines(target).await.unwrap();

        assert_eq!(machine_height(&manager, at_tip), target);
        assert_eq!(machine_height(&manager, lagging), target);

        let reloaded = StateManager::new(
            db.clone(),
            rpc.clone(),
            config.clone(),
            RecentTaskErrors::default(),
        )
        .await
        .unwrap();
        assert_eq!(machine_height(&reloaded, at_tip), target);
        assert_eq!(machine_height(&reloaded, lagging), target);
    }

    /// A machine that watches nothing is left where it is, including out of the cursor write.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_idle_machine_is_left_where_it_is() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;

        let source_outpoint = add_challenge_machine(&mut manager, &db, &rpc, 1).await;
        let target = config
            .finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .expect("regtest is past the finality depth");
        manager.advance_machines(target).await.unwrap();

        let machine = machine_mut(&mut manager, source_outpoint);
        let AnyMachine::GarbledChallenge(challenge) = machine else {
            unreachable!("a garbled challenge machine was added")
        };
        let mut inner = (**challenge).clone();
        inner.matchers.clear();
        let stopped_at = challenge.scanned_through();
        *challenge = StateMachine::from_inner(inner, garbled_challenge::State::ChallengeFinished);
        challenge.set_scanned_through(stopped_at);
        assert!(machine_mut(&mut manager, source_outpoint).is_idle());

        rpc.mine_blocks(5).await.unwrap();
        let later_target = config
            .finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .unwrap();
        assert!(later_target > target);
        manager.advance_machines(later_target).await.unwrap();
        assert_eq!(machine_height(&manager, source_outpoint), stopped_at);
    }

    /// One machine's failure does not hold back the others.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_machine_does_not_stop_the_pass() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;

        let failing = add_challenge_machine(&mut manager, &db, &rpc, 1).await;
        let succeeding = add_challenge_machine(&mut manager, &db, &rpc, 2).await;
        let target = config
            .finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .expect("regtest is past the finality depth");

        let failing_start = machine_height(&manager, failing);
        let AnyMachine::GarbledChallenge(challenge) = machine_mut(&mut manager, failing) else {
            unreachable!("a garbled challenge machine was added")
        };
        challenge.matchers.insert(
            super::matcher::Matcher::BlockHeight(0),
            super::garbled_challenge::GarbledChallengeEvent::FreezeSpent,
        );

        manager.advance_machines(target).await.unwrap();

        let recorded = manager.task_errors.snapshot();
        let state_manager_errors = recorded
            .iter()
            .find(|errors| errors.task == "StateManager")
            .expect("a failing machine must be recorded");
        assert_eq!(state_manager_errors.error_count, 1);
        assert!(
            state_manager_errors.errors[0]
                .error
                .contains(&machine_mut(&mut manager, failing).describe()),
            "the recorded error must name the machine that failed"
        );

        assert_eq!(
            machine_height(&manager, failing),
            failing_start,
            "a machine that failed must stay where it was"
        );
        assert_eq!(machine_height(&manager, succeeding), target);

        let reloaded = StateManager::new(
            db.clone(),
            rpc.clone(),
            config.clone(),
            RecentTaskErrors::default(),
        )
        .await
        .unwrap();
        assert_eq!(machine_height(&reloaded, failing), failing_start);
        assert_eq!(machine_height(&reloaded, succeeding), target);
    }

    /// A spend of a watched outpoint is invisible until the finalized height reaches it, then
    /// produces exactly one event.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_spend_is_invisible_until_finalized() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;
        let finality_depth = config.finality_depth;
        assert!(
            finality_depth.get() > 1,
            "this test needs a mined-but-unfinalized window"
        );

        let address = rpc.get_new_wallet_address().await.unwrap();
        let source_outpoint = rpc
            .send_to_address(&address, Amount::from_sat(100_000))
            .await
            .unwrap();
        rpc.mine_blocks(1).await.unwrap();
        install_challenge_machine(&mut manager, &db, source_outpoint, 1).await;

        let waiting = garbled_challenge::State::WaitingForCircuitGenerated;
        let finalized = finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .expect("regtest is past the finality depth");
        manager.advance_machines(finalized).await.unwrap();
        assert_eq!(challenge_state(&manager, source_outpoint), waiting);

        let spend = wallet_spend(&rpc, source_outpoint, Amount::from_sat(90_000)).await;
        rpc.send_raw_transaction(&spend).await.unwrap();
        manager.advance_machines(finalized).await.unwrap();
        assert_eq!(
            challenge_state(&manager, source_outpoint),
            waiting,
            "a mempool spend must produce no event"
        );

        rpc.mine_blocks(1).await.unwrap();
        let spend_height = rpc.get_current_chain_height().await.unwrap();
        let unfinalized = finality_depth
            .latest_finalized_height(spend_height)
            .expect("regtest is past the finality depth");
        assert!(unfinalized < spend_height);
        manager.advance_machines(unfinalized).await.unwrap();
        assert_eq!(
            challenge_state(&manager, source_outpoint),
            waiting,
            "a spend shallower than finality_depth must produce no event"
        );

        rpc.mine_blocks((finality_depth.get() - 1).into())
            .await
            .unwrap();
        let visible = finality_depth
            .latest_finalized_height(rpc.get_current_chain_height().await.unwrap())
            .expect("regtest is past the finality depth");
        assert!(visible >= spend_height);
        manager.advance_machines(visible).await.unwrap();
        assert_eq!(
            challenge_state(&manager, source_outpoint),
            garbled_challenge::State::ChallengeFinished,
            "the spend must produce exactly one event once finalized"
        );
        assert!(machine_mut(&mut manager, source_outpoint).is_idle());

        manager.advance_machines(visible).await.unwrap();
        assert_eq!(
            challenge_state(&manager, source_outpoint),
            garbled_challenge::State::ChallengeFinished,
            "a further scan must produce no second event"
        );
    }

    /// The finality depth is the node's own, so a node can restart with another one. A shallower
    /// depth applies a spend sooner and a deeper one later, and events applied under the old depth
    /// stay applied.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restart_with_another_finality_depth_scans_at_the_new_depth() {
        let mut config = create_test_config_with_thread_name().await;
        let _regtest = create_regtest_rpc(&mut config).await;
        let (db, rpc, mut manager) = test_manager(&mut config).await;
        let deep = config.finality_depth;
        let shallow = clementine_config::FinalityDepth::new(2).unwrap();
        assert!(deep.get() > shallow.get());
        let restart_with = |finality_depth| {
            let config = BridgeConfig {
                finality_depth,
                ..config.clone()
            };
            StateManager::new(db.clone(), rpc.clone(), config, RecentTaskErrors::default())
        };
        let finalized = |depth: clementine_config::FinalityDepth, tip| {
            depth
                .latest_finalized_height(tip)
                .expect("regtest is past the finality depth")
        };

        // Each source is funded only once the one before it is spent, so the wallet cannot pick
        // a watched source as the input of the next funding.
        async fn fund(
            manager: &mut StateManager,
            db: &Database,
            rpc: &ExtendedBitcoinRpc,
            operator_byte: u8,
        ) -> OutPoint {
            let address = rpc.get_new_wallet_address().await.unwrap();
            let source_outpoint = rpc
                .send_to_address(&address, Amount::from_sat(100_000))
                .await
                .unwrap();
            rpc.mine_blocks(1).await.unwrap();
            install_challenge_machine(manager, db, source_outpoint, operator_byte).await;
            source_outpoint
        }
        let first = fund(&mut manager, &db, &rpc, 1).await;
        let waiting = garbled_challenge::State::WaitingForCircuitGenerated;
        let finished = garbled_challenge::State::ChallengeFinished;

        let spend = wallet_spend(&rpc, first, Amount::from_sat(90_000)).await;
        rpc.send_raw_transaction(&spend).await.unwrap();
        rpc.mine_blocks(u64::from(shallow.get())).await.unwrap();
        let tip = rpc.get_current_chain_height().await.unwrap();
        manager
            .advance_machines(finalized(deep, tip))
            .await
            .unwrap();
        assert_eq!(challenge_state(&manager, first), waiting);

        let mut manager = restart_with(shallow).await.unwrap();
        manager
            .advance_machines(finalized(shallow, tip))
            .await
            .unwrap();
        assert_eq!(
            challenge_state(&manager, first),
            finished,
            "a shallower depth applies the spend as soon as it is final under that depth"
        );

        let second = fund(&mut manager, &db, &rpc, 2).await;
        let spend = wallet_spend(&rpc, second, Amount::from_sat(90_000)).await;
        rpc.send_raw_transaction(&spend).await.unwrap();
        rpc.mine_blocks(u64::from(shallow.get())).await.unwrap();
        let tip = rpc.get_current_chain_height().await.unwrap();
        let mut manager = restart_with(deep).await.unwrap();
        manager
            .advance_machines(finalized(deep, tip))
            .await
            .unwrap();
        assert_eq!(
            challenge_state(&manager, first),
            finished,
            "an event applied under the shallower depth stays applied"
        );
        assert_eq!(
            challenge_state(&manager, second),
            waiting,
            "a deeper depth does not apply a spend that is only final under the shallower one"
        );

        rpc.mine_blocks(u64::from(deep.get() - shallow.get()))
            .await
            .unwrap();
        let tip = rpc.get_current_chain_height().await.unwrap();
        manager
            .advance_machines(finalized(deep, tip))
            .await
            .unwrap();
        assert_eq!(challenge_state(&manager, second), finished);
    }

    /// Startup dispatches `NewKickoffWatcher { reset: false }`, which leaves an existing watcher's
    /// scan progress intact. A newly completed setup dispatches `reset: true`, which restarts the
    /// watcher from round 0 so kickoffs that finalized mid-setup are replayed under the new setup.
    #[tokio::test(flavor = "multi_thread")]
    async fn new_kickoff_watcher_resets_only_when_requested() {
        let mut config = create_test_config_with_thread_name().await;
        initialize_database(&config).await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();
        let mut manager = StateManager::new(
            db.clone(),
            rpc.clone(),
            config.clone(),
            RecentTaskErrors::default(),
        )
        .await
        .unwrap();

        let operator_data = crate::protocol::deposit::OperatorData {
            xonly_pk: Actor::new(
                SecretKey::from_slice(&[7; 32]).unwrap(),
                REGTEST_PARAMSET.network,
            )
            .xonly_pk,
            collateral_funding_outpoint: OutPoint::new(bitcoin::Txid::all_zeros(), 0),
        };
        let mut dbtx = db.begin_transaction().await.unwrap();
        manager
            .handle_event(
                SystemEvent::NewKickoffWatcher {
                    operator_data: operator_data.clone(),
                    reset: false,
                },
                &mut dbtx,
            )
            .await
            .unwrap();
        dbtx.commit().await.unwrap();

        rpc.mine_blocks(u64::from(config.finality_depth.get()))
            .await
            .unwrap();
        let tip = rpc.get_current_chain_height().await.unwrap();
        let finalized = config
            .finality_depth
            .latest_finalized_height(tip)
            .expect("chain reached finality depth");
        manager.advance_machines(finalized).await.unwrap();
        assert_eq!(manager.machines.len(), 1);
        assert_eq!(manager.machines[0].scanned_through(), finalized);

        // Startup repeat (`reset: false`) keeps the existing scan progress.
        let mut dbtx = db.begin_transaction().await.unwrap();
        manager
            .handle_event(
                SystemEvent::NewKickoffWatcher {
                    operator_data: operator_data.clone(),
                    reset: false,
                },
                &mut dbtx,
            )
            .await
            .unwrap();
        dbtx.commit().await.unwrap();
        assert_eq!(manager.machines.len(), 1);
        assert_eq!(manager.machines[0].scanned_through(), finalized);

        // Completed upgrade/council setup (`reset: true`) resets progress to 0 in memory and DB.
        let mut dbtx = db.begin_transaction().await.unwrap();
        manager
            .handle_event(
                SystemEvent::NewKickoffWatcher {
                    operator_data,
                    reset: true,
                },
                &mut dbtx,
            )
            .await
            .unwrap();
        dbtx.commit().await.unwrap();
        assert_eq!(manager.machines.len(), 1);
        assert_eq!(manager.machines[0].scanned_through(), 0);

        let reloaded = StateManager::new(db, rpc, config, RecentTaskErrors::default())
            .await
            .unwrap();
        assert_eq!(reloaded.machines.len(), 1);
        assert_eq!(reloaded.machines[0].scanned_through(), 0);
    }
}
