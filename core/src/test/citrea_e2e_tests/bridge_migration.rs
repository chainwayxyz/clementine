use crate::citrea::{CitreaClient, CitreaClientT};
use crate::test::common::citrea::{
    create_citrea_e2e_bitcoin_rpcs, get_bridge_params, register_deposits_to_citrea,
    register_new_withdrawals_to_citrea, register_replacement_deposits_to_citrea, start_citrea,
    update_config_with_citrea_e2e_values, CitreaE2EData, CITREA_E2E_LCP_START_HEIGHT, SECRET_KEYS,
};
use crate::test::common::clementine_utils::{
    payout_and_start_kickoff, reimburse_with_optimistic_payout,
};
use crate::test::common::tx_utils::ensure_outpoint_spent_while_synced;
use crate::test::common::{
    create_actors, create_test_config_with_thread_name, run_citrea_e2e_deposits,
    run_replacement_deposit_for_outpoint, send_replacement_deposit_split_tx,
};
use crate::utils::initialize_logger;
use alloy::primitives::{FixedBytes, U256};
use async_trait::async_trait;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Txid};
use citrea_e2e::config::LightClientProverConfig;
use citrea_e2e::node::NodeKind;
use citrea_e2e::{
    config::{BitcoinConfig, SequencerConfig, TestCaseConfig},
    framework::TestFramework,
    test_case::{TestCase, TestCaseRunner},
};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use std::collections::HashMap;

struct CitreaBridgeMigrationE2E;

#[async_trait]
impl TestCase for CitreaBridgeMigrationE2E {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![])
    }

    fn test_config() -> TestCaseConfig {
        crate::test::e2e_citrea_config(TestCaseConfig {
            with_sequencer: true,
            with_batch_prover: true,
            with_light_client_prover: true,
            with_full_node: true,
            n_nodes: HashMap::from([(NodeKind::Bitcoin, 2)]),
            ..Default::default()
        })
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            bridge_initialize_params: get_bridge_params(),
            ..Default::default()
        }
    }

    fn light_client_prover_config() -> LightClientProverConfig {
        LightClientProverConfig {
            initial_da_height: CITREA_E2E_LCP_START_HEIGHT,
            ..Default::default()
        }
    }

    fn scan_l1_start_height() -> Option<u64> {
        Some(CITREA_E2E_LCP_START_HEIGHT)
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> citrea_e2e::Result<()> {
        let (sequencer, full_node, lc_prover, batch_prover, bitcoin_nodes) =
            start_citrea(Self::sequencer_config(), f).await?;
        crate::test::common::mark_citrea_e2e_test_started();
        let lc_prover = lc_prover.unwrap();
        let batch_prover = batch_prover.unwrap();

        let mut config = create_test_config_with_thread_name().await;
        update_config_with_citrea_e2e_values(
            &mut config,
            bitcoin_nodes.get(0).expect("There is a bitcoin node"),
            sequencer,
            Some((
                lc_prover.config.rollup.rpc.bind_host.as_str(),
                lc_prover.config.rollup.rpc.bind_port,
            )),
        )
        .await?;

        let rpc =
            ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None).await?;
        let citrea_client = CitreaClient::new(
            config.citrea_rpc_url.clone(),
            config.citrea_light_client_prover_url.clone(),
            config.citrea_chain_id,
            Some(SECRET_KEYS[0].to_string().parse().unwrap()),
            config.citrea_request_timeout,
            config.citrea_max_fee_per_gas,
        )
        .await
        .unwrap();
        let mut actors = create_actors::<CitreaClient>(&config).await;
        let bitcoin_rpcs = create_citrea_e2e_bitcoin_rpcs(&rpc, bitcoin_nodes).await?;

        let old_bridge_amount = config.protocol_paramset().bridge_amount;
        let mut e2e = CitreaE2EData {
            sequencer,
            full_node,
            lc_prover,
            batch_prover,
            bitcoin_nodes,
            bitcoin_rpcs,
            config: config.clone(),
            citrea_client: &citrea_client,
            rpc: &rpc,
        };
        let (_, move_txids, _, signer_xonly_pks) =
            run_citrea_e2e_deposits(&mut config, 2, &actors, &e2e).await?;

        tracing::info!("Withdrawing deposit 0 before the migration; deposit 1 stays live");
        register_deposits_to_citrea(&move_txids, &e2e, &actors).await;
        let old_withdrawal = register_new_withdrawals_to_citrea(1, &e2e, &actors)
            .await
            .remove(0);
        reimburse_with_optimistic_payout(
            &actors,
            0,
            &old_withdrawal.withdrawal_outpoint,
            &old_withdrawal.optimistic.output,
            &old_withdrawal.optimistic.signature,
            &e2e,
            move_txids[0],
        )
        .await
        .unwrap();

        tracing::info!("Lowering the Bridge deposit amount with BridgeMigration");
        let new_bridge_amount = Amount::from_int_btc(2);
        let split_deposits = citrea_client
            .migrate_bridge_deposit_amount_for_e2e(new_bridge_amount, sequencer)
            .await
            .unwrap();
        let [split] = split_deposits.as_slice() else {
            panic!("expected one live deposit to be split, got {split_deposits:?}");
        };
        assert_eq!(split.source_move_txid, move_txids[1]);
        assert_eq!(
            Amount::from_sat(new_bridge_amount.to_sat() * split.parts.len() as u64),
            old_bridge_amount
        );

        tracing::info!("Restarting every actor with bridge_amount = {new_bridge_amount}");
        let mut paramset = *config.protocol_paramset();
        paramset.bridge_amount = new_bridge_amount;
        config.protocol_paramset = Box::leak(Box::new(paramset));
        e2e.config = config.clone();
        actors
            .restart_with_protocol_paramset(config.protocol_paramset)
            .await
            .unwrap();

        tracing::info!("Splitting the live vault into one replacement deposit per part");
        let synthetic_move_txids: Vec<Txid> = split.parts.iter().map(|(_, txid)| *txid).collect();
        let split_txid = send_replacement_deposit_split_tx(
            &config,
            &rpc,
            move_txids[1],
            old_bridge_amount,
            &synthetic_move_txids,
            &actors,
            signer_xonly_pks,
        )
        .await
        .unwrap();

        let mut replacement_move_txids = Vec::with_capacity(split.parts.len());
        for (vout, synthetic_move_txid) in synthetic_move_txids.iter().enumerate() {
            let (_, move_txid, _) = run_replacement_deposit_for_outpoint(
                &rpc,
                OutPoint {
                    txid: split_txid,
                    vout: vout as u32,
                },
                *synthetic_move_txid,
                &actors,
            )
            .await
            .unwrap();
            replacement_move_txids.push(move_txid);
        }
        tracing::info!("Replacing the synthetic Bridge deposits");
        let replacements: Vec<(Txid, u32)> = replacement_move_txids
            .iter()
            .zip(&split.parts)
            .map(|(move_txid, (deposit_index, _))| (*move_txid, *deposit_index))
            .collect();
        register_replacement_deposits_to_citrea(&e2e, &replacements, &actors)
            .await
            .unwrap();

        tracing::info!("Withdrawing two replaced deposits");
        let withdrawals = register_new_withdrawals_to_citrea(2, &e2e, &actors).await;
        reimburse_with_optimistic_payout(
            &actors,
            split.parts[0].0,
            &withdrawals[0].withdrawal_outpoint,
            &withdrawals[0].optimistic.output,
            &withdrawals[0].optimistic.signature,
            &e2e,
            replacement_move_txids[0],
        )
        .await
        .unwrap();

        let (op0_db, op0_xonly_pk) = actors.get_operator_db_and_xonly_pk_by_index(0).await;
        let reimburse_connector = payout_and_start_kickoff(
            actors.get_operator_client_by_index(0),
            op0_xonly_pk,
            &op0_db,
            split.parts[1].0,
            &withdrawals[1].withdrawal_outpoint,
            &withdrawals[1].operator.output,
            &withdrawals[1].operator.signature,
            &e2e,
            &actors,
        )
        .await;
        ensure_outpoint_spent_while_synced(&rpc, reimburse_connector, &actors, Some(&e2e))
            .await
            .unwrap();

        tracing::info!("Depositing at the new bridge amount");
        let (_, new_move_txids, _, _) =
            run_citrea_e2e_deposits(&mut config, 1, &actors, &e2e).await?;
        register_deposits_to_citrea(&new_move_txids, &e2e, &actors).await;
        let new_deposit_index = citrea_client
            .contract
            .depositTxIdToIndex(FixedBytes::from(new_move_txids[0].to_byte_array()))
            .call()
            .await
            .unwrap();
        let last_split_index = split.parts.last().expect("split has parts").0;
        assert_eq!(new_deposit_index, U256::from(last_split_index + 2));

        Ok(())
    }
}

/// Tests lowering the bridge amount from 10 BTC to 2 BTC with `BridgeMigration`.
///
/// # Arrange
/// * Two 10 BTC deposits; deposit 0 is withdrawn with an optimistic payout.
///
/// # Act
/// * The Bridge is paused and upgraded to `BridgeMigration`, which pads the withdrawal of
///   deposit 1, splits it into five synthetic 2 BTC deposits and sets the deposit amount. The
///   Bridge is then upgraded back and unpaused.
/// * Every actor restarts with `bridge_amount` = 2 BTC.
/// * The security council splits the deposit 1 vault into five 2 BTC replacement deposits, one
///   per synthetic deposit, and each is signed and registered with `replaceDeposit`.
///
/// # Assert
/// * One replaced deposit is withdrawn with an optimistic payout, and one with an operator
///   payout that is reimbursed through a kickoff.
/// * A new 2 BTC deposit is accepted by the Bridge.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "Run in standalone VM in CI"]
async fn citrea_bridge_migration_e2e() -> citrea_e2e::Result<()> {
    initialize_logger(None).expect("Failed to initialize logger");
    crate::test::common::run_citrea_e2e_with_retry(|| {
        TestCaseRunner::new(CitreaBridgeMigrationE2E).run()
    })
    .await
}
