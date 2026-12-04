//! # Reorg Tests
//!
//! This module contains tests that check the behavior of the some components
//! in the event of a reorg.

use crate::actor::Actor;
use crate::database::Database;
use crate::proto::Deposit;
use crate::protocol::deposit::{BaseDepositData, DepositInfo, DepositType};
use crate::test::common::citrea::MockCitreaClient;
use crate::test::common::tx_utils::{
    create_bumpable_tx, spawn_tx_sender, wait_for_fee_payer_utxos_to_be_in_mempool,
};
use crate::test::common::{
    citrea, create_actors, create_test_config_with_thread_name, get_deposit_address,
    mine_once_after_in_mempool, setup_aggregator_with_source_confirmation_retry,
};
use crate::tx_sender::{TxSender, TxSenderClient};
use crate::utils::FeePayingType;
use bitcoin::Txid;
use bitcoincore_rpc::RpcApi;
use citrea_e2e::bitcoin::DEFAULT_FINALITY_DEPTH;
use citrea_e2e::config::BitcoinConfig;
use citrea_e2e::node::NodeKind;
use citrea_e2e::test_case::TestCaseRunner;
use citrea_e2e::Result;
use citrea_e2e::{config::TestCaseConfig, framework::TestFramework, test_case::TestCase};
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::EVMAddress;
use std::collections::HashMap;
use std::time::Duration;
use tonic::async_trait;

struct TxSenderReorgBehavior;
#[async_trait]
impl TestCase for TxSenderReorgBehavior {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![])
    }

    fn test_config() -> TestCaseConfig {
        crate::test::e2e_citrea_config(TestCaseConfig {
            with_sequencer: true,
            with_batch_prover: false,
            n_nodes: HashMap::from([(NodeKind::Bitcoin, 2)]),
            ..Default::default()
        })
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        citrea::ensure_citrea_rpc_servers_bound(f)?;
        crate::test::common::mark_citrea_e2e_test_started();
        let (da0, da1) = (
            f.bitcoin_nodes.get(0).unwrap(),
            f.bitcoin_nodes.get(1).unwrap(),
        );

        let mut config = create_test_config_with_thread_name().await;
        citrea::update_config_with_citrea_e2e_values(
            &mut config,
            da0,
            f.sequencer.as_ref().expect("Sequencer is present"),
            None,
        )
        .await?;

        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();

        let actor = Actor::new(config.secret_key, config.protocol_paramset.network);
        let db = Database::new(&config).await.unwrap();

        let tx_sender_rpc = rpc
            .clone()
            .with_mempool(&config.mempool, config.protocol_paramset.network)
            .unwrap();
        let tx_sender = TxSender::with_rpc(config.tx_sender_config(), tx_sender_rpc)
            .await
            .unwrap();
        let tx_sender_client: TxSenderClient = tx_sender.client();
        let _tx_sender_task = spawn_tx_sender(tx_sender).await;

        let tx = create_bumpable_tx(
            &rpc,
            &actor,
            config.protocol_paramset.network,
            FeePayingType::CPFP,
            false,
        )
        .await
        .unwrap();
        let txid = tx.compute_txid();

        // Reorg will happen before the deposit tx.
        f.bitcoin_nodes.disconnect_nodes().await?;

        let mut dbtx = db.begin_transaction().await.unwrap();
        let id = tx_sender_client
            .insert_try_to_send(&mut dbtx, None, &tx, FeePayingType::CPFP, None, &[])
            .await
            .unwrap();
        dbtx.commit().await.unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;
        rpc.mine_blocks(1).await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        rpc.mine_blocks(1).await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        mine_once_after_in_mempool(&rpc, txid, Some("bumpable_cpfp_tx"), None).await?;

        assert!(rpc
            .get_raw_transaction_info(&txid, None)
            .await
            .unwrap()
            .blockhash
            .is_some());

        let fee_payer = tx_sender_client
            .db
            .list_fee_payer_tracking_rows(None, id)
            .await
            .unwrap()[0]
            .txid;
        assert!(rpc
            .get_raw_transaction_info(&fee_payer, None)
            .await
            .unwrap()
            .blockhash
            .is_some());

        let before_reorg_tip_height: u64 = da0.get_block_count().await?;
        let before_reorg_tip_hash = da0.get_best_block_hash().await?;

        tracing::info!(
            "da0 height: {}, da1 height: {}",
            da0.get_block_count().await?,
            da1.get_block_count().await?,
        );

        let block_diff = da0.get_block_count().await? - da1.get_block_count().await?;

        assert!(
            block_diff <= DEFAULT_FINALITY_DEPTH,
            "difference between da0 and da1 is too large: {block_diff}",
        );

        // Make the second branch longer and perform a reorg.
        da1.generate(block_diff + 1).await.unwrap();
        f.bitcoin_nodes.connect_nodes().await?;
        f.bitcoin_nodes.wait_for_sync(None).await?;

        // Check that reorg happened.
        let current_tip_height = rpc.get_block_count().await?;
        assert_eq!(
            before_reorg_tip_height + 1,
            current_tip_height,
            "Re-org did not occur"
        );
        let current_tip_hash = rpc.get_block_hash(current_tip_height).await?;
        assert_ne!(
            before_reorg_tip_hash, current_tip_hash,
            "Re-org did not occur"
        );

        assert!(rpc
            .get_raw_transaction_info(&txid, None)
            .await
            .unwrap()
            .blockhash
            .is_none());

        let fee_payer = tx_sender_client
            .db
            .list_fee_payer_tracking_rows(None, id)
            .await
            .unwrap()[0]
            .txid;
        tracing::info!(
            "fee_payer: {:?}",
            rpc.get_mempool_entry(&fee_payer).await.unwrap()
        );
        tracing::info!("fee payer txid: {:?}, main txid: {:?}", fee_payer, txid);

        tracing::info!(
            "Main cpfp mempool entry: {:?}",
            rpc.get_mempool_entry(&txid).await
        );

        assert!(rpc
            .get_raw_transaction_info(&fee_payer, None)
            .await
            .unwrap()
            .blockhash
            .is_none());

        rpc.mine_blocks(1).await.unwrap();

        assert!(rpc
            .get_raw_transaction_info(&fee_payer, None)
            .await
            .unwrap()
            .blockhash
            .is_some());

        // With Bitcoin v31, the feepayer + cpfp 1p1c package can both be in the mempool together
        // so they will get mined together in the same block
        assert!(rpc
            .get_raw_transaction_info(&txid, None)
            .await
            .unwrap()
            .blockhash
            .is_some(),);

        Ok(())
    }
}

#[tokio::test]
async fn reorg_on_cpfp_tx() -> Result<()> {
    crate::test::common::run_citrea_e2e_with_retry(|| {
        TestCaseRunner::new(TxSenderReorgBehavior).run()
    })
    .await
}

struct ReorgOnDeposit;
#[async_trait]
impl TestCase for ReorgOnDeposit {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![])
    }

    fn test_config() -> TestCaseConfig {
        crate::test::e2e_citrea_config(TestCaseConfig {
            with_sequencer: true,
            with_batch_prover: false,
            n_nodes: HashMap::from([(NodeKind::Bitcoin, 2)]),
            ..Default::default()
        })
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        citrea::ensure_citrea_rpc_servers_bound(f)?;
        crate::test::common::mark_citrea_e2e_test_started();
        let (da0, da1) = (
            f.bitcoin_nodes.get(0).unwrap(),
            f.bitcoin_nodes.get(1).unwrap(),
        );

        let mut config = create_test_config_with_thread_name().await;
        citrea::update_config_with_citrea_e2e_values(
            &mut config,
            da0,
            f.sequencer.as_ref().expect("Sequencer is present"),
            None,
        )
        .await?;

        let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
            .await
            .unwrap();

        let actors = create_actors::<MockCitreaClient>(&config).await;
        let mut aggregator = actors.get_aggregator();

        let evm_address = EVMAddress([1u8; 20]);
        let actor = Actor::new(config.secret_key, config.protocol_paramset().network);

        let signer_xonly_pks =
            setup_aggregator_with_source_confirmation_retry(&config, &rpc, &actors).await?;

        let (deposit_address, _) =
            get_deposit_address(&config, evm_address, signer_xonly_pks.clone()).unwrap();
        let deposit_outpoint = rpc
            .send_to_address(&deposit_address, config.protocol_paramset().bridge_amount)
            .await
            .unwrap();

        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        mine_once_after_in_mempool(&rpc, deposit_outpoint.txid, Some("Deposit outpoint"), None)
            .await?;

        // Reorg will happen before the deposit tx.
        f.bitcoin_nodes.disconnect_nodes().await?;

        let deposit_info = DepositInfo {
            deposit_outpoint,
            deposit_type: DepositType::BaseDeposit(BaseDepositData {
                evm_address,
                recovery_taproot_address: actor.address.as_unchecked().to_owned(),
            }),
        };
        let deposit: Deposit = deposit_info.clone().into();

        let move_txid: Txid = aggregator
            .new_deposit(deposit)
            .await
            .expect("Failed to make a request")
            .into_inner()
            .try_into()
            .unwrap();

        // Wait till tx_sender can send the fee_payer_tx to the mempool and then mine it
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        rpc.mine_blocks(1).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        mine_once_after_in_mempool(&rpc, move_txid, Some("Move tx"), None).await?;

        // Move tx is on-chain.
        assert!(rpc
            .get_raw_transaction_info(&move_txid, None)
            .await
            .unwrap()
            .blockhash
            .is_some());
        let before_reorg_tip_height: u64 = da0.get_block_count().await?;
        let before_reorg_tip_hash = da0.get_best_block_hash().await?;

        tracing::info!(
            "da0 height: {}, da1 height: {}",
            da0.get_block_count().await?,
            da1.get_block_count().await?,
        );

        let block_diff = da0.get_block_count().await? - da1.get_block_count().await?;

        assert!(
            block_diff < DEFAULT_FINALITY_DEPTH,
            "difference between da0 and da1 is too large: {block_diff}",
        );

        // Make the second branch longer and perform a reorg.
        da1.generate(block_diff + 1).await.unwrap();

        tracing::info!(
            "da0 height: {}, da1 height: {}",
            da0.get_block_count().await?,
            da1.get_block_count().await?,
        );

        f.bitcoin_nodes.connect_nodes().await?;
        f.bitcoin_nodes.wait_for_sync(None).await?;

        // Check that reorg happened.
        let current_tip_height = rpc.get_block_count().await?;
        assert_eq!(
            before_reorg_tip_height + 1,
            current_tip_height,
            "Re-org did not occur"
        );
        let current_tip_hash = rpc.get_block_hash(current_tip_height).await?;
        assert_ne!(
            before_reorg_tip_hash, current_tip_hash,
            "Re-org did not occur"
        );

        assert!(rpc
            .get_raw_transaction_info(&move_txid, None)
            .await
            .unwrap()
            .blockhash
            .is_none());

        // First mine once for fee payer tx of move tx + deposit tx to be included in chain
        let aggregator_db = Database::new(&actors.aggregator.config).await?;
        wait_for_fee_payer_utxos_to_be_in_mempool(&rpc, aggregator_db.clone(), move_txid)
            .await
            .map_err(BridgeError::from)?;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        rpc.mine_blocks(1).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        // now mine again for move tx to be included in chain
        mine_once_after_in_mempool(&rpc, move_txid, Some("Move tx"), None).await?;

        // Move tx should be on-chain.
        assert!(rpc
            .get_raw_transaction_info(&move_txid, None)
            .await
            .unwrap()
            .blockhash
            .is_some());

        Ok(())
    }
}

#[tokio::test]
#[serial_test::serial]
async fn reorg_on_deposit() -> Result<()> {
    crate::test::common::run_citrea_e2e_with_retry(|| TestCaseRunner::new(ReorgOnDeposit).run())
        .await
}
