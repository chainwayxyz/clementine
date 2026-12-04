use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, Txid};
use bitcoincore_rpc::RpcApi;
use bridge_circuit_host::sp1::verify_receipt;
use circuits_lib::common::light_client::{
    REGTEST_LIGHT_CLIENT_PROGRAM_KEY, TESTNET4_LIGHT_CLIENT_PROGRAM_KEY,
};

use super::*;
use crate::test::common::{
    citrea::MockCitreaClient, create_regtest_rpc, create_test_config_with_thread_name,
};

#[tokio::test]
async fn mock_state_is_resolved_by_l1_height() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let bitcoin_rpc = regtest.rpc().clone();
    let tip_height = u32::try_from(bitcoin_rpc.get_block_count().await.unwrap()).unwrap();
    let finalized_height = config
        .finality_depth
        .latest_finalized_height(tip_height)
        .unwrap();
    let checkpoint_height = finalized_height.checked_sub(1).unwrap();
    let deposit_height = checkpoint_height.checked_sub(1).unwrap();

    let mut client = MockCitreaClient::from_config(&config).await.unwrap();
    let move_txid = Txid::from_byte_array([3; 32]);
    let withdrawal_outpoint = OutPoint::new(Txid::from_byte_array([4; 32]), 0);
    client
        .insert_deposit_move_txid(u64::from(deposit_height), move_txid)
        .await;
    client
        .insert_withdrawal_utxo(u64::from(checkpoint_height), withdrawal_outpoint)
        .await;
    client
        .set_latest_lcp_height(u64::from(checkpoint_height))
        .await;

    let checkpoint_hash = bitcoin_rpc
        .get_block_hash(u64::from(checkpoint_height))
        .await
        .unwrap();
    let receipt = client
        .get_light_client_receipt(u64::from(checkpoint_height), checkpoint_hash)
        .await
        .unwrap()
        .unwrap();
    // The mock client serves mock receipts, which only test networks accept.
    let verify = |program, network| verify_receipt(&receipt, program, network);
    verify(REGTEST_LIGHT_CLIENT_PROGRAM_KEY, bitcoin::Network::Regtest)
        .await
        .unwrap();
    assert!(
        verify(TESTNET4_LIGHT_CLIENT_PROGRAM_KEY, bitcoin::Network::Regtest)
            .await
            .is_err()
    );
    assert!(
        verify(REGTEST_LIGHT_CLIENT_PROGRAM_KEY, bitcoin::Network::Bitcoin)
            .await
            .is_err()
    );

    let resolver = CitreaStateResolver::new(client.clone(), bitcoin_rpc, &config, None);

    // Reverse lookup does not produce complete Bridge state before the withdrawal is set.
    assert!(resolver
        .bridge_state_for_move_at_l1_height(move_txid, deposit_height)
        .await
        .unwrap()
        .is_none());

    let state = resolver.latest_bridge_state(0).await.unwrap();
    assert_eq!(state.move_txid, move_txid);
    assert_eq!(state.withdrawal_outpoint, withdrawal_outpoint);

    let state = resolver
        .bridge_state_for_move_at_l1_height(move_txid, checkpoint_height)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.storage_proof.index, 0);
    assert_eq!(state.withdrawal_outpoint, withdrawal_outpoint);
    assert!(resolver
        .bridge_state_for_move_at_l1_height(Txid::from_byte_array([9; 32]), checkpoint_height)
        .await
        .unwrap()
        .is_none());

    let later_move_txid = Txid::from_byte_array([5; 32]);
    // `Bridge.withdraw` stores `outputId` as `bytes4`, so vout can be `u32::MAX`.
    let later_withdrawal_outpoint = OutPoint::new(Txid::from_byte_array([6; 32]), u32::MAX);
    client
        .insert_deposit_move_txid(u64::from(finalized_height), later_move_txid)
        .await;
    client
        .insert_withdrawal_utxo(u64::from(finalized_height), later_withdrawal_outpoint)
        .await;
    client
        .set_latest_lcp_height(u64::from(finalized_height))
        .await;
    let checkpoint = resolver.latest_checkpoint().await.unwrap();
    let state = resolver
        .bridge_state_at_checkpoint(&checkpoint, 1)
        .await
        .unwrap();
    assert_eq!(state.move_txid, later_move_txid);
    assert_eq!(state.withdrawal_outpoint, later_withdrawal_outpoint);
    assert_eq!(state.storage_proof.index, 1);
    assert_eq!(state.l1_height, finalized_height);

    let operator = crate::test::common::test_xonly_pk(11);
    let operator_collateral = OutPoint::new(Txid::from_byte_array([7; 32]), 2);
    assert!(resolver
        .verified_operator_collateral(operator)
        .await
        .is_err());
    MockCitreaClient::set_test_clementine_actor_set(
        config.citrea_rpc_url.clone(),
        config.citrea_light_client_prover_url.clone(),
        config.citrea_chain_id,
        None,
        crate::citrea::TestClementineActorSet {
            bridge_version: 0,
            security_council: config.security_council.clone(),
            signers: vec![crate::test::common::test_xonly_pk(12)],
            candidate_operators: vec![operator],
            operator_collaterals: vec![(operator, operator_collateral)],
            candidate_watchtowers: vec![crate::test::common::test_xonly_pk(13)],
        },
    )
    .await
    .unwrap();
    assert_eq!(
        resolver
            .verified_operator_collateral(operator)
            .await
            .unwrap(),
        operator_collateral
    );
}

#[tokio::test]
async fn cached_checkpoint_fallback_survives_lcp_outage_while_fresh_fails() {
    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let bitcoin_rpc = regtest.rpc().clone();
    let db = crate::database::Database::new(&config).await.unwrap();
    let tip_height = u32::try_from(bitcoin_rpc.get_block_count().await.unwrap()).unwrap();
    let finalized_height = config
        .finality_depth
        .latest_finalized_height(tip_height)
        .unwrap();

    let mut client = MockCitreaClient::from_config(&config).await.unwrap();
    let move_txid = Txid::from_byte_array([3; 32]);
    let withdrawal_outpoint = OutPoint::new(Txid::from_byte_array([4; 32]), 0);
    let operator = crate::test::common::test_xonly_pk(21);
    let operator_collateral = OutPoint::new(Txid::from_byte_array([7; 32]), 1);
    client
        .insert_deposit_move_txid(u64::from(finalized_height), move_txid)
        .await;
    client
        .insert_withdrawal_utxo(u64::from(finalized_height), withdrawal_outpoint)
        .await;
    client
        .set_latest_lcp_height(u64::from(finalized_height))
        .await;
    MockCitreaClient::set_test_clementine_actor_set(
        config.citrea_rpc_url.clone(),
        config.citrea_light_client_prover_url.clone(),
        config.citrea_chain_id,
        None,
        crate::citrea::TestClementineActorSet {
            bridge_version: 0,
            security_council: config.security_council.clone(),
            signers: vec![crate::test::common::test_xonly_pk(22)],
            candidate_operators: vec![operator],
            operator_collaterals: vec![(operator, operator_collateral)],
            candidate_watchtowers: vec![crate::test::common::test_xonly_pk(23)],
        },
    )
    .await
    .unwrap();

    let resolver = CitreaStateResolver::new(
        client.clone(),
        bitcoin_rpc.clone(),
        &config,
        Some(db.clone()),
    );
    let fresh = resolver.latest_checkpoint().await.unwrap();
    assert_eq!(fresh.l1_height, finalized_height);

    // An LCP that serves an older checkpoint must not hide state from the persisted newer one.
    client
        .set_latest_lcp_height(u64::from(finalized_height - 1))
        .await;
    assert_eq!(
        resolver.latest_checkpoint().await.unwrap().l1_height,
        finalized_height - 1
    );
    assert_eq!(
        resolver
            .latest_or_cached_checkpoint()
            .await
            .unwrap()
            .l1_height,
        finalized_height
    );
    assert_eq!(
        resolver.latest_bridge_state(0).await.unwrap().move_txid,
        move_txid
    );
    client
        .set_latest_lcp_height(u64::from(finalized_height))
        .await;

    // Simulate temporary LCP outage: fresh fails, cached fallback succeeds.
    client.set_lcp_available(false).await;
    assert!(resolver.latest_checkpoint().await.is_err());

    let fallback = resolver.latest_or_cached_checkpoint().await.unwrap();
    assert_eq!(fallback.l1_height, fresh.l1_height);
    assert_eq!(fallback.l2_height, fresh.l2_height);
    assert_eq!(fallback.l2_state_root, fresh.l2_state_root);

    let bridge_state = resolver.latest_bridge_state(0).await.unwrap();
    assert_eq!(bridge_state.move_txid, move_txid);
    assert_eq!(bridge_state.withdrawal_outpoint, withdrawal_outpoint);
    assert_eq!(
        resolver
            .verified_operator_collateral(operator)
            .await
            .unwrap(),
        operator_collateral
    );

    // A raised finality depth makes the persisted checkpoint not final, so there is no fallback.
    let mut deeper_config = config.clone();
    deeper_config.finality_depth =
        clementine_config::FinalityDepth::new(config.finality_depth.get() + 1).unwrap();
    let deeper_resolver =
        CitreaStateResolver::new(client.clone(), bitcoin_rpc, &deeper_config, Some(db));
    assert!(deeper_resolver.latest_or_cached_checkpoint().await.is_err());

    // A checkpoint final under the raised depth replaces the stored one that is not, so the
    // fallback works again in the next outage.
    client.set_lcp_available(true).await;
    assert_eq!(
        deeper_resolver.latest_checkpoint().await.unwrap().l1_height,
        finalized_height - 1
    );
    client.set_lcp_available(false).await;
    assert_eq!(
        deeper_resolver
            .latest_or_cached_checkpoint()
            .await
            .unwrap()
            .l1_height,
        finalized_height - 1
    );
}
