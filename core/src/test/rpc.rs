use bitcoin::secp256k1::{rand, SecretKey};
use bitcoin::Amount;
use bitcoin::{Address, OutPoint, Transaction};
use bitcoincore_rpc::json::ScanTxOutRequest;
use bitcoincore_rpc::RpcApi;

use crate::actor::Actor;
use crate::config::protocol::REGTEST_PARAMSET;
use crate::proto::{
    FeeType, KickoffId, KickoffSlotKind, Outpoints, RawSignedTx, SendTxRequest, TransactionRequest,
};
use crate::protocol::ids::{KickoffConnector, RoundIdx, TransactionType};
use crate::protocol::tx::{
    end_round::{self, EndRoundOutput},
    ready_to_reimburse::{self, ReadyToReimburseOutput},
    round::{self, RoundOutput},
};
use crate::test::common::citrea::MockCitreaClient;
use crate::test::common::clementine_utils::{
    create_signed_kickoff_connector_burn, end_round_after_kickoffs_are_finalized,
};
use crate::test::common::tx_utils::get_tx_from_signed_txs_with_type;
use crate::test::common::{
    create_regtest_rpc, create_test_config_with_thread_name,
    register_mock_citrea_deposit_move_txid, run_single_deposit, test_actors::TestActors,
};

#[tokio::test]
async fn operator_transfer_to_btc_wallet() {
    use crate::test::common::tx_utils::ensure_tx_onchain_while_synced;

    let mut config = create_test_config_with_thread_name().await;
    let regtest = create_regtest_rpc(&mut config).await;
    let rpc = regtest.rpc();

    // do not start unnecessary signers and operators with TestActors
    config.test_params.all_operators_secret_keys = vec![];
    config.test_params.all_signers_secret_keys = vec![SecretKey::new(&mut rand::thread_rng())];
    let mut test_actors = TestActors::<MockCitreaClient>::new(&config).await.unwrap();

    // create new config for the operator
    let operator_secret_key = SecretKey::new(&mut rand::thread_rng());
    let signer = Actor::new(operator_secret_key, config.protocol_paramset().network);
    let operator_address = signer.address.clone();

    // create collateral funding outpoint
    let collateral_outpoint = rpc
        .send_to_address(
            &signer.address,
            config.protocol_paramset().collateral_funding_amount,
        )
        .await
        .unwrap();
    rpc.mine_blocks(1).await.unwrap();

    test_actors
        .add_operator(operator_secret_key, Some(collateral_outpoint))
        .await
        .unwrap();

    let operator_index = test_actors.operator_next_index - 1;
    let mut operator_client = test_actors.get_operator_client_by_index(operator_index);
    let operator_config = &test_actors
        .get_operator_by_index(operator_index)
        .expect("operator was just added")
        .config;
    let operator_wallet_rpc = clementine_extended_rpc::ExtendedBitcoinRpc::connect(
        &operator_config.bitcoin_rpc,
        operator_config.finality_depth,
        None,
    )
    .await
    .unwrap();

    // send some funds to the operator's address
    let utxo = rpc
        .send_to_address(&signer.address, Amount::from_sat(1000))
        .await
        .unwrap();
    let utxo2 = rpc
        .send_to_address(&signer.address, Amount::from_sat(2000))
        .await
        .unwrap();
    let utxo3 = rpc
        .send_to_address(&signer.address, Amount::from_sat(3000))
        .await
        .unwrap();

    rpc.mine_blocks(1).await.unwrap();
    let operator_descriptor = format!("addr({operator_address})");
    let scan_request = ScanTxOutRequest::Single(operator_descriptor);

    let check_if_outpoints_are_in_address = async |outpoints: &[OutPoint]| -> bool {
        let operator_outpoints = rpc
            .scan_tx_out_set_blocking(std::slice::from_ref(&scan_request))
            .await
            .unwrap();
        let operator_outpoints = operator_outpoints
            .unspents
            .into_iter()
            .map(|utxo| OutPoint::new(utxo.txid, utxo.vout))
            .collect::<Vec<_>>();
        for outpoint in outpoints {
            if !operator_outpoints.contains(outpoint) {
                return false;
            }
        }
        true
    };
    assert!(check_if_outpoints_are_in_address(&[utxo, utxo2, utxo3]).await);
    assert!(!check_if_outpoints_are_in_address(&[OutPoint::null()]).await);

    let raw_signed_tx = operator_client
        .internal_transfer_to_btc_wallet(Outpoints {
            outpoints: vec![utxo.into(), utxo2.into()],
        })
        .await
        .unwrap()
        .into_inner()
        .raw_tx;

    let signed_tx: Transaction = bitcoin::consensus::deserialize(&raw_signed_tx).unwrap();

    let output_scriptpubkey = &signed_tx.output[0].script_pubkey;
    let output_address =
        Address::from_script(output_scriptpubkey, config.protocol_paramset().network).unwrap();

    // check if output address belongs to btc wallet
    let is_own_address = operator_wallet_rpc
        .get_address_info(&output_address)
        .await
        .unwrap()
        .is_mine
        .unwrap_or(false);
    assert!(is_own_address);

    rpc.mine_blocks(1).await.unwrap();
    assert!(!check_if_outpoints_are_in_address(&[utxo, utxo2, utxo3]).await);
    assert!(check_if_outpoints_are_in_address(&[utxo3]).await);

    // include non operator utxo and check if it fails
    let random_utxo = rpc
        .send_to_address(
            &rpc.get_new_address(None, None)
                .await
                .unwrap()
                .assume_checked(),
            Amount::from_sat(1000),
        )
        .await
        .unwrap();
    assert!(operator_client
        .internal_transfer_to_btc_wallet(Outpoints {
            outpoints: vec![random_utxo.into(), utxo3.into()],
        })
        .await
        .is_err());
    assert!(check_if_outpoints_are_in_address(&[utxo3]).await);

    // Payout-wallet inputs, including non-denominated outputs, can be retrieved
    // in the same transaction as regular operator-key inputs.
    let payout_wallet = Actor::new(
        operator_config.payout_wallet_secret_key(),
        config.protocol_paramset().network,
    );
    let payout_wallet_utxo = rpc
        .send_to_address(&payout_wallet.address, Amount::from_sat(4_000))
        .await
        .unwrap();
    rpc.mine_blocks(1).await.unwrap();
    let transfer = operator_client
        .internal_transfer_to_btc_wallet(Outpoints {
            outpoints: vec![utxo3.into(), payout_wallet_utxo.into()],
        })
        .await
        .unwrap()
        .into_inner();
    let transfer: Transaction = bitcoin::consensus::deserialize(&transfer.raw_tx).unwrap();
    assert!(transfer
        .input
        .iter()
        .any(|input| input.previous_output == payout_wallet_utxo));
    rpc.mine_blocks(1).await.unwrap();
    assert!(rpc
        .get_tx_out(
            &payout_wallet_utxo.txid,
            payout_wallet_utxo.vout,
            Some(true)
        )
        .await
        .unwrap()
        .is_none());

    // check that operator's collateral cannot be sent
    let collateral_error = operator_client
        .internal_transfer_to_btc_wallet(Outpoints {
            outpoints: vec![collateral_outpoint.into()],
        })
        .await
        .unwrap_err();
    assert!(collateral_error
        .message()
        .contains("Cannot transfer collateral outpoint"));

    // create deposit and check collateral for all rounds and ready to reimburse txs
    let (deposit_info, move_txid, ..) =
        run_single_deposit::<MockCitreaClient>(&mut config, rpc.clone(), None, &test_actors, None)
            .await
            .unwrap();
    register_mock_citrea_deposit_move_txid(&config, rpc, &test_actors, move_txid)
        .await
        .unwrap();
    test_actors
        .ensure_operator_deposit_signatures(operator_index, move_txid)
        .await
        .unwrap();

    let num_rounds = config.protocol_paramset().num_round_txs;
    for round in RoundIdx::iter(num_rounds) {
        let round_idx = round.0;
        use crate::test::common::{
            mine_once_after_in_mempool, tx_utils::get_txid_where_utxo_is_spent_while_synced,
        };

        rpc.mine_blocks(config.protocol_paramset().timelock_to_ready_to_reimburse as u64 + 2)
            .await
            .unwrap();

        let round_txs = operator_client
            .internal_create_signed_txs(TransactionRequest {
                deposit_outpoint: Some(deposit_info.deposit_outpoint.into()),
                kickoff_id: Some(KickoffId {
                    round_idx: round.into_u32().expect("test round index should fit u32"),
                    operator_xonly_pk: signer.xonly_pk.serialize().to_vec(),
                    slot_index: 0,
                    slot_kind: KickoffSlotKind::Regular as i32,
                }),
            })
            .await
            .unwrap()
            .into_inner();

        let round_tx = get_tx_from_signed_txs_with_type(
            &round_txs,
            TransactionType::Round(RoundIdx::new(round_idx)),
        )
        .unwrap();
        let round_txid = round_tx.compute_txid();
        let external_burn_tx = create_signed_kickoff_connector_burn(
            &config,
            &test_actors,
            round,
            vec![KickoffConnector::Regular(0)],
        )
        .await
        .unwrap();

        // The first round has no preceding state transition to queue it, so submit it explicitly.
        if round == RoundIdx::new(0) {
            test_actors
                .get_aggregator()
                .internal_send_tx(SendTxRequest {
                    raw_tx: Some(RawSignedTx {
                        raw_tx: bitcoin::consensus::serialize(&round_tx),
                    }),
                    fee_type: FeeType::Cpfp as i32,
                })
                .await
                .unwrap();
        }

        mine_once_after_in_mempool(
            rpc,
            round_txid,
            Some(format!("{round:?} tx").as_str()),
            None,
        )
        .await
        .unwrap();

        test_actors
            .get_aggregator()
            .internal_send_tx(SendTxRequest {
                raw_tx: Some(RawSignedTx {
                    raw_tx: bitcoin::consensus::serialize(&external_burn_tx),
                }),
                fee_type: FeeType::Cpfp as i32,
            })
            .await
            .unwrap();
        mine_once_after_in_mempool(
            rpc,
            external_burn_tx.compute_txid(),
            Some(format!("{round:?} external kickoff burn tx").as_str()),
            None,
        )
        .await
        .unwrap();

        // check that collateral in round tx cannot be sent
        let round_collateral_outpoint = OutPoint::new(
            round_txid,
            round::spec(REGTEST_PARAMSET.num_kickoffs_per_round)
                .output_index(&RoundOutput::RemainingCollateral)
                .expect("round remaining collateral output must exist") as u32,
        );
        let round_collateral_error = operator_client
            .internal_transfer_to_btc_wallet(Outpoints {
                outpoints: vec![round_collateral_outpoint.into()],
            })
            .await
            .unwrap_err();
        assert!(round_collateral_error
            .message()
            .contains("Cannot transfer collateral outpoint"));

        // start the next round
        end_round_after_kickoffs_are_finalized(operator_client.clone(), rpc, &test_actors, None)
            .await
            .unwrap();

        let end_round_tx = get_tx_from_signed_txs_with_type(
            &round_txs,
            TransactionType::EndRound(RoundIdx::new(round_idx)),
        )
        .unwrap();
        let ready_to_reimburse_tx = get_tx_from_signed_txs_with_type(
            &round_txs,
            TransactionType::ReadyToReimburse(RoundIdx::new(round_idx)),
        )
        .unwrap();

        // Wait until burn-unused-kickoff-connectors and EndRound are on chain.
        get_txid_where_utxo_is_spent_while_synced(
            rpc,
            OutPoint::new(round_txid, 2),
            &test_actors,
            None,
        )
        .await
        .unwrap();
        let end_round_txid = end_round_tx.compute_txid();
        ensure_tx_onchain_while_synced(rpc, end_round_txid, &test_actors, None)
            .await
            .expect("EndRound tx failed to be onchain");

        let end_round_collateral_outpoint = OutPoint::new(
            end_round_txid,
            end_round::spec()
                .output_index(&EndRoundOutput::Collateral)
                .expect("end-round collateral output must exist") as u32,
        );
        let end_round_collateral_error = operator_client
            .internal_transfer_to_btc_wallet(Outpoints {
                outpoints: vec![end_round_collateral_outpoint.into()],
            })
            .await
            .expect_err("Should fail to transfer EndRound collateral to wallet");
        assert!(end_round_collateral_error
            .message()
            .contains("Cannot transfer collateral outpoint"));

        // Check that collateral in ReadyToReimburse cannot be sent.
        let ready_to_reimburse_txid = ready_to_reimburse_tx.compute_txid();
        ensure_tx_onchain_while_synced(rpc, ready_to_reimburse_txid, &test_actors, None)
            .await
            .expect("Ready to reimburse tx failed to be onchain");
        let ready_to_reimburse_collateral_outpoint = OutPoint::new(
            ready_to_reimburse_txid,
            ready_to_reimburse::spec()
                .output_index(&ReadyToReimburseOutput::Collateral)
                .expect("ready to reimburse collateral output must exist") as u32,
        );
        let ready_to_reimburse_collateral_error = operator_client
            .internal_transfer_to_btc_wallet(Outpoints {
                outpoints: vec![ready_to_reimburse_collateral_outpoint.into()],
            })
            .await;
        assert!(ready_to_reimburse_collateral_error
            .expect_err(
                format!("Should fail to transfer ReadyToReimburse collateral belonging to {round:?} to wallet").as_str(),
            )
            .message()
            .contains("Cannot transfer collateral outpoint"));
    }
}

#[tokio::test]
async fn get_entity_addresses_returns_role_specific_addresses() {
    use crate::operator::OperatorPayoutWallet;
    use crate::proto::entity_addresses_with_id::AddressesResult;
    use crate::proto::{Empty, EntityAddresses, EntityType};
    use crate::test::common::test_actors::entity_client;
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use std::collections::HashMap;
    use std::str::FromStr;

    let mut config = create_test_config_with_thread_name().await;
    let _regtest = create_regtest_rpc(&mut config).await;
    config.test_params.all_operators_secret_keys.truncate(1);
    config.test_params.all_signers_secret_keys.truncate(1);
    config.test_params.all_watchtower_secret_keys.truncate(1);

    let actors = TestActors::<MockCitreaClient>::new(&config).await.unwrap();
    let network = config.protocol_paramset().network;

    let response = actors
        .get_aggregator()
        .get_entity_addresses(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.entity_addresses.len(), 4);

    let mut by_role: HashMap<EntityType, EntityAddresses> = HashMap::new();
    for entry in response.entity_addresses {
        let entity_id = entry.entity_id.expect("entity_id must be present");
        let kind = EntityType::try_from(entity_id.kind).expect("valid entity type");
        let addresses = match entry
            .addresses_result
            .expect("addresses_result must be set")
        {
            AddressesResult::Addresses(addresses) => addresses,
            AddressesResult::Err(err) => {
                panic!("GetEntityAddresses failed for {kind:?}: {}", err.error)
            }
        };
        assert!(
            by_role.insert(kind, addresses).is_none(),
            "duplicate entry for {kind:?}"
        );
    }

    let assert_owned_wallet_address =
        |wallet_addr: &str, actor_cfg: &crate::config::BridgeConfig| {
            let addr = Address::from_str(wallet_addr)
                .expect("valid bitcoin address")
                .require_network(network)
                .expect("address matches network");
            let actor_cfg = actor_cfg.clone();
            async move {
                let wallet_rpc = ExtendedBitcoinRpc::connect(
                    &actor_cfg.bitcoin_rpc,
                    actor_cfg.finality_depth,
                    None,
                )
                .await
                .unwrap();
                assert!(
                    wallet_rpc
                        .get_address_info(&addr)
                        .await
                        .unwrap()
                        .is_mine
                        .unwrap_or(false),
                    "bitcoin_wallet_address {addr} must belong to the actor's Bitcoin Core wallet"
                );
                wallet_rpc.get_balance(None, None).await.unwrap().to_sat()
            }
        };

    // Operator: all role-specific addresses populated and stable across repeated calls.
    let operator = actors.get_operator_by_index(0).unwrap();
    let operator_cfg = &operator.config;
    let operator_actor = Actor::new(operator_cfg.secret_key, network);
    let op_addrs = &by_role[&EntityType::Operator];
    assert_eq!(op_addrs.xonly_pk, operator_actor.xonly_pk.to_string());
    assert_eq!(
        op_addrs.collateral_address.as_deref(),
        Some(operator_actor.address.to_string().as_str())
    );
    assert_eq!(
        op_addrs.payout_wallet_address.as_deref(),
        Some(
            OperatorPayoutWallet::signer_from_config(operator_cfg)
                .address
                .to_string()
                .as_str()
        )
    );
    assert_eq!(
        op_addrs.fee_collector_address.as_deref(),
        Some(
            operator_cfg
                .operator_config()
                .unwrap()
                .operator_fee_collector_address
                .clone()
                .require_network(network)
                .unwrap()
                .to_string()
                .as_str()
        )
    );
    assert_eq!(
        op_addrs.tx_sender_fee_payer_address.as_deref(),
        Some(operator_cfg.tx_sender_address().to_string().as_str())
    );
    assert_eq!(
        op_addrs.citrea_address,
        operator_cfg
            .citrea_secret_key()
            .map(|k| k.address().to_string())
    );
    let op_wallet_addr = op_addrs
        .bitcoin_wallet_address
        .as_deref()
        .expect("operator must return bitcoin_wallet_address");
    let op_wallet_balance = assert_owned_wallet_address(op_wallet_addr, operator_cfg).await;
    assert_eq!(
        op_addrs.bitcoin_wallet_balance_sats,
        Some(op_wallet_balance)
    );
    assert_eq!(op_addrs.tx_sender_fee_payer_balance_sats, Some(0));
    assert_eq!(op_addrs.sp1_network_address, None);
    assert_eq!(op_addrs.sp1_network_prove_balance_wei, None);

    // Fund a tracked fee-payer output and verify tx_sender_fee_payer_balance_sats reflects it.
    let fee_payer_amount = Amount::from_sat(123_456);
    let op_rpc =
        ExtendedBitcoinRpc::connect(&operator_cfg.bitcoin_rpc, operator_cfg.finality_depth, None)
            .await
            .unwrap();
    let fee_payer_outpoint = op_rpc
        .send_to_address(&operator_cfg.tx_sender_address(), fee_payer_amount)
        .await
        .unwrap();
    let op_tx_sender_db = clementine_tx_sender::TxSenderDb::connect(&operator_cfg.postgres)
        .await
        .unwrap();
    op_tx_sender_db
        .release_outputs(None, &[(fee_payer_outpoint, None)])
        .await
        .unwrap();

    let op_addrs_repeat = entity_client(operator.addr, operator_cfg)
        .unwrap()
        .get_addresses(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        op_addrs_repeat.bitcoin_wallet_address.as_deref(),
        Some(op_wallet_addr),
        "repeated GetAddresses calls must reuse the same labeled Bitcoin Core wallet address"
    );
    assert_eq!(
        op_addrs_repeat.tx_sender_fee_payer_balance_sats,
        Some(fee_payer_amount.to_sat())
    );
    assert_eq!(
        op_addrs_repeat.bitcoin_wallet_balance_sats,
        Some(op_rpc.get_balance(None, None).await.unwrap().to_sat())
    );

    // Watchtower: xonly_pk, bitcoin wallet, tx_sender fee-payer, optional citrea address.
    let watchtower = actors.get_watchtower_by_index(0).unwrap();
    let wt_cfg = &watchtower.config;
    let wt_actor = Actor::new(wt_cfg.secret_key, network);
    let wt_addrs = &by_role[&EntityType::Watchtower];
    assert_eq!(wt_addrs.xonly_pk, wt_actor.xonly_pk.to_string());
    assert_eq!(wt_addrs.collateral_address, None);
    assert_eq!(wt_addrs.payout_wallet_address, None);
    assert_eq!(wt_addrs.fee_collector_address, None);
    assert_eq!(
        wt_addrs.tx_sender_fee_payer_address.as_deref(),
        Some(wt_cfg.tx_sender_address().to_string().as_str())
    );
    assert_eq!(
        wt_addrs.citrea_address,
        wt_cfg.citrea_secret_key().map(|k| k.address().to_string())
    );
    let wt_wallet_addr = wt_addrs
        .bitcoin_wallet_address
        .as_deref()
        .expect("watchtower must return bitcoin_wallet_address");
    let wt_wallet_balance = assert_owned_wallet_address(wt_wallet_addr, wt_cfg).await;
    assert_eq!(
        wt_addrs.bitcoin_wallet_balance_sats,
        Some(wt_wallet_balance)
    );
    assert_eq!(wt_addrs.tx_sender_fee_payer_balance_sats, Some(0));
    assert_eq!(wt_addrs.sp1_network_address, None);
    assert_eq!(wt_addrs.sp1_network_prove_balance_wei, None);
    let wt_addrs_repeat = entity_client(watchtower.addr, wt_cfg)
        .unwrap()
        .get_addresses(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        wt_addrs_repeat.bitcoin_wallet_address.as_deref(),
        Some(wt_wallet_addr)
    );

    // Aggregator: xonly_pk, bitcoin wallet, tx_sender fee-payer, required citrea address.
    let agg_cfg = &actors.aggregator.config;
    let agg_actor = Actor::new(agg_cfg.secret_key, network);
    let agg_addrs = &by_role[&EntityType::Aggregator];
    assert_eq!(agg_addrs.xonly_pk, agg_actor.xonly_pk.to_string());
    assert_eq!(agg_addrs.collateral_address, None);
    assert_eq!(agg_addrs.payout_wallet_address, None);
    assert_eq!(agg_addrs.fee_collector_address, None);
    assert_eq!(
        agg_addrs.tx_sender_fee_payer_address.as_deref(),
        Some(agg_cfg.tx_sender_address().to_string().as_str())
    );
    assert_eq!(
        agg_addrs.citrea_address,
        Some(
            agg_cfg
                .aggregator_config()
                .unwrap()
                .citrea_secret_key
                .address()
                .to_string()
        )
    );
    let agg_wallet_addr = agg_addrs
        .bitcoin_wallet_address
        .as_deref()
        .expect("aggregator must return bitcoin_wallet_address");
    let agg_wallet_balance = assert_owned_wallet_address(agg_wallet_addr, agg_cfg).await;
    assert_eq!(
        agg_addrs.bitcoin_wallet_balance_sats,
        Some(agg_wallet_balance)
    );
    assert_eq!(agg_addrs.tx_sender_fee_payer_balance_sats, Some(0));
    assert_eq!(agg_addrs.sp1_network_address, None);
    assert_eq!(agg_addrs.sp1_network_prove_balance_wei, None);

    // Signer: only xonly_pk, and does not touch Bitcoin Core wallet even if unloaded.
    let signer = actors.get_signer_by_index(0).unwrap();
    let signer_cfg = &signer.config;
    let signer_actor = Actor::new(signer_cfg.secret_key, network);
    let signer_addrs = &by_role[&EntityType::Signer];
    assert_eq!(signer_addrs.xonly_pk, signer_actor.xonly_pk.to_string());
    assert_eq!(signer_addrs.collateral_address, None);
    assert_eq!(signer_addrs.payout_wallet_address, None);
    assert_eq!(signer_addrs.fee_collector_address, None);
    assert_eq!(signer_addrs.bitcoin_wallet_address, None);
    assert_eq!(signer_addrs.tx_sender_fee_payer_address, None);
    assert_eq!(signer_addrs.citrea_address, None);
    assert_eq!(signer_addrs.bitcoin_wallet_balance_sats, None);
    assert_eq!(signer_addrs.tx_sender_fee_payer_balance_sats, None);
    assert_eq!(signer_addrs.sp1_network_address, None);
    assert_eq!(signer_addrs.sp1_network_prove_balance_wei, None);

    let (node_url, wallet_name) = signer_cfg
        .bitcoin_rpc
        .url
        .rsplit_once("/wallet/")
        .expect("test signer should use a wallet RPC endpoint");
    let node_rpc = ExtendedBitcoinRpc::connect(
        &clementine_config::BitcoinRpcConfig {
            url: node_url.to_owned(),
            ..signer_cfg.bitcoin_rpc.clone()
        },
        signer_cfg.finality_depth,
        None,
    )
    .await
    .unwrap();
    node_rpc.unload_wallet(Some(wallet_name)).await.unwrap();
    let signer_addrs_no_wallet = entity_client(signer.addr, signer_cfg)
        .unwrap()
        .get_addresses(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(signer_addrs_no_wallet, *signer_addrs);
}
