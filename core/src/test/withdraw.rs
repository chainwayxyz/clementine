use super::common::citrea::get_bridge_params;
use crate::citrea::{CitreaClient, CitreaClientT, SATS_TO_WEI_MULTIPLIER};
use crate::test::common::citrea::SECRET_KEYS;
use crate::test::common::{
    citrea::{self},
    create_test_config_with_thread_name,
};
use crate::utils::initialize_logger;
use alloy::primitives::FixedBytes;
use alloy::primitives::U256;
use alloy::providers::Provider;
use async_trait::async_trait;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Txid};
use circuits_lib::common::storage_proof::withdrawal_vout_storage_key;
use citrea_e2e::{
    config::{BitcoinConfig, SequencerConfig, TestCaseConfig},
    framework::TestFramework,
    test_case::{TestCase, TestCaseRunner},
    Result,
};

struct CitreaWithdrawAndGetUTXO;
#[async_trait]
impl TestCase for CitreaWithdrawAndGetUTXO {
    fn bitcoin_config() -> BitcoinConfig {
        crate::test::e2e_bitcoin_config(vec![])
    }

    fn test_config() -> TestCaseConfig {
        crate::test::e2e_citrea_config(TestCaseConfig {
            with_batch_prover: false,
            with_sequencer: true,
            with_full_node: true,
            ..Default::default()
        })
    }

    fn sequencer_config() -> SequencerConfig {
        SequencerConfig {
            bridge_initialize_params: get_bridge_params(),
            ..Default::default()
        }
    }

    async fn run_test(&mut self, f: &mut TestFramework) -> Result<()> {
        let (sequencer, _full_node, _, _, da) =
            citrea::start_citrea(Self::sequencer_config(), f).await?;
        crate::test::common::mark_citrea_e2e_test_started();

        let mut config = create_test_config_with_thread_name().await;
        citrea::update_config_with_citrea_e2e_values(
            &mut config,
            da.get(0).expect("There is a bitcoin node"),
            sequencer,
            None,
        )
        .await?;

        // `Bridge.withdraw` does not check Bitcoin inclusion; only `safeWithdraw` does.
        // A live Bitcoin tx cannot have vout `u32::MAX`, but the unguarded path still stores it.
        // `u32::MAX` reads the same in both byte orders, so the second vout has distinct bytes to
        // catch a byte-order error when decoding the vout storage slot.
        let withdrawal_utxos = [u32::MAX, 0x0102_0304]
            .map(|vout| OutPoint::new(Txid::from_byte_array([0x11; 32]), vout));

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

        let balance = citrea_client
            .contract
            .provider()
            .get_balance(citrea_client.wallet_address)
            .await
            .unwrap();
        println!("Initial balance: {balance}");

        let withdrawal_count = citrea_client
            .contract
            .getWithdrawalCount()
            .call()
            .await
            .unwrap();
        assert_eq!(withdrawal_count, U256::from(0));

        for withdrawal_utxo in &withdrawal_utxos {
            let citrea_withdrawal_tx = citrea_client
                .contract
                .withdraw(
                    FixedBytes::from(withdrawal_utxo.txid.to_raw_hash().to_byte_array()),
                    FixedBytes::from(withdrawal_utxo.vout.to_le_bytes()),
                )
                .value(U256::from(
                    config.protocol_paramset().bridge_amount.to_sat() * SATS_TO_WEI_MULTIPLIER,
                ))
                .send()
                .await
                .unwrap();
            let receipt =
                citrea::confirm_e2e_tx(citrea_withdrawal_tx, "Citrea withdrawal", sequencer)
                    .await
                    .unwrap();
            println!("Citrea withdrawal tx receipt: {receipt:?}");
        }

        let withdrawal_count = citrea_client
            .contract
            .getWithdrawalCount()
            .call()
            .await
            .unwrap();
        assert_eq!(withdrawal_count, U256::from(withdrawal_utxos.len()));

        let l2_height = citrea_client.get_current_l2_block_height().await.unwrap();
        let proofs = citrea_client
            .get_raw_storage_proofs(
                *citrea_client.contract.address(),
                u64::from(l2_height),
                (0..withdrawal_utxos.len() as u32)
                    .map(withdrawal_vout_storage_key)
                    .collect(),
            )
            .await
            .unwrap();

        for (index, (withdrawal_utxo, proof)) in withdrawal_utxos.iter().zip(&proofs).enumerate() {
            let stored_utxo = citrea_client
                .contract
                .withdrawalUTXOs(U256::from(index))
                .call()
                .await
                .unwrap();
            assert_eq!(stored_utxo.txId.0, withdrawal_utxo.txid.to_byte_array());
            assert_eq!(
                u32::from_le_bytes(stored_utxo.outputId.0),
                withdrawal_utxo.vout
            );

            let buf: [u8; 32] = proof.value.to_be_bytes();
            let vout = u32::from_le_bytes(buf[28..32].try_into().expect("vout is 4 bytes"));
            assert_eq!(vout, withdrawal_utxo.vout);
        }

        Ok(())
    }
}

#[tokio::test]
async fn citrea_withdraw_and_get_utxo() -> Result<()> {
    initialize_logger(Some(::tracing::level_filters::LevelFilter::DEBUG))
        .expect("Failed to initialize logger");
    crate::test::common::run_citrea_e2e_with_retry(|| {
        TestCaseRunner::new(CitreaWithdrawAndGetUTXO).run()
    })
    .await
}
