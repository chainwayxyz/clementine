use super::test_actors::TestActors;
use super::{mine_once_after_in_mempool, poll_until_condition};
use crate::actor::Actor;
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;
use crate::config::TX_SENDER_POLL_DELAY;
use crate::constants::{MIN_TAPROOT_AMOUNT, V3};
use crate::database::Database;
use crate::proto::SignedTxsWithType;
use crate::protocol::ids::{Input, Leaf, TransactionType};
use crate::protocol::spec::SpendSpec;
use crate::protocol::tx::{
    move_to_vault::MoveToVaultOutput, ready_to_reimburse::ReadyToReimburseInput,
};
use crate::protocol::{self, SpendableTxIn, TxHandlerBuilder, UnspentTxOut, DEFAULT_SEQUENCE};
use crate::task::errors::RecentTaskErrors;
use crate::task::BackgroundTasks;
use crate::test::common::citrea::CitreaE2EData;
use crate::test::common::mining::{TestRpcExtensions as _, MINE_BLOCK_COUNT};
use crate::tx_sender::task::TxSenderTaskInternal;
use crate::tx_sender::{TxSender, TxSenderClient};
use bitcoin::secp256k1::rand;
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::{transaction::Version, Amount, OutPoint, Transaction, TxOut, Txid};
use bitcoincore_rpc::RpcApi;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::{bail, Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tx_builder::script::ScriptLeaf;
use tx_sender_types::FeePayingType;

pub fn spendable_txin(
    previous_output: OutPoint,
    prevout: TxOut,
    named_leaves: Vec<(Leaf, ScriptLeaf)>,
    spend_info: Option<TaprootSpendInfo>,
) -> SpendableTxIn {
    let output = unspent_txout(prevout, named_leaves, spend_info);
    SpendableTxIn::from_output(previous_output, &output)
}

pub fn unspent_txout(
    txout: TxOut,
    named_leaves: Vec<(Leaf, ScriptLeaf)>,
    spend_info: Option<TaprootSpendInfo>,
) -> UnspentTxOut {
    UnspentTxOut::new(txout, named_leaves, spend_info.map(Arc::new))
}

pub fn get_tx_from_signed_txs_with_type(
    txs: &SignedTxsWithType,
    tx_type: TransactionType,
) -> Result<bitcoin::Transaction> {
    let expected = tx_type.to_string();
    let tx = txs
        .signed_txs
        .iter()
        .find(|tx| tx.transaction_type == expected)
        .to_owned()
        .expect("expected tx of type not found")
        .to_owned()
        .raw_tx;
    bitcoin::consensus::deserialize(&tx).context("expected valid tx")
}

pub async fn ensure_outpoint_spent_while_synced<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<(), eyre::Error> {
    let mut max_blocks_to_mine: u64 = 1000;
    while match rpc
        .get_tx_out(&outpoint.txid, outpoint.vout, Some(false))
        .await
    {
        Err(_) => true,
        Ok(val) => val.is_some(),
    } {
        rpc.mine_blocks_while_synced(MINE_BLOCK_COUNT, actors, e2e)
            .await?;
        max_blocks_to_mine = max_blocks_to_mine.saturating_sub(MINE_BLOCK_COUNT);

        if max_blocks_to_mine == 0 {
            bail!(
                "timeout while waiting for outpoint {:?} to be spent",
                outpoint
            );
        }
    }
    rpc.get_tx_out(&outpoint.txid, outpoint.vout, Some(false))
        .await?;

    Ok(())
}

pub async fn ensure_tx_onchain_while_synced<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    txid: Txid,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<(), eyre::Error> {
    let mut max_blocks_to_mine: u64 = 1000;
    while rpc
        .get_raw_transaction_info(&txid, None)
        .await
        .ok()
        .and_then(|tx| tx.blockhash)
        .is_none()
    {
        rpc.mine_blocks_while_synced(MINE_BLOCK_COUNT, actors, e2e)
            .await?;
        max_blocks_to_mine = max_blocks_to_mine.saturating_sub(MINE_BLOCK_COUNT);

        if max_blocks_to_mine == 0 {
            bail!("timeout while waiting for tx {txid:?} to land onchain");
        }
    }
    rpc.get_raw_transaction_info(&txid, None).await?;

    Ok(())
}

pub async fn get_txid_where_utxo_is_spent_while_synced<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    utxo: OutPoint,
    actors: &TestActors<C>,
    e2e: Option<&CitreaE2EData<'_>>,
) -> Result<Txid, eyre::Error> {
    ensure_outpoint_spent_while_synced(rpc, utxo, actors, e2e).await?;
    rpc.confirmed_spender_refs(&[utxo], None)
        .await?
        .remove(&utxo)
        .map(|spend| spend.txid)
        .ok_or_else(|| eyre::eyre!("no confirmed spender found for utxo {utxo:?}"))
}

/// Helper function that ensures that utxo is spent then gets the txid where it was spent
/// Be careful that this function will only work if utxo is not already spent.
pub async fn get_txid_where_utxo_is_spent(
    rpc: &ExtendedBitcoinRpc,
    utxo: OutPoint,
) -> Result<Txid, eyre::Error> {
    ensure_outpoint_spent(rpc, utxo).await?;
    let current_height = rpc.get_block_count().await?;
    for i in 0..MINE_BLOCK_COUNT * 2 {
        let hash = rpc.get_block_hash(current_height - i).await?;
        let block = rpc.get_block(&hash).await?;
        let tx = block
            .txdata
            .iter()
            .find(|txid| txid.input.iter().any(|input| input.previous_output == utxo));
        if let Some(tx) = tx {
            return Ok(tx.compute_txid());
        }
    }
    bail!(
        "utxo {:?} not found in the last {} blocks",
        utxo,
        MINE_BLOCK_COUNT * 2
    );
}

pub async fn ensure_tx_onchain(rpc: &ExtendedBitcoinRpc, tx: Txid) -> Result<(), eyre::Error> {
    poll_until_condition(
        async || {
            if rpc
                .get_raw_transaction_info(&tx, None)
                .await
                .ok()
                .and_then(|s| s.blockhash)
                .is_some()
            {
                return Ok(true);
            }

            rpc.mine_blocks(MINE_BLOCK_COUNT).await?;
            let _ = mine_once_after_in_mempool(rpc, tx, Some("ensure_tx_onchain"), Some(1)).await;
            Ok(false)
        },
        None,
        None,
    )
    .await
    .wrap_err("Timed out while waiting for tx to land onchain")?;
    Ok(())
}

pub async fn ensure_outpoint_spent(
    rpc: &ExtendedBitcoinRpc,
    outpoint: OutPoint,
) -> Result<(), eyre::Error> {
    poll_until_condition(
        async || {
            rpc.mine_blocks(MINE_BLOCK_COUNT).await?;
            match rpc.is_utxo_spent(&outpoint).await {
                Ok(spent) => Ok(spent),
                Err(e) => {
                    tracing::warn!("Error while checking if outpoint is spent: {e}");
                    Ok(false)
                }
            }
        },
        Some(Duration::from_secs(500)),
        None,
    )
    .await
    .wrap_err_with(|| format!("Timed out while waiting for outpoint {outpoint:?} to be spent"))?;

    rpc.get_tx_out(&outpoint.txid, outpoint.vout, Some(false))
        .await
        .wrap_err("Failed to find txout in RPC after outpoint was spent")?;
    Ok(())
}

pub async fn create_tx_sender(
    config: BridgeConfig,
    signer_index: u32,
) -> (
    TxSender,
    ExtendedBitcoinRpc,
    Database,
    Actor,
    bitcoin::Network,
) {
    use bitcoin::secp256k1::SecretKey;

    let network = config.protocol_paramset().network;
    let sk = SecretKey::new(&mut rand::thread_rng());

    // Ensure tx-sender and returned Actor use the same key.
    let mut config = config.clone();
    config.secret_key = sk;
    config.postgres.dbname += &format!("_v{signer_index}");

    let actor: Actor = Actor::new(config.secret_key, network);

    let rpc = ExtendedBitcoinRpc::connect(&config.bitcoin_rpc, config.finality_depth, None)
        .await
        .unwrap();

    let db = Database::new(&config).await.unwrap();

    let tx_sender_rpc = rpc.clone().with_mempool(&config.mempool, network).unwrap();
    let tx_sender = TxSender::with_rpc(config.tx_sender_config(), tx_sender_rpc)
        .await
        .unwrap();

    (tx_sender, rpc, db, actor, network)
}

/// Runs `tx_sender` in the background until the returned tasks are dropped.
pub async fn spawn_tx_sender(tx_sender: TxSender) -> BackgroundTasks {
    let mut tasks = BackgroundTasks::new(RecentTaskErrors::default());
    tasks
        .spawn(TX_SENDER_POLL_DELAY, move || {
            std::future::ready(Ok(TxSenderTaskInternal::new(tx_sender.clone())))
        })
        .await
        .expect("building the task only clones the tx sender");
    tasks
}

pub async fn create_bg_tx_sender(
    config: BridgeConfig,
) -> (
    TxSenderClient,
    TxSender,
    BackgroundTasks,
    ExtendedBitcoinRpc,
    Database,
    Actor,
    bitcoin::Network,
) {
    use crate::test::common::initialize_database;

    let mut new_config = config.clone();
    new_config.postgres.dbname += "_v0";
    initialize_database(&new_config).await;
    let (tx_sender, rpc, db, actor, network) = create_tx_sender(config, 0).await;
    let tasks = spawn_tx_sender(tx_sender.clone()).await;

    (
        tx_sender.client(),
        tx_sender,
        tasks,
        rpc,
        db,
        actor,
        network,
    )
}

pub async fn create_bumpable_tx(
    rpc: &ExtendedBitcoinRpc,
    signer: &Actor,
    network: bitcoin::Network,
    fee_paying_type: FeePayingType,
    requires_rbf_signing_info: bool,
) -> Result<Transaction, BridgeError> {
    let (address, spend_info) =
        tx_builder::output::create_taproot_address(&[], Some(signer.xonly_pk), network);

    let amount = Amount::from_sat(100000);
    let outpoint = rpc.send_to_address(&address, amount).await?;
    rpc.mine_blocks(1).await?;

    let version = match fee_paying_type {
        FeePayingType::CPFP => V3,
        FeePayingType::RBF | FeePayingType::RbfWtxidGrind | FeePayingType::NoFunding => {
            Version::TWO
        }
    };
    let sighash_type = match fee_paying_type {
        FeePayingType::CPFP | FeePayingType::NoFunding => bitcoin::TapSighashType::Default,
        FeePayingType::RBF | FeePayingType::RbfWtxidGrind if requires_rbf_signing_info => {
            bitcoin::TapSighashType::Default
        }
        FeePayingType::RBF | FeePayingType::RbfWtxidGrind => {
            bitcoin::TapSighashType::SinglePlusAnyoneCanPay
        }
    };

    let input: Input = match fee_paying_type {
        FeePayingType::CPFP => ReadyToReimburseInput::CollateralInEndRound.into(),
        FeePayingType::RBF | FeePayingType::RbfWtxidGrind if requires_rbf_signing_info => {
            ReadyToReimburseInput::CollateralInEndRound.into()
        }
        FeePayingType::RBF => ReadyToReimburseInput::CollateralInEndRound.into(),
        FeePayingType::NoFunding => {
            unreachable!("AlreadyFunded should not be used for bumpable txs")
        }
        FeePayingType::RbfWtxidGrind => {
            unreachable!("RbfWtxidGrind should not be used without signing info")
        }
    };

    let mut txhandler = TxHandlerBuilder::new(TransactionType::MoveToVault)
        .with_version(version)
        .add_input(
            input,
            spendable_txin(
                outpoint,
                TxOut {
                    value: amount,
                    script_pubkey: address.script_pubkey(),
                },
                vec![],
                Some(spend_info),
            ),
            DEFAULT_SEQUENCE,
            SpendSpec::key_spend(sighash_type),
        )
        .add_output(
            MoveToVaultOutput::DepositInMove,
            UnspentTxOut::from_partial(TxOut {
                value: amount
                    - match fee_paying_type {
                        FeePayingType::CPFP => Amount::from_sat(0), // for cpfp create a 0 fee tx
                        FeePayingType::RBF
                        | FeePayingType::RbfWtxidGrind
                        | FeePayingType::NoFunding => MIN_TAPROOT_AMOUNT * 3, // buffer so that rbf works without adding inputs
                    },
                script_pubkey: address.script_pubkey(), // In practice, should be the wallet address, not the signer address
            }),
        )
        .add_output(
            MoveToVaultOutput::Anchor,
            UnspentTxOut::from_partial(protocol::anchor_output(Amount::from_sat(0))),
        )
        .finalize();

    signer.sign_schnorr(&mut txhandler, None).unwrap();

    let tx = txhandler.transaction().clone();
    Ok(tx)
}

pub async fn wait_for_fee_payer_utxos_to_be_in_mempool(
    rpc: &ExtendedBitcoinRpc,
    db: Database,
    txid: Txid,
) -> Result<(), eyre::Error> {
    let rpc_clone = rpc.clone();
    poll_until_condition(
        async move || {
            let tx_id = db.get_id_from_txid(None, txid).await?.unwrap();
            tracing::debug!("Waiting for fee payer utxos for tx_id: {:?}", tx_id);
            let fee_payer_utxos = db.get_fee_payer_utxos_for_tx(None, tx_id).await?;
            tracing::debug!(
                "For TXID {:?}, fee payer utxos: {:?}",
                txid,
                fee_payer_utxos
            );

            if fee_payer_utxos.is_empty() {
                tracing::error!("No fee payer utxos found in db for txid {}", txid);
                return Ok(false);
            }

            for fee_payer in fee_payer_utxos.iter() {
                let entry = rpc_clone.get_mempool_entry(&fee_payer.0).await;

                if entry.is_err() {
                    // if fee payer is already onchain, skip
                    if rpc_clone.is_tx_on_chain(&fee_payer.0).await? {
                        continue;
                    }
                    tracing::error!(
                        "Fee payer utxo with txid of {} is not in mempool: {:?}",
                        fee_payer.0,
                        entry
                    );
                    return Ok(false);
                }
            }

            Ok(true)
        },
        None,
        None,
    )
    .await?;

    Ok(())
}
