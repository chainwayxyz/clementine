//! Deciding whether a finalized kickoff was malicious.
//!
//! The verdict needs Citrea state and payout history from before the kickoff, so it cannot be
//! reached while the light client is still behind. Callers retry until it can be reached: the
//! watchtower's `QueueKickoffCheck` duty, and the operator history check of watchtower setups and
//! deposit signing.

use bitcoin::hashes::Hash as _;
use bitcoin::{Transaction, Txid, XOnlyPublicKey};
use bitcoincore_rpc::RpcApi as _;
use circuits_lib::common::{
    kickoff::{verify_kickoff, KickoffVerificationError},
    transaction::CircuitTransaction,
};
use circuits_lib::operator_kickoff_challenge::payout::verify_payout_at_heights;
use clementine_errors::BridgeError;
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::Context;

use crate::actor::calc_tweaked_xonly_pk;
use crate::chain::payout_discovery::find_finalized_spend;
use crate::citrea::state::CitreaStateResolver;
use crate::citrea::CitreaClientT;
use crate::config::BridgeConfig;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum KickoffVerdict {
    Valid,
    Invalid(String),
    Malicious(String),
    /// The Citrea light client has not scanned up to the pre-kickoff height yet.
    LightClientBehind(String),
}

/// Judges a finalized kickoff.
///
/// Returns [`KickoffVerdict::LightClientBehind`] while the Citrea light client has not scanned far
/// enough to reach a verdict, and `Err` when the kickoff parent, Citrea state, or payout history
/// cannot be fetched. The kickoff rule checks need only the parent transaction, not Citrea state.
pub(crate) async fn classify_kickoff<C: CitreaClientT>(
    rpc: &ExtendedBitcoinRpc,
    citrea_client: &C,
    config: &BridgeConfig,
    operator_xonly_pk: XOnlyPublicKey,
    kickoff_tx: &Transaction,
    kickoff_block_height: u32,
) -> Result<KickoffVerdict, BridgeError> {
    let Some(parent_txid) = kickoff_tx
        .input
        .first()
        .map(|input| input.previous_output.txid)
    else {
        return Ok(KickoffVerdict::Invalid("kickoff has no input".to_string()));
    };
    let kickoff_parent_tx = rpc
        .get_raw_transaction(&parent_txid, None)
        .await
        .wrap_err("kickoff parent transaction is unavailable")?;
    let kickoff = match verify_kickoff(
        &CircuitTransaction::from(kickoff_tx.clone()),
        &CircuitTransaction::from(kickoff_parent_tx),
        calc_tweaked_xonly_pk(operator_xonly_pk, None)?.serialize(),
    ) {
        Ok(kickoff) => kickoff,
        // The operator can answer a challenge on these with malformed-kickoff evidence.
        Err(
            error @ (KickoffVerificationError::Malformed
            | KickoffVerificationError::ParentKeyMismatch),
        ) => {
            return Ok(KickoffVerdict::Invalid(format!(
                "kickoff does not satisfy circuit rules: {error:?}"
            )));
        }
        Err(
            error @ (KickoffVerificationError::ParentTxidMismatch
            | KickoffVerificationError::ParentVoutOutOfBounds),
        ) => {
            return Err(
                eyre::eyre!("kickoff parent transaction is inconsistent: {error:?}").into(),
            );
        }
    };
    let move_txid = Txid::from_byte_array(kickoff.move_txid);

    let Some(pre_kickoff_height) = kickoff_block_height.checked_sub(1) else {
        return Ok(KickoffVerdict::Malicious(
            "kickoff block has no predecessor height".to_string(),
        ));
    };

    // Everything below reads state as of the pre-kickoff height, which the light client must
    // have scanned. A verdict from an unscanned height would be wrong, not just unavailable.
    let latest_lcp_height = citrea_client.get_last_scanned_l1_height().await?;
    if u64::from(pre_kickoff_height) > latest_lcp_height {
        return Ok(KickoffVerdict::LightClientBehind(format!(
            "Citrea light client has scanned to {latest_lcp_height}, which is short of {} \
             needed to check kickoff {}",
            pre_kickoff_height,
            kickoff_tx.compute_txid(),
        )));
    }

    let state_resolver = CitreaStateResolver::new(citrea_client.clone(), rpc.clone(), config, None);

    let Some(kickoff_state) = state_resolver
        .bridge_state_for_move_at_l1_height(move_txid, pre_kickoff_height)
        .await
        .wrap_err("pre-kickoff Citrea state is unavailable")?
    else {
        return Ok(KickoffVerdict::Malicious(
            "move txid has no Citrea withdrawal before the kickoff".to_string(),
        ));
    };

    // Bitcoin Core parses `vout` as a signed 32-bit integer, and no transaction has that many
    // outputs, so this withdrawal can never be paid and cannot be looked up.
    if kickoff_state.withdrawal_outpoint.vout > i32::MAX as u32 {
        return Ok(KickoffVerdict::Malicious(
            "withdrawal outpoint cannot be spent on Bitcoin".to_string(),
        ));
    }

    // The kickoff is finalized at this point, so any payout before it is finalized too.
    let Some(payout) =
        find_finalized_spend(rpc, kickoff_state.withdrawal_outpoint, pre_kickoff_height)
            .await
            .wrap_err("payout history is unavailable through the kickoff height")?
    else {
        return Ok(KickoffVerdict::Malicious(
            "no finalized payout exists before the kickoff".to_string(),
        ));
    };

    // Here inclusion and Bridge state are authenticated and complete. A mismatch in
    // these facts is definitive; an RPC or storage verification error above is not.
    if let Err(reason) = verify_payout_at_heights(
        kickoff,
        &CircuitTransaction::from(payout.transaction),
        payout.input_index,
        (
            kickoff_state.withdrawal_outpoint.txid.to_byte_array(),
            kickoff_state.withdrawal_outpoint.vout,
        ),
        payout.block_height,
        pre_kickoff_height,
        kickoff_block_height,
    ) {
        return Ok(KickoffVerdict::Malicious(format!(
            "payout does not satisfy circuit rules: {reason:?}"
        )));
    }

    Ok(KickoffVerdict::Valid)
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{
        absolute::LockTime, script::PushBytesBuf, transaction::Version, Amount, OutPoint,
        ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
    };
    use bitcoincore_rpc::RpcApi as _;
    use clementine_extended_rpc::ExtendedBitcoinRpc;
    use clementine_primitives::SECP;

    use super::KickoffVerdict;
    use crate::config::BridgeConfig;
    use crate::test::common::citrea::MockCitreaClient;
    use crate::test::common::{
        create_regtest_rpc, create_test_config_with_thread_name, WithProcessCleanup,
    };

    const FUNDING_AMOUNT: Amount = Amount::from_sat(100_000);
    const PAYOUT_FEE: Amount = Amount::from_sat(1_000);

    /// The three fields the duty payload carries.
    struct PendingKickoffCheck {
        operator_xonly_pk: XOnlyPublicKey,
        kickoff_tx: Transaction,
        kickoff_block_height: u32,
    }

    /// Drives [`super::classify_kickoff`] against a regtest Bitcoin chain and a mock
    /// Citrea client, mirroring the circuit predicate cases one to one.
    struct ClassifyCase {
        config: BridgeConfig,
        citrea_client: MockCitreaClient,
        rpc: ExtendedBitcoinRpc,
        operator_xonly_pk: XOnlyPublicKey,
        /// Confirmed output owned by the operator that every built kickoff spends.
        kickoff_parent: OutPoint,
        /// Keeps the regtest node alive for the duration of the case.
        _regtest: WithProcessCleanup,
    }

    /// Confirms an output paying to the key-path-only P2TR address of `xonly_pk`.
    async fn fund_p2tr(rpc: &ExtendedBitcoinRpc, xonly_pk: XOnlyPublicKey) -> OutPoint {
        let address = bitcoin::Address::p2tr(&SECP, xonly_pk, None, bitcoin::Network::Regtest);
        let outpoint = rpc.send_to_address(&address, FUNDING_AMOUNT).await.unwrap();
        rpc.mine_blocks(1).await.unwrap();
        outpoint
    }

    impl ClassifyCase {
        async fn new() -> Self {
            let mut config = create_test_config_with_thread_name().await;
            let regtest = create_regtest_rpc(&mut config).await;
            let rpc = regtest.rpc().clone();
            let citrea_client = MockCitreaClient::from_config(&config)
                .await
                .expect("mock Citrea client must initialize");
            let operator_xonly_pk = SecretKey::from_slice(&[11u8; 32])
                .expect("operator secret key must be valid")
                .x_only_public_key(&SECP)
                .0;
            let kickoff_parent = fund_p2tr(&rpc, operator_xonly_pk).await;
            Self {
                config,
                citrea_client,
                rpc,
                operator_xonly_pk,
                kickoff_parent,
                _regtest: regtest,
            }
        }

        /// Funds a wallet outpoint and confirms a payout transaction spending it with the
        /// given OP_RETURN payload. Returns the withdrawal outpoint and the payout height.
        async fn fund_withdrawal_and_payout(&self, op_return_data: [u8; 32]) -> (OutPoint, u32) {
            let funding_address = self.rpc.get_new_wallet_address().await.unwrap();
            let withdrawal_outpoint = self
                .rpc
                .send_to_address(&funding_address, FUNDING_AMOUNT)
                .await
                .unwrap();
            self.rpc.mine_blocks(1).await.unwrap();

            let change_address = self.rpc.get_new_wallet_address().await.unwrap();
            let payout_tx = Transaction {
                version: Version(2),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: withdrawal_outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                }],
                output: vec![
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new_op_return(
                            PushBytesBuf::try_from(op_return_data.to_vec())
                                .expect("32-byte OP_RETURN push is valid"),
                        ),
                    },
                    TxOut {
                        value: FUNDING_AMOUNT - PAYOUT_FEE,
                        script_pubkey: change_address.script_pubkey(),
                    },
                ],
            };
            let signed = self
                .rpc
                .sign_raw_transaction_with_wallet(&payout_tx, None, None)
                .await
                .unwrap();
            assert!(
                signed.complete,
                "wallet must sign the payout spend: {:?}",
                signed.errors
            );
            self.rpc
                .send_raw_transaction(&signed.transaction().unwrap())
                .await
                .unwrap();
            self.rpc.mine_blocks(1).await.unwrap();

            let payout_height = u32::try_from(self.rpc.get_block_count().await.unwrap()).unwrap();
            (withdrawal_outpoint, payout_height)
        }

        /// Registers the deposit and withdrawal at the mock Bridge's next shared index.
        async fn register_deposit(&mut self, height: u32, move_txid: Txid, withdrawal: OutPoint) {
            self.citrea_client
                .insert_deposit_move_txid(u64::from(height), move_txid)
                .await;
            self.citrea_client
                .insert_withdrawal_utxo(u64::from(height), withdrawal)
                .await;
        }

        /// Replaces the move txid of `deposit_index` at the given height.
        async fn replace_deposit_move(&mut self, height: u32, deposit_index: u32, move_txid: Txid) {
            self.citrea_client
                .replace_deposit_move_txid(u64::from(height), deposit_index, move_txid)
                .await;
        }

        /// Builds a spec-shaped kickoff transaction referencing `move_txid`; the kickoff does
        /// not need to be on chain for classification, but its parent does.
        fn kickoff_check(&self, move_txid: Txid, kickoff_block_height: u32) -> PendingKickoffCheck {
            let mut op_return_data = Vec::with_capacity(64);
            op_return_data.extend_from_slice(&move_txid.to_byte_array());
            op_return_data.extend_from_slice(&self.operator_xonly_pk.serialize());
            let kickoff_tx = Transaction {
                version: Version(3),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: self.kickoff_parent,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(1_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new_op_return(
                            PushBytesBuf::try_from(op_return_data)
                                .expect("64-byte OP_RETURN push is valid"),
                        ),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new(),
                    },
                ],
            };
            PendingKickoffCheck {
                operator_xonly_pk: self.operator_xonly_pk,
                kickoff_tx,
                kickoff_block_height,
            }
        }

        async fn classify(&self, check: &PendingKickoffCheck) -> KickoffVerdict {
            super::classify_kickoff(
                &self.rpc,
                &self.citrea_client,
                &self.config,
                check.operator_xonly_pk,
                &check.kickoff_tx,
                check.kickoff_block_height,
            )
            .await
            .unwrap()
        }
    }

    /// Covers the classifier predicate matrix on one regtest chain. Each row uses a distinct
    /// deposit index so its Citrea history remains independent from the other rows.
    #[tokio::test]
    async fn classify_matrix_matches_payout_and_replacement_predicates() {
        let mut case = ClassifyCase::new().await;
        let operator_xonly_pk = case.operator_xonly_pk.serialize();
        let other_key = SecretKey::from_slice(&[12u8; 32])
            .expect("other secret key must be valid")
            .x_only_public_key(&SECP)
            .0;
        let other_xonly_pk = other_key.serialize();
        let other_parent = fund_p2tr(&case.rpc, other_key).await;

        let mut payouts = Vec::with_capacity(6);
        for payout_operator in [
            operator_xonly_pk,
            operator_xonly_pk,
            operator_xonly_pk,
            operator_xonly_pk,
            operator_xonly_pk,
            other_xonly_pk,
        ] {
            payouts.push(case.fund_withdrawal_and_payout(payout_operator).await);
        }

        let payout_moves = [
            Txid::from_byte_array([0xa0; 32]),
            Txid::from_byte_array([0xa1; 32]),
            Txid::from_byte_array([0xa2; 32]),
            Txid::from_byte_array([0xa3; 32]),
            Txid::from_byte_array([0xa4; 32]),
            Txid::from_byte_array([0xa5; 32]),
        ];
        let replacement_move = Txid::from_byte_array([0xb1; 32]);
        let original_move_replaced_at_payout = payout_moves[2];
        let late_move = Txid::from_byte_array([0xb3; 32]);
        for (deposit_index, ((withdrawal, payout_height), move_txid)) in
            payouts.iter().copied().zip(payout_moves).enumerate()
        {
            case.register_deposit(payout_height - 1, move_txid, withdrawal)
                .await;
            match deposit_index {
                1 => {
                    case.replace_deposit_move(payout_height + 1, 1, replacement_move)
                        .await;
                }
                2 => {
                    case.replace_deposit_move(payout_height, 2, Txid::from_byte_array([0xb2; 32]))
                        .await;
                }
                3 => {
                    case.replace_deposit_move(payout_height + 1, 3, late_move)
                        .await;
                }
                _ => {}
            }
        }
        // `Bridge.withdraw` accepts the null outpoint, which only a coinbase spends.
        let null_withdrawal_move = Txid::from_byte_array([0xb4; 32]);
        let null_withdrawal_height = payouts[5].1;
        case.register_deposit(
            null_withdrawal_height,
            null_withdrawal_move,
            OutPoint::null(),
        )
        .await;

        let mut foreign_parent = case.kickoff_check(payout_moves[0], payouts[0].1 + 1);
        foreign_parent.kickoff_tx.input[0].previous_output = other_parent;

        let checks = [
            (
                "kickoff parent owned by another key",
                foreign_parent,
                KickoffVerdict::Invalid(
                    "kickoff does not satisfy circuit rules: ParentKeyMismatch".to_string(),
                ),
            ),
            (
                "payout-time move",
                case.kickoff_check(payout_moves[0], payouts[0].1 + 1),
                KickoffVerdict::Valid,
            ),
            (
                "replacement between payout and kickoff",
                case.kickoff_check(replacement_move, payouts[1].1 + 2),
                KickoffVerdict::Valid,
            ),
            (
                "kickoff references the original move replaced at payout height",
                case.kickoff_check(original_move_replaced_at_payout, payouts[2].1 + 1),
                KickoffVerdict::Valid,
            ),
            (
                "move first registered at kickoff",
                case.kickoff_check(late_move, payouts[3].1 + 1),
                KickoffVerdict::Malicious(
                    "move txid has no Citrea withdrawal before the kickoff".to_string(),
                ),
            ),
            (
                "payout at kickoff",
                case.kickoff_check(payout_moves[4], payouts[4].1),
                KickoffVerdict::Malicious(
                    "no finalized payout exists before the kickoff".to_string(),
                ),
            ),
            (
                "payout for another operator",
                case.kickoff_check(payout_moves[5], payouts[5].1 + 1),
                KickoffVerdict::Malicious(
                    "payout does not satisfy circuit rules: InvalidOperatorPayoutTx(MissingOperatorPkOpReturn)".to_string(),
                ),
            ),
            (
                "withdrawal of the null outpoint",
                case.kickoff_check(null_withdrawal_move, null_withdrawal_height + 1),
                KickoffVerdict::Malicious(
                    "withdrawal outpoint cannot be spent on Bitcoin".to_string(),
                ),
            ),
        ];
        case.citrea_client.set_latest_lcp_height(0).await;
        assert!(matches!(
            case.classify(&checks[1].1).await,
            KickoffVerdict::LightClientBehind(_)
        ));
        assert!(
            matches!(
                case.classify(&checks[0].1).await,
                KickoffVerdict::Invalid(_)
            ),
            "kickoff rule checks need only the parent transaction, not Citrea state"
        );

        let latest_lcp_height = checks
            .iter()
            .map(|(_, check, _)| check.kickoff_block_height)
            .max()
            .unwrap();
        case.citrea_client
            .set_latest_lcp_height(u64::from(latest_lcp_height))
            .await;

        for (name, check, expected) in checks {
            assert_eq!(case.classify(&check).await, expected, "matrix row: {name}");
        }
    }
}
