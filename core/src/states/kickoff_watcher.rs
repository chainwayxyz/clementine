//! Kickoff watcher: how a watchtower follows an operator it has a garbled setup with.
//!
//! A watchtower does not run the operator's round machine. It only has to see every kickoff the
//! operator sends, and every EndRound, so it can check the kickoffs and slash unspent connectors.
//! This machine follows the round chain through each round's EndRound and watches every kickoff
//! connector of every round it reaches, including those of an opened extended round.

use bitcoin::OutPoint;
use clementine_errors::BridgeError;

use crate::config::protocol::ProtocolParamset;
use crate::protocol::deposit::OperatorData;
use crate::protocol::ids::{RoundIdx, TransactionType};
use crate::protocol::tx::{
    extended_round::ExtendedRoundOutput, kickoff::kickoff_move_txid_for_operator,
    round::RoundOutput,
};
use crate::protocol::{BatchName, RoundBuildContext, TxCache, TxCacheExt};

use super::context::StateContext;
use super::duty::Duty;
use super::machine::{Outcome, StateMachineCore};
use super::matcher::{Matcher, MatcherMap, WatchedTx};

/// Events of the kickoff watcher. Each one is the spend of one watched outpoint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum KickoffWatcherEvent {
    /// A kickoff connector of a round or of an opened extended round was spent.
    KickoffConnectorSpent { connector: OutPoint },
    /// The extended round of `round_idx` confirmed.
    ExtendedRoundOpened { round_idx: RoundIdx },
    /// The EndRound of `round_idx` confirmed.
    RoundEnded { round_idx: RoundIdx },
    /// The EndRound of `round_idx` confirmed. Watched only once its extended round opened, so it
    /// fires after both, in either order.
    ExtendedRoundEnded { round_idx: RoundIdx },
}

/// Watches every open kickoff connector of one operator.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KickoffWatcher {
    matchers: MatcherMap<KickoffWatcherEvent>,
    operator_data: OperatorData,
}

impl KickoffWatcher {
    /// Starts watching the operator from its first round.
    pub fn new(
        operator_data: OperatorData,
        paramset: &'static ProtocolParamset,
    ) -> Result<Self, BridgeError> {
        let mut watcher = Self {
            matchers: MatcherMap::new(),
            operator_data,
        };
        watcher.watch_round(RoundIdx::new(0), paramset)?;
        Ok(watcher)
    }

    fn build(
        &self,
        paramset: &'static ProtocolParamset,
        tx_types: Vec<TransactionType>,
    ) -> Result<TxCache, BridgeError> {
        let mut ctx = RoundBuildContext::new(paramset, self.operator_data.presigning_build_data());
        crate::protocol::build_batch(&mut ctx, &BatchName::Txs(tx_types))
    }

    fn watch_connector(&mut self, connector: OutPoint) {
        self.matchers.insert(
            Matcher::spent(connector),
            KickoffWatcherEvent::KickoffConnectorSpent { connector },
        );
    }

    /// Watches the kickoff connectors, the extended round, and the EndRound of `round_idx`.
    ///
    /// The round after the last one only carries reimbursement connectors, so nothing is watched
    /// there.
    fn watch_round(
        &mut self,
        round_idx: RoundIdx,
        paramset: &'static ProtocolParamset,
    ) -> Result<(), BridgeError> {
        if round_idx.0 >= paramset.num_round_txs {
            return Ok(());
        }
        let txs = self.build(
            paramset,
            vec![
                TransactionType::Round(round_idx),
                TransactionType::EndRound(round_idx),
                TransactionType::ExtendedRound(round_idx),
            ],
        )?;
        let round = txs.get_required(TransactionType::Round(round_idx))?;
        for index in 0..paramset.num_kickoffs_per_round {
            self.watch_connector(
                *round
                    .get_spendable_output(RoundOutput::Kickoff(index))?
                    .get_prev_outpoint(),
            );
        }
        let extended_round =
            WatchedTx::new(txs.get_required(TransactionType::ExtendedRound(round_idx))?)?;
        self.matchers.insert(
            extended_round.confirmed(),
            KickoffWatcherEvent::ExtendedRoundOpened { round_idx },
        );
        let end_round = WatchedTx::new(txs.get_required(TransactionType::EndRound(round_idx))?)?;
        self.matchers.insert(
            end_round.confirmed(),
            KickoffWatcherEvent::RoundEnded { round_idx },
        );
        Ok(())
    }

    /// Watches the kickoff connectors and the EndRound of the opened extended round of
    /// `round_idx`.
    fn watch_extended_round(
        &mut self,
        round_idx: RoundIdx,
        paramset: &'static ProtocolParamset,
    ) -> Result<(), BridgeError> {
        let txs = self.build(
            paramset,
            vec![
                TransactionType::ExtendedRound(round_idx),
                TransactionType::EndRound(round_idx),
            ],
        )?;
        let extended_round = txs.get_required(TransactionType::ExtendedRound(round_idx))?;
        for index in 0..paramset.extended_round_num_kickoffs {
            self.watch_connector(
                *extended_round
                    .get_spendable_output(ExtendedRoundOutput::Kickoff(index))?
                    .get_prev_outpoint(),
            );
        }
        let end_round = WatchedTx::new(txs.get_required(TransactionType::EndRound(round_idx))?)?;
        self.matchers.insert(
            end_round.confirmed(),
            KickoffWatcherEvent::ExtendedRoundEnded { round_idx },
        );
        Ok(())
    }
}

#[async_trait::async_trait]
impl StateMachineCore for KickoffWatcher {
    type State = ();
    type Event = KickoffWatcherEvent;

    const MACHINE_TYPE: &'static str = "kickoff_watcher";

    fn initial_state() -> Self::State {}

    fn machine_key(&self) -> String {
        format!("kickoff_watcher:{}", self.operator_data.xonly_pk)
    }

    fn describe(&self) -> String {
        format!(
            "kickoff watcher for operator {}",
            self.operator_data.xonly_pk
        )
    }

    fn matchers(&self) -> &MatcherMap<Self::Event> {
        &self.matchers
    }

    fn matchers_mut(&mut self) -> &mut MatcherMap<Self::Event> {
        &mut self.matchers
    }

    async fn dispatch(
        &mut self,
        _state: &mut Self::State,
        event: &Self::Event,
        context: &mut StateContext,
    ) -> Result<Outcome<Self::State>, BridgeError> {
        let paramset = context.config.protocol_paramset;
        let operator_xonly_pk = self.operator_data.xonly_pk;
        match event {
            KickoffWatcherEvent::KickoffConnectorSpent { connector } => {
                let spending_tx = context.spending_tx(connector)?;
                if kickoff_move_txid_for_operator(spending_tx, *connector, operator_xonly_pk)
                    .is_some()
                {
                    let duty = Duty::QueueKickoffCheck {
                        operator_xonly_pk,
                        kickoff_tx: spending_tx.clone(),
                        block_height: context.height()?,
                    };
                    context.dispatch_duty(duty);
                }
            }
            KickoffWatcherEvent::ExtendedRoundOpened { round_idx } => {
                self.watch_extended_round(*round_idx, paramset)?;
            }
            KickoffWatcherEvent::RoundEnded { round_idx } => {
                context.dispatch_duty(Duty::QueueUnspentKickoffs {
                    round_idx: *round_idx,
                    operator_xonly_pk,
                    extended_round: false,
                });
                self.watch_round(round_idx.next_round(), paramset)?;
            }
            KickoffWatcherEvent::ExtendedRoundEnded { round_idx } => {
                context.dispatch_duty(Duty::QueueUnspentKickoffs {
                    round_idx: *round_idx,
                    operator_xonly_pk,
                    extended_round: true,
                });
            }
        }
        Ok(Outcome::Handled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Actor;
    use crate::protocol::TxHandler;
    use crate::states::chain::ChainView;
    use crate::states::machine::StateMachine;
    use crate::states::matcher::tests::{block_at, spend_tx};
    use crate::states::round::tests::kickoff_tx_spending as kickoff;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Block, Transaction, Txid};

    fn burn(previous_output: OutPoint) -> Transaction {
        spend_tx(previous_output, 1)
    }

    fn output(tx: &TxHandler, output: impl Into<crate::protocol::ids::Output>) -> OutPoint {
        *tx.get_spendable_output(output).unwrap().get_prev_outpoint()
    }

    /// Applies every event that `blocks`, all finalized, produce.
    async fn apply_blocks(
        machine: &mut StateMachine<KickoffWatcher>,
        blocks: &[(u32, Block)],
        context: &mut StateContext,
    ) {
        let view = ChainView::from_blocks(blocks, blocks.last().unwrap().0);
        while machine.apply_next_event(&view, context).await.unwrap() {}
    }

    /// Applies every event that `txs`, mined in one finalized block, produce.
    async fn apply(
        machine: &mut StateMachine<KickoffWatcher>,
        txs: Vec<Transaction>,
        context: &mut StateContext,
    ) {
        apply_blocks(machine, &[block_at(100, txs)], context).await;
    }

    fn kickoff_checks(context: &StateContext) -> Vec<Txid> {
        context
            .duties()
            .iter()
            .filter_map(|duty| match duty {
                Duty::QueueKickoffCheck { kickoff_tx, .. } => Some(kickoff_tx.compute_txid()),
                _ => None,
            })
            .collect()
    }

    fn unspent_kickoffs(context: &StateContext) -> Vec<(RoundIdx, bool)> {
        context
            .duties()
            .iter()
            .filter_map(|duty| match duty {
                Duty::QueueUnspentKickoffs {
                    round_idx,
                    extended_round,
                    ..
                } => Some((*round_idx, *extended_round)),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn follows_the_round_chain_and_reports_every_kickoff() {
        let mut config = crate::test::common::create_test_config_with_thread_name().await;
        let _regtest = crate::test::common::create_regtest_rpc(&mut config).await;
        let rpc = clementine_extended_rpc::ExtendedBitcoinRpc::connect(
            &config.bitcoin_rpc,
            config.finality_depth,
            None,
        )
        .await
        .unwrap();
        let paramset = config.protocol_paramset;
        let mut ctx = StateContext::for_request(config, rpc);
        let operator = Actor::new(SecretKey::from_slice(&[9; 32]).unwrap(), paramset.network);
        let other_operator =
            Actor::new(SecretKey::from_slice(&[10; 32]).unwrap(), paramset.network);
        let watcher = KickoffWatcher::new(
            OperatorData {
                xonly_pk: operator.xonly_pk,
                collateral_funding_outpoint: OutPoint::new(Txid::from_byte_array([99; 32]), 0),
            },
            paramset,
        )
        .unwrap();
        let round = |idx| {
            watcher
                .build(
                    paramset,
                    vec![
                        TransactionType::Round(RoundIdx::new(idx)),
                        TransactionType::EndRound(RoundIdx::new(idx)),
                        TransactionType::ExtendedRound(RoundIdx::new(idx)),
                    ],
                )
                .unwrap()
        };
        let (round0, round1) = (round(0), round(1));
        let tx = |txs: &TxCache, tx_type| txs.get_required(tx_type).unwrap().clone();
        let round0_tx = tx(&round0, TransactionType::Round(RoundIdx::new(0)));
        let extended_round0 = tx(&round0, TransactionType::ExtendedRound(RoundIdx::new(0)));
        let end_round0 = tx(&round0, TransactionType::EndRound(RoundIdx::new(0)));
        let round1_tx = tx(&round1, TransactionType::Round(RoundIdx::new(1)));
        let mut machine = StateMachine::new(watcher, &mut ctx).await.unwrap();

        // Only a kickoff of this operator is reported.
        let regular = kickoff(
            output(&round0_tx, RoundOutput::Kickoff(0)),
            operator.xonly_pk,
        );
        let foreign = kickoff(
            output(&round0_tx, RoundOutput::Kickoff(1)),
            other_operator.xonly_pk,
        );
        apply(&mut machine, vec![regular.clone(), foreign], &mut ctx).await;
        assert_eq!(kickoff_checks(&ctx), vec![regular.compute_txid()]);

        // Extended connectors are watched, and their UnspentKickoffs queued, only once the
        // canonical extended round opens them.
        let extended_connector = output(&extended_round0, ExtendedRoundOutput::Kickoff(0));
        let generator = output(&round0_tx, RoundOutput::ExtendedRoundGenerator);
        let mut burned = machine.clone();
        let mut burned_ctx = StateContext::for_request(ctx.config.clone(), ctx.rpc.clone());
        apply(&mut burned, vec![burn(generator)], &mut burned_ctx).await;
        assert!(!burned.watched_outpoints().contains(&extended_connector));
        apply(
            &mut burned,
            vec![end_round0.transaction().clone()],
            &mut burned_ctx,
        )
        .await;
        assert_eq!(
            unspent_kickoffs(&burned_ctx),
            vec![(RoundIdx::new(0), false)]
        );

        // An extended round opened in a block after EndRound gets its UnspentKickoffs queued.
        let mut late_open = machine.clone();
        let mut late_ctx = StateContext::for_request(ctx.config.clone(), ctx.rpc.clone());
        let blocks = [
            block_at(100, vec![end_round0.transaction().clone()]),
            block_at(101, vec![extended_round0.transaction().clone()]),
        ];
        apply_blocks(&mut late_open, &blocks, &mut late_ctx).await;
        assert_eq!(
            unspent_kickoffs(&late_ctx),
            vec![(RoundIdx::new(0), false), (RoundIdx::new(0), true)]
        );

        // An extended round opened before EndRound waits for it.
        apply(
            &mut machine,
            vec![extended_round0.transaction().clone()],
            &mut ctx,
        )
        .await;
        assert!(unspent_kickoffs(&ctx).is_empty());
        let extended = kickoff(extended_connector, operator.xonly_pk);
        apply(&mut machine, vec![extended.clone()], &mut ctx).await;
        assert_eq!(
            kickoff_checks(&ctx),
            vec![regular.compute_txid(), extended.compute_txid()]
        );

        // EndRound queues the UnspentKickoffs of the round and of its open extended round, moves
        // the watch to the next round, and keeps the leftover connectors watched.
        apply(
            &mut machine,
            vec![end_round0.transaction().clone()],
            &mut ctx,
        )
        .await;
        let round0_unspent_kickoffs = vec![(RoundIdx::new(0), false), (RoundIdx::new(0), true)];
        assert_eq!(unspent_kickoffs(&ctx), round0_unspent_kickoffs);
        assert!(machine
            .watched_outpoints()
            .contains(&output(&round1_tx, RoundOutput::Kickoff(0))));
        let late = kickoff(
            output(&round0_tx, RoundOutput::Kickoff(2)),
            operator.xonly_pk,
        );
        apply(&mut machine, vec![late.clone()], &mut ctx).await;
        assert_eq!(kickoff_checks(&ctx).last(), Some(&late.compute_txid()));

        // Any other spend of the collateral queues nothing.
        apply(
            &mut machine,
            vec![burn(output(&round1_tx, RoundOutput::RemainingCollateral))],
            &mut ctx,
        )
        .await;
        assert_eq!(unspent_kickoffs(&ctx), round0_unspent_kickoffs);
    }
}
