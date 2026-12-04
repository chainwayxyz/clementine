use std::collections::{BTreeMap, HashSet};

use crate::protocol::ids::{
    CollateralOutpoint, Input, KickoffConnector, KickoffId, Output, RoundIdx, TransactionType,
};
use crate::protocol::signed_kickoff_ids;
use crate::protocol::spec::{ExternalInput, InputSource, InputSpec, TxSpec};
use crate::protocol::tx;
use crate::protocol::{
    BuildContextView, SpendableTxIn, TxCache, TxCacheExt, TxHandler, TxHandlerBuilder, UnspentTxOut,
};
use clementine_errors::{BridgeError, TxError};
use eyre::eyre;

#[derive(Debug, Clone)]
pub enum BatchName {
    Tx(TransactionType),
    Txs(Vec<TransactionType>),
    RoundChain {
        round: crate::protocol::ids::RoundIdx,
    },
    OperatorPostDepositSignable {
        kickoff: KickoffId,
    },
    DepositSignerRequested,
    SetupOperatorRequested,
    SetupWatchtowerRequested,
    PostSetupOperatorSignable {
        round: crate::protocol::ids::RoundIdx,
    },
    PostSetupWatchtowerSignable {
        round: crate::protocol::ids::RoundIdx,
    },
}

pub fn build_batch<C>(ctx: &mut C, batch_name: &BatchName) -> Result<TxCache, BridgeError>
where
    C: BuildContextView,
{
    let mut cache = TxCache::new();
    build_batch_cached(ctx, batch_name, &mut cache)
}

pub fn build_tx<C>(ctx: &mut C, tx_type: TransactionType) -> Result<TxHandler, BridgeError>
where
    C: BuildContextView,
{
    let mut cache = build_batch(ctx, &BatchName::Tx(tx_type.clone()))?;
    cache.take_required(tx_type)
}

pub fn build_batch_cached<C>(
    ctx: &mut C,
    batch_name: &BatchName,
    cache: &mut TxCache,
) -> Result<TxCache, BridgeError>
where
    C: BuildContextView,
{
    let requested = resolve_batch(batch_name, ctx)?;
    let mut visiting = HashSet::new();

    for tx_type in &requested {
        get_or_create_tx(ctx, tx_type.clone(), cache, &mut visiting)?;
    }

    let mut requested_only = BTreeMap::new();
    for tx_type in requested {
        let txhandler = cache.get_required(tx_type.clone())?.clone();
        requested_only.insert(tx_type, txhandler);
    }

    Ok(requested_only)
}

pub(crate) fn materialize_external_input<C>(
    tx_type: &TransactionType,
    external: &ExternalInput,
    ctx: &mut C,
) -> Result<SpendableTxIn, BridgeError>
where
    C: BuildContextView,
{
    match (tx_type, external) {
        (TransactionType::Round(_), ExternalInput::OperatorCollateral) => {
            tx::round::external_collateral_input(ctx)
        }
        (TransactionType::MoveToVault, ExternalInput::DepositOutpoint) => {
            tx::move_to_vault::materialize_deposit_input(ctx)
        }
        (TransactionType::ReplacementDeposit, ExternalInput::DepositOutpoint) => {
            tx::replacement_deposit::materialize_replacement_input(ctx)
        }
        (TransactionType::Payout, ExternalInput::WithdrawalUtxo)
        | (TransactionType::OptimisticPayout, ExternalInput::WithdrawalUtxo) => {
            tx::payout::materialize_withdrawal_input(ctx)
        }
        (TransactionType::Payout, ExternalInput::OperatorPayoutLiquidity) => {
            tx::payout::materialize_operator_liquidity_input(ctx)
        }
        (TransactionType::CircuitGenerated, ExternalInput::ChallengePathSource) => {
            tx::circuit_generated::materialize_challenge_path_source_input(ctx)
        }
        _ => Err(TxError::Other(eyre!(
            "unsupported external input {external:?} for tx type {tx_type:?}"
        ))
        .into()),
    }
}

/// Every connector of `round` a watchtower can slash the operator for, so the operator presigns an
/// UnspentKickoff for each of them.
///
/// The reimbursement connectors are included: they belong to the previous round's kickoffs, and
/// leaving one unspent has to be punishable for the same reason an unspent kickoff connector is.
///
/// This is only requested for rounds `0..num_round_txs`, so the reimbursement connectors of the
/// last kickoff round, which live in the extra round `num_round_txs`, are deliberately not
/// presigned. Kickoffs taken in the last round are therefore out of scope for UnspentKickoff
/// slashing and rely on the challenge path alone.
pub(crate) fn all_unspent_kickoffs(
    ctx: &impl BuildContextView,
    round: RoundIdx,
) -> Vec<TransactionType> {
    let regular_count = ctx.params().num_kickoffs_per_round;
    let extended_count = ctx.params().extended_round_num_kickoffs;
    (0..regular_count)
        .map(KickoffConnector::Regular)
        .chain((0..regular_count).map(KickoffConnector::Reimburse))
        .chain([KickoffConnector::ExtendedRoundGenerator])
        .chain((0..extended_count).map(KickoffConnector::Extended))
        .chain((0..extended_count).map(KickoffConnector::ExtendedReimburse))
        .map(|connector| TransactionType::UnspentKickoff(round, connector))
        .collect()
}

/// Every Slash of `round`, one for each output that holds the collateral during the round.
pub(crate) fn all_slashes(round: RoundIdx) -> impl Iterator<Item = TransactionType> {
    CollateralOutpoint::ALL
        .into_iter()
        .map(move |collateral| TransactionType::Slash(round, collateral))
}

/// Every transaction that spends `round`'s freeze for the operator: ChallengeTimeout,
/// DisproveTimeout, and a BurnChallenge for each BurnConnectors connector of this setup. The
/// watchtower presigns its freeze input in each.
pub(crate) fn operator_freeze_spends(
    ctx: &impl BuildContextView,
    round: RoundIdx,
) -> Result<Vec<TransactionType>, BridgeError> {
    let mut requested = vec![
        TransactionType::ChallengeTimeout(round),
        TransactionType::DisproveTimeout(round),
    ];
    requested.extend(
        ctx.challenge_path()?
            .burn_connector_indices(ctx.params())?
            .into_iter()
            .map(|connector| TransactionType::BurnChallenge(round, connector)),
    );
    Ok(requested)
}

pub(crate) fn resolve_batch<C>(
    batch_name: &BatchName,
    ctx: &C,
) -> Result<Vec<TransactionType>, BridgeError>
where
    C: BuildContextView,
{
    Ok(match batch_name {
        BatchName::Tx(tx_type) => vec![tx_type.clone()],
        BatchName::Txs(tx_types) => tx_types.clone(),
        BatchName::RoundChain { round } => vec![
            TransactionType::Round(*round),
            TransactionType::EndRound(*round),
            TransactionType::ReadyToReimburse(*round),
        ],
        BatchName::OperatorPostDepositSignable { kickoff } => {
            let round = kickoff.round;
            let mut requested = vec![TransactionType::Round(round)];
            if kickoff.slot.is_extended() {
                requested.push(TransactionType::ExtendedRound(round));
            }
            requested.extend([
                TransactionType::ReadyToReimburse(round),
                TransactionType::Kickoff(*kickoff),
                TransactionType::EndRound(round),
                TransactionType::Reimburse(*kickoff),
            ]);
            requested.extend(all_unspent_kickoffs(ctx, round));
            requested
        }
        BatchName::DepositSignerRequested => {
            let deposit = ctx.deposit()?;
            let operator_xonly_pk = ctx.operator_xonly_pk()?;
            signed_kickoff_ids(
                ctx.params(),
                deposit.get_deposit_outpoint(),
                operator_xonly_pk,
            )
            .into_keys()
            .map(TransactionType::Reimburse)
            .collect()
        }
        BatchName::SetupOperatorRequested => {
            let mut requested = vec![TransactionType::PostChallenge];
            for round_idx in 0..ctx.params().num_round_txs {
                let round = RoundIdx::new(round_idx);
                requested.extend(all_slashes(round));
                requested.extend(all_unspent_kickoffs(ctx, round));
            }
            requested
        }
        BatchName::SetupWatchtowerRequested => {
            let mut requested = Vec::new();
            for round in RoundIdx::iter(ctx.params().num_round_txs) {
                requested.extend(operator_freeze_spends(ctx, round)?);
            }
            requested
        }
        BatchName::PostSetupOperatorSignable { round } => {
            let mut requested = operator_freeze_spends(ctx, *round)?;
            requested.extend(all_unspent_kickoffs(ctx, *round));
            requested
        }
        BatchName::PostSetupWatchtowerSignable { round } => {
            let mut requested = vec![
                TransactionType::AssertTimeout,
                TransactionType::FreezeRound(*round),
            ];
            requested.extend(all_slashes(*round));
            requested.extend(all_unspent_kickoffs(ctx, *round));
            requested
        }
    })
}

fn create_from_spec<C, I, O, Ri, Mo>(
    ctx: &mut C,
    tx_type: TransactionType,
    spec: TxSpec<I, O>,
    cache: &mut TxCache,
    visiting: &mut HashSet<TransactionType>,
    resolve_input: Ri,
    materialize_output: Mo,
) -> Result<TxHandler, BridgeError>
where
    C: BuildContextView,
    I: Copy + Into<Input>,
    O: Copy + Into<Output>,
    Ri: Fn(&I, &TransactionType, &C) -> Result<InputSpec, BridgeError>,
    Mo: Fn(&O, &TransactionType, &mut C, &TxCache) -> Result<UnspentTxOut, BridgeError>,
{
    let mut builder = TxHandlerBuilder::new(tx_type.clone())
        .with_version(spec.version)
        .with_lock_time(spec.lock_time);

    for input in &spec.inputs {
        let input_spec = resolve_input(input, &tx_type, ctx)?;
        let spendable = match &input_spec.source {
            InputSource::ParentOutput {
                tx_type: parent_tx_type,
                vout,
            } => {
                get_or_create_tx(ctx, parent_tx_type.clone(), cache, visiting)?;
                let parent = cache.get_required(parent_tx_type.clone())?;
                parent.get_spendable_output(*vout)?
            }
            InputSource::External(external) => materialize_external_input(&tx_type, external, ctx)?,
        };

        builder = builder.add_input(
            (*input).into(),
            spendable,
            input_spec.sequence,
            input_spec.spend,
        );
    }

    for output in &spec.outputs {
        let materialized = materialize_output(output, &tx_type, ctx, cache)?;
        builder = builder.add_output((*output).into(), materialized);
    }

    Ok(builder.finalize())
}

fn build_txhandler_with_visiting<C>(
    ctx: &mut C,
    tx_type: TransactionType,
    cache: &mut TxCache,
    visiting: &mut HashSet<TransactionType>,
) -> Result<TxHandler, BridgeError>
where
    C: BuildContextView,
{
    macro_rules! create_standard {
        ($spec:expr) => {
            create_from_spec(
                ctx,
                tx_type,
                $spec,
                cache,
                visiting,
                |input, tx_type, ctx| Ok(input.resolve(tx_type, ctx)),
                |output, tx_type, ctx, cache| output.materialize(tx_type, ctx, cache),
            )
        };
    }

    match tx_type.clone() {
        TransactionType::Round(_) => {
            create_standard!(tx::round::spec(ctx.params().num_kickoffs_per_round))
        }
        TransactionType::ExtendedRound(_) => create_from_spec(
            ctx,
            tx_type,
            tx::extended_round::spec(ctx.params().extended_round_num_kickoffs),
            cache,
            visiting,
            |input, tx_type, _ctx| Ok(input.resolve(tx_type)),
            |output, _tx_type, ctx, _cache| output.materialize(ctx),
        ),
        TransactionType::BurnUnusedKickoffConnectors(_, ref connectors) => create_from_spec(
            ctx,
            tx_type.clone(),
            tx::burn_unused_kickoff_connectors::spec(connectors, ctx)?,
            cache,
            visiting,
            |input, tx_type, _ctx| Ok(input.resolve(tx_type)),
            |output, tx_type, ctx, _cache| output.materialize(tx_type, ctx),
        ),
        TransactionType::Kickoff(_) => create_from_spec(
            ctx,
            tx_type,
            tx::kickoff::spec(),
            cache,
            visiting,
            |input, tx_type, ctx| Ok(input.resolve(tx_type, ctx)),
            |output, tx_type, ctx, cache| {
                output
                    .materialize(tx_type, ctx, cache)?
                    .ok_or_else(|| TxError::TxOutputNotFound.into())
            },
        ),
        TransactionType::MoveToVault => create_standard!(tx::move_to_vault::spec()),
        TransactionType::EmergencyStop => create_standard!(tx::emergency_stop::spec()),
        TransactionType::ReadyToReimburse(_) => {
            create_standard!(tx::ready_to_reimburse::spec())
        }
        TransactionType::EndRound(_) => create_standard!(tx::end_round::spec()),
        TransactionType::UnspentKickoff(_, _) => create_from_spec(
            ctx,
            tx_type,
            tx::unspent_kickoff::spec(),
            cache,
            visiting,
            |input, tx_type, _ctx| Ok(input.resolve(tx_type)),
            |output, _tx_type, _ctx, _cache| output.materialize(),
        ),
        TransactionType::Payout => create_standard!(tx::payout::spec()),
        TransactionType::OptimisticPayout => {
            create_standard!(tx::optimistic_payout::spec())
        }
        TransactionType::ReplacementDeposit => {
            create_standard!(tx::replacement_deposit::spec())
        }
        TransactionType::CircuitGenerated => {
            create_standard!(tx::circuit_generated::spec())
        }
        TransactionType::FreezeRound(_) => create_standard!(tx::freeze_round::spec()),
        TransactionType::BurnConnectors(_) => create_from_spec(
            ctx,
            tx_type,
            tx::burn_connectors::spec(ctx.params().num_burn_connectors),
            cache,
            visiting,
            |input, tx_type, ctx| Ok(input.resolve(tx_type, ctx)),
            |output, _tx_type, ctx, _cache| output.materialize(ctx),
        ),
        TransactionType::BurnChallenge(_, _) => create_from_spec(
            ctx,
            tx_type,
            tx::burn_challenge::spec(),
            cache,
            visiting,
            |input, tx_type, _ctx| Ok(input.resolve(tx_type)),
            |output, _tx_type, _ctx, _cache| Ok(output.materialize()),
        ),
        TransactionType::Slash(_, _) => create_standard!(tx::slash::spec()),
        TransactionType::PostChallenge => create_standard!(tx::post_challenge::spec()),
        TransactionType::Assert => create_standard!(tx::assert_tx::spec()),
        TransactionType::ChallengeTimeout(_) => {
            create_standard!(tx::challenge_timeout::spec())
        }
        TransactionType::AssertTimeout => create_standard!(tx::assert_timeout::spec()),
        TransactionType::Disprove(_) => create_standard!(tx::disprove::spec()),
        TransactionType::DisproveTimeout(_) => create_standard!(tx::disprove_timeout::spec()),
        TransactionType::Reimburse(_) => create_standard!(tx::reimburse::spec()),
    }
}

fn get_or_create_tx<C>(
    ctx: &mut C,
    tx_type: TransactionType,
    cache: &mut TxCache,
    visiting: &mut HashSet<TransactionType>,
) -> Result<(), BridgeError>
where
    C: BuildContextView,
{
    if cache.contains_key(&tx_type) {
        return Ok(());
    }

    if !visiting.insert(tx_type.clone()) {
        return Err(eyre!(
            "Cycle detected while resolving transaction dependencies for {tx_type:?}"
        )
        .into());
    }

    let result = (|| {
        let handler = build_txhandler_with_visiting(ctx, tx_type.clone(), cache, visiting)?;
        cache.insert(tx_type.clone(), handler);
        Ok(())
    })();

    visiting.remove(&tx_type);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::{ProtocolParamset, REGTEST_PARAMSET};
    use crate::config::SecurityCouncil;
    use crate::protocol::deposit::{BaseDepositData, DepositData, DepositInfo, DepositType};
    use crate::protocol::signed_kickoff_ids;
    use crate::protocol::OperatorBuildData;
    use crate::protocol::TxHandlerBuilder;
    use bitcoin::hashes::Hash as _;
    use bitcoin::key::Keypair;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Address, Network, OutPoint, Txid, XOnlyPublicKey};
    use clementine_errors::BridgeError;
    use clementine_primitives::{EVMAddress, KickoffSlot, SECP};

    struct EmptyContext;

    impl BuildContextView for EmptyContext {
        fn params(&self) -> &'static ProtocolParamset {
            &REGTEST_PARAMSET
        }
    }

    struct DepositOperatorContext {
        paramset: &'static ProtocolParamset,
        deposit: DepositData,
        operator: OperatorBuildData,
    }

    impl BuildContextView for DepositOperatorContext {
        fn params(&self) -> &'static ProtocolParamset {
            self.paramset
        }

        fn deposit(&self) -> Result<&DepositData, BridgeError> {
            Ok(&self.deposit)
        }

        fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
            Ok(&self.operator)
        }
    }

    fn sample_xonly(seed: u8) -> XOnlyPublicKey {
        let secret_key = SecretKey::from_slice(&[seed; 32]).expect("seed must create secret key");
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&SECP, &secret_key)).0
    }

    fn sample_deposit_and_operator() -> (DepositData, OperatorBuildData) {
        let xonly_pk = sample_xonly(9);
        let deposit = DepositData::new(
            REGTEST_PARAMSET.bridge_version,
            DepositInfo {
                deposit_outpoint: OutPoint {
                    txid: Txid::from_byte_array([2; 32]),
                    vout: 0,
                },
                deposit_type: DepositType::BaseDeposit(BaseDepositData {
                    evm_address: EVMAddress([3; 20]),
                    recovery_taproot_address: Address::p2tr(
                        &SECP,
                        sample_xonly(4),
                        None,
                        Network::Regtest,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            vec![xonly_pk],
            SecurityCouncil::new(vec![sample_xonly(8)], 1).expect("valid security council"),
        )
        .expect("test deposit data should be valid");
        let operator = OperatorBuildData::owning(
            xonly_pk,
            OutPoint {
                txid: Txid::from_byte_array([8; 32]),
                vout: 0,
            },
            Address::p2tr(&SECP, xonly_pk, None, Network::Regtest).script_pubkey(),
        );
        (deposit, operator)
    }

    #[test]
    fn build_batch_cached_reuses_cached_transactions() {
        let tx_type = TransactionType::MoveToVault;
        let mut cache = TxCache::new();
        cache.insert(
            tx_type.clone(),
            TxHandlerBuilder::new(tx_type.clone()).finalize(),
        );
        cache.insert(
            TransactionType::Payout,
            TxHandlerBuilder::new(TransactionType::Payout).finalize(),
        );

        let requested = build_batch_cached(
            &mut EmptyContext,
            &BatchName::Tx(tx_type.clone()),
            &mut cache,
        )
        .expect("cached tx should be returned without rebuilding");

        assert_eq!(requested.len(), 1);
        assert!(requested.contains_key(&tx_type));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn operator_post_deposit_batch_includes_extended_round_for_extended_kickoff() {
        let round = RoundIdx::new(2);
        let regular = KickoffId::new(round, KickoffSlot::Regular(3));
        let extended = KickoffId::new(round, KickoffSlot::Extended(3));

        let regular_batch = resolve_batch(
            &BatchName::OperatorPostDepositSignable { kickoff: regular },
            &EmptyContext,
        )
        .unwrap();
        assert!(!regular_batch.contains(&TransactionType::ExtendedRound(round)));

        let extended_batch = resolve_batch(
            &BatchName::OperatorPostDepositSignable { kickoff: extended },
            &EmptyContext,
        )
        .unwrap();
        assert!(extended_batch.contains(&TransactionType::ExtendedRound(round)));
    }

    #[test]
    fn deposit_signer_requested_lists_regular_and_selected_extended_only() {
        let paramset = Box::leak(Box::new(ProtocolParamset {
            num_round_txs: 1,
            num_kickoffs_per_round: 3,
            extended_round_num_kickoffs: 10,
            num_signed_extended_kickoffs_per_deposit: 2,
            ..REGTEST_PARAMSET
        }));
        let (deposit, operator) = sample_deposit_and_operator();
        let expected = signed_kickoff_ids(
            paramset,
            deposit.get_deposit_outpoint(),
            operator.xonly_pk(),
        );
        let ctx = DepositOperatorContext {
            paramset,
            deposit,
            operator,
        };

        let requested = resolve_batch(&BatchName::DepositSignerRequested, &ctx)
            .expect("deposit signer batch should resolve");

        let expected_txs: Vec<_> = expected
            .into_keys()
            .map(TransactionType::Reimburse)
            .collect();
        assert_eq!(requested, expected_txs);

        let regular_count = requested
            .iter()
            .filter(|tx| {
                matches!(
                    tx,
                    TransactionType::Reimburse(KickoffId {
                        slot: KickoffSlot::Regular(_),
                        ..
                    })
                )
            })
            .count();
        let extended_count = requested
            .iter()
            .filter(|tx| {
                matches!(
                    tx,
                    TransactionType::Reimburse(KickoffId {
                        slot: KickoffSlot::Extended(_),
                        ..
                    })
                )
            })
            .count();
        assert_eq!(regular_count, 3);
        assert_eq!(extended_count, 2);
    }
}
