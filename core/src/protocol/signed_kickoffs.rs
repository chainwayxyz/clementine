//! Deterministic selection of deposit-signed kickoff paths.

use crate::config::protocol::ProtocolParamset;
use crate::protocol::ids::{KickoffId, KickoffSlot, RoundIdx};
use bitcoin::consensus::encode;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::{OutPoint, XOnlyPublicKey};
use rand010::rngs::ChaCha12Rng;
use rand010::seq::SliceRandom;
use rand010::SeedableRng;
use std::collections::BTreeMap;

/// Returns the canonical kickoff IDs that receive deposit signer signatures for one
/// operator/deposit pair, mapped to their signature-stream indices.
///
/// Includes every regular kickoff. For each round, also includes
/// [`ProtocolParamset::num_signed_extended_kickoffs_per_deposit`] extended kickoffs
/// selected by shuffling `0..extended_round_num_kickoffs` with a ChaCha12 RNG seeded
/// from SHA-256(deposit outpoint || operator x-only key || round index LE u32).
/// Selected extended indices are sorted before insertion, so key order is signature-stream order.
pub fn signed_kickoff_ids(
    paramset: &ProtocolParamset,
    deposit_outpoint: OutPoint,
    operator_xonly_pk: XOnlyPublicKey,
) -> BTreeMap<KickoffId, usize> {
    let mut ids = BTreeMap::new();
    let mut stream_idx = 0;

    for round in RoundIdx::iter(paramset.num_round_txs) {
        for slot_index in 0..paramset.num_kickoffs_per_round {
            ids.insert(
                KickoffId::new(round, KickoffSlot::Regular(slot_index)),
                stream_idx,
            );
            stream_idx += 1;
        }
        for slot_index in
            signed_extended_kickoff_indices(paramset, deposit_outpoint, operator_xonly_pk, round)
        {
            ids.insert(
                KickoffId::new(round, KickoffSlot::Extended(slot_index)),
                stream_idx,
            );
            stream_idx += 1;
        }
    }

    ids
}

/// Number of kickoff paths signed for one operator/deposit pair.
pub fn signed_kickoff_count(paramset: &ProtocolParamset) -> usize {
    paramset.num_round_txs
        * (paramset.num_kickoffs_per_round + paramset.num_signed_extended_kickoffs_per_deposit)
}

/// Returns the ascending extended kickoff indices of `round` that carry deposit signatures
/// for this operator/deposit pair. Any other extended kickoff cannot be used for this deposit.
pub fn signed_extended_kickoff_indices(
    paramset: &ProtocolParamset,
    deposit_outpoint: OutPoint,
    operator_xonly_pk: XOnlyPublicKey,
    round: RoundIdx,
) -> Vec<usize> {
    let n = paramset.num_signed_extended_kickoffs_per_deposit;
    if n == 0 {
        return Vec::new();
    }

    let mut engine = sha256::Hash::engine();
    engine.input(&encode::serialize(&deposit_outpoint));
    engine.input(&operator_xonly_pk.serialize());
    engine.input(&(round.0 as u32).to_le_bytes());
    let seed = sha256::Hash::from_engine(engine).to_byte_array();

    let mut indices: Vec<usize> = (0..paramset.extended_round_num_kickoffs).collect();
    let mut rng = ChaCha12Rng::from_seed(seed);
    indices.shuffle(&mut rng);
    indices.truncate(n);
    indices.sort_unstable();
    indices
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Txid;
    use std::collections::BTreeSet;

    fn sample_outpoint(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout: byte as u32,
        }
    }

    fn sample_xonly(byte: u8) -> XOnlyPublicKey {
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        sk.x_only_public_key(&clementine_primitives::SECP).0
    }

    #[test]
    fn signed_set_contains_all_regulars_and_n_extended_per_round() {
        let paramset = ProtocolParamset {
            num_round_txs: 2,
            num_kickoffs_per_round: 3,
            extended_round_num_kickoffs: 10,
            num_signed_extended_kickoffs_per_deposit: 2,
            ..ProtocolParamset::default()
        };
        let ids = signed_kickoff_ids(&paramset, sample_outpoint(1), sample_xonly(2));
        assert_eq!(ids.len(), 2 * (3 + 2));

        for round_idx in 0..2 {
            let round = RoundIdx::new(round_idx);
            for i in 0..3 {
                assert!(ids.contains_key(&KickoffId::new(round, KickoffSlot::Regular(i))));
            }
            let extended: Vec<_> = ids
                .keys()
                .filter(|id| id.round == round && id.slot.is_extended())
                .map(|id| id.slot.index())
                .collect();
            assert_eq!(extended.len(), 2);
            assert!(extended.windows(2).all(|w| w[0] < w[1]));
            assert!(extended.iter().all(|&i| i < 10));
            assert_eq!(extended.iter().collect::<BTreeSet<_>>().len(), 2);
        }
    }

    #[test]
    fn selection_is_deterministic_and_changes_with_inputs() {
        let paramset = ProtocolParamset {
            num_round_txs: 1,
            num_kickoffs_per_round: 1,
            extended_round_num_kickoffs: 20,
            num_signed_extended_kickoffs_per_deposit: 3,
            ..ProtocolParamset::default()
        };
        let deposit = sample_outpoint(5);
        let operator = sample_xonly(7);

        let first = signed_kickoff_ids(&paramset, deposit, operator);
        let second = signed_kickoff_ids(&paramset, deposit, operator);
        assert_eq!(first, second);

        let other_deposit = signed_kickoff_ids(&paramset, sample_outpoint(6), operator);
        let other_operator = signed_kickoff_ids(&paramset, deposit, sample_xonly(8));
        assert_ne!(first, other_deposit);
        assert_ne!(first, other_operator);

        let multi_round = ProtocolParamset {
            num_round_txs: 2,
            ..paramset
        };
        let both_rounds = signed_kickoff_ids(&multi_round, deposit, operator);
        let round0_ext: Vec<_> = both_rounds
            .keys()
            .filter(|id| id.round == RoundIdx::new(0) && id.slot.is_extended())
            .map(|id| id.slot.index())
            .collect();
        let round1_ext: Vec<_> = both_rounds
            .keys()
            .filter(|id| id.round == RoundIdx::new(1) && id.slot.is_extended())
            .map(|id| id.slot.index())
            .collect();
        assert_ne!(round0_ext, round1_ext);
    }

    #[test]
    fn fixture_selection_for_regtest_defaults() {
        // Locked fixture for ChaCha12 selection under fixed inputs.
        let paramset = ProtocolParamset {
            num_round_txs: 1,
            num_kickoffs_per_round: 0,
            extended_round_num_kickoffs: 50,
            num_signed_extended_kickoffs_per_deposit: 1,
            ..ProtocolParamset::default()
        };
        let ids = signed_kickoff_ids(&paramset, sample_outpoint(1), sample_xonly(2));
        assert_eq!(
            ids.into_keys().collect::<Vec<_>>(),
            vec![KickoffId::new(RoundIdx::new(0), KickoffSlot::Extended(39))]
        );
    }

    #[test]
    fn stream_indices_match_key_order() {
        let paramset = ProtocolParamset {
            num_round_txs: 2,
            num_kickoffs_per_round: 2,
            extended_round_num_kickoffs: 8,
            num_signed_extended_kickoffs_per_deposit: 2,
            ..ProtocolParamset::default()
        };
        let ids = signed_kickoff_ids(&paramset, sample_outpoint(3), sample_xonly(4));
        for (expected_idx, stream_idx) in ids.values().copied().enumerate() {
            assert_eq!(stream_idx, expected_idx);
        }
    }

    #[test]
    fn regular_prefix_order_is_round_major_then_kickoff_index() {
        let paramset = ProtocolParamset {
            num_round_txs: 2,
            num_kickoffs_per_round: 4,
            extended_round_num_kickoffs: 10,
            num_signed_extended_kickoffs_per_deposit: 1,
            ..ProtocolParamset::default()
        };
        let ids = signed_kickoff_ids(&paramset, sample_outpoint(9), sample_xonly(10));
        let kickoffs_per_round =
            paramset.num_kickoffs_per_round + paramset.num_signed_extended_kickoffs_per_deposit;
        let ordered = ids.keys().copied().collect::<Vec<_>>();
        for round_idx in 0..paramset.num_round_txs {
            let round = RoundIdx::new(round_idx);
            let base = round_idx * kickoffs_per_round;
            for slot_index in 0..paramset.num_kickoffs_per_round {
                assert_eq!(
                    ordered[base + slot_index],
                    KickoffId::new(round, KickoffSlot::Regular(slot_index))
                );
            }
            assert!(ordered[base + paramset.num_kickoffs_per_round]
                .slot
                .is_extended());
        }
    }

    #[test]
    fn unselected_extended_kickoff_is_absent_from_signed_set() {
        let paramset = ProtocolParamset {
            num_round_txs: 1,
            num_kickoffs_per_round: 1,
            extended_round_num_kickoffs: 8,
            num_signed_extended_kickoffs_per_deposit: 2,
            ..ProtocolParamset::default()
        };
        let ids = signed_kickoff_ids(&paramset, sample_outpoint(1), sample_xonly(2));
        let selected: BTreeSet<_> = ids
            .keys()
            .filter(|id| id.slot.is_extended())
            .map(|id| id.slot.index())
            .collect();
        assert_eq!(selected.len(), 2);
        let unselected = (0..8).find(|i| !selected.contains(i)).unwrap();
        assert!(!ids.contains_key(&KickoffId::new(
            RoundIdx::new(0),
            KickoffSlot::Extended(unselected)
        )));
    }
}
