use bitcoin::{OutPoint, Txid};
use clementine_errors::BridgeError;

use crate::protocol::TxHandler;

use super::chain::ChainView;

/// What a state machine watches on chain.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub enum Matcher {
    /// Fires when `outpoint` has a confirmed spender that `spender` accepts.
    UtxoSpent {
        outpoint: OutPoint,
        spender: SpenderFilter,
    },
    /// Fires once the finalized chain reaches this height.
    BlockHeight(u32),
}

/// Which spender of a watched outpoint a matcher accepts.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub enum SpenderFilter {
    /// Any spender.
    Any,
    /// Only this transaction, watched through its first input.
    Only(Txid),
    /// A spender that is none of these, so the outpoint was taken by something the machine does
    /// not expect.
    Unexpected(Vec<Txid>),
}

impl SpenderFilter {
    fn unexpected(mut expected: Vec<Txid>) -> Self {
        expected.sort();
        expected.dedup();
        Self::Unexpected(expected)
    }

    fn accepts(&self, txid: Txid) -> bool {
        match self {
            Self::Any => true,
            Self::Only(expected) => *expected == txid,
            Self::Unexpected(expected) => !expected.contains(&txid),
        }
    }
}

/// A presigned transaction this machine watches, with the input that proves it confirmed.
///
/// A presigned transaction is on chain exactly when its first input is spent by its own txid, so
/// watching that one outpoint answers both "did it confirm" and "did something else take its
/// input instead".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WatchedTx {
    outpoint: OutPoint,
    txid: Txid,
}

impl WatchedTx {
    /// Reads the pair off a built transaction. The single place the "first input" rule lives.
    pub fn new(txhandler: &TxHandler) -> Result<Self, BridgeError> {
        let outpoint = txhandler
            .transaction()
            .input
            .first()
            .ok_or_else(|| eyre::eyre!("watched transaction {} has no inputs", txhandler.txid()))?
            .previous_output;
        Ok(Self {
            outpoint,
            txid: txhandler.txid(),
        })
    }

    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// Needed where an outpoint has several expected spenders and the exclusion set is built by
    /// hand, as in [`Matcher::spent_by_other_than`].
    pub fn txid(&self) -> Txid {
        self.txid
    }

    /// Fires when this transaction is confirmed.
    pub fn confirmed(&self) -> Matcher {
        Matcher::UtxoSpent {
            outpoint: self.outpoint,
            spender: SpenderFilter::Only(self.txid),
        }
    }

    /// Fires once this transaction can never be mined, because its first input was taken by
    /// something else.
    pub fn cannot_confirm(&self) -> Matcher {
        Matcher::spent_by_other_than(self.outpoint, vec![self.txid])
    }
}

impl Matcher {
    /// Fires when `outpoint` is spent by anything.
    pub fn spent(outpoint: OutPoint) -> Self {
        Self::UtxoSpent {
            outpoint,
            spender: SpenderFilter::Any,
        }
    }

    /// Fires when `outpoint` is spent by any transaction that is not in `expected`. Used where an
    /// outpoint has more than one expected spender, so no single [`WatchedTx`] owns it.
    pub fn spent_by_other_than(outpoint: OutPoint, expected: Vec<Txid>) -> Self {
        Self::UtxoSpent {
            outpoint,
            spender: SpenderFilter::unexpected(expected),
        }
    }

    fn outpoint(&self) -> Option<OutPoint> {
        match self {
            Self::UtxoSpent { outpoint, .. } => Some(*outpoint),
            Self::BlockHeight(_) => None,
        }
    }

    /// Where this matcher fires in `view`, if it does.
    fn match_point(&self, view: &ChainView) -> Option<MatchPoint> {
        match self {
            Self::UtxoSpent { outpoint, spender } => {
                let spend = view.spend(outpoint)?;
                spender.accepts(spend.txid()).then_some(MatchPoint {
                    height: spend.height(),
                    rank: MatchRank::Spend,
                })
            }
            Self::BlockHeight(height) if *height <= view.finalized_height() => Some(MatchPoint {
                height: *height,
                rank: MatchRank::Height,
            }),
            _ => None,
        }
    }
}

/// Where a matcher fired. Events are applied in this order.
///
/// Height first, so the chain order across blocks is kept. Inside one height every spend is
/// served before any `BlockHeight` matcher, so a deadline is judged against the finished block
/// rather than against a state that is one event out of date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatchPoint {
    height: u32,
    rank: MatchRank,
}

impl MatchPoint {
    pub fn height(&self) -> u32 {
        self.height
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchRank {
    Spend,
    Height,
}

/// The matchers a state machine watches, and the event each one produces.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct MatcherMap<E> {
    entries: Vec<(Matcher, E)>,
}

impl<E> MatcherMap<E> {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// A map with no entries can never match, so its machine is done watching the chain.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&Matcher, &E) -> bool,
    {
        self.entries
            .retain(|(matcher, event)| predicate(matcher, event));
    }

    /// Outpoints this map asks the scan about. Height matchers contribute none.
    pub(crate) fn watched_outpoints(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.entries
            .iter()
            .filter_map(|(matcher, _)| matcher.outpoint())
    }

    /// The earliest matcher that fired in `view`.
    pub(crate) fn earliest_match(&self, view: &ChainView) -> Option<(MatchPoint, Matcher)> {
        self.entries
            .iter()
            .filter_map(|(matcher, _)| matcher.match_point(view).map(|point| (point, matcher)))
            .min()
            .map(|(point, matcher)| (point, matcher.clone()))
    }

    pub(crate) fn events_for(&self, matcher: &Matcher) -> Vec<E>
    where
        E: Clone,
    {
        self.entries
            .iter()
            .filter(|(existing, _)| existing == matcher)
            .map(|(_, event)| event.clone())
            .collect()
    }

    /// Events of the earliest matcher that fired in `view`.
    pub(crate) fn match_chain(&self, view: &ChainView) -> Vec<E>
    where
        E: Clone,
    {
        let Some((_, matcher)) = self.earliest_match(view) else {
            return Vec::new();
        };
        self.events_for(&matcher)
    }
}

impl<E: Eq> MatcherMap<E> {
    pub(crate) fn insert(&mut self, matcher: Matcher, event: E) {
        if !self
            .entries
            .iter()
            .any(|(existing_matcher, existing_event)| {
                existing_matcher == &matcher && existing_event == &event
            })
        {
            self.entries.push((matcher, event));
        }
    }

    /// Removes every matcher registered for `event`.
    pub(crate) fn remove_events(&mut self, event: &E) {
        self.entries
            .retain(|(_, existing_event)| existing_event != event);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{
        block, Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };

    #[derive(
        Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
    )]
    enum TestEvent {
        A,
        B,
        Deadline,
        Spend,
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint::new(txid(byte), 0)
    }

    pub(crate) fn spend_tx(previous_output: OutPoint, value: u64) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    pub(crate) fn block_at(height: u32, txdata: Vec<Transaction>) -> (u32, Block) {
        (
            height,
            Block {
                header: block::Header {
                    version: block::Version::ONE,
                    prev_blockhash: bitcoin::BlockHash::all_zeros(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 0,
                    bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                    nonce: 0,
                },
                txdata,
            },
        )
    }

    fn view(blocks: &[(u32, Block)], finalized_height: u32) -> ChainView {
        ChainView::from_blocks(blocks, finalized_height)
    }

    #[test]
    fn remove_events_removes_all_registrations() {
        let mut matchers = MatcherMap::new();
        matchers.insert(Matcher::spent(outpoint(1)), TestEvent::A);
        matchers.insert(Matcher::spent(outpoint(2)), TestEvent::A);
        matchers.insert(Matcher::spent(outpoint(3)), TestEvent::B);

        matchers.remove_events(&TestEvent::A);

        assert_eq!(
            matchers.entries,
            vec![(Matcher::spent(outpoint(3)), TestEvent::B)]
        );
    }

    #[test]
    fn matcher_map_serializes_like_legacy_entries() {
        let matcher = Matcher::spent(outpoint(1));
        let entries = vec![
            (matcher.clone(), TestEvent::A),
            (matcher.clone(), TestEvent::B),
        ];
        let legacy_json = serde_json::to_string(&entries).unwrap();

        let matchers: MatcherMap<TestEvent> = serde_json::from_str(&legacy_json).unwrap();
        let serialized = serde_json::to_value(&matchers).unwrap();
        assert_eq!(serialized.as_array().unwrap().len(), 2);
        assert_eq!(serialized, serde_json::json!(entries));

        let mut deduped = MatcherMap::new();
        deduped.insert(matcher.clone(), TestEvent::A);
        deduped.insert(matcher.clone(), TestEvent::A);
        deduped.insert(matcher, TestEvent::B);

        assert_eq!(
            serde_json::from_value::<MatcherMap<TestEvent>>(serialized).unwrap(),
            deduped
        );
    }

    #[test]
    fn unexpected_is_sorted_and_deduped() {
        let matcher = Matcher::spent_by_other_than(outpoint(1), vec![txid(3), txid(1), txid(3)]);
        assert_eq!(
            matcher,
            Matcher::UtxoSpent {
                outpoint: outpoint(1),
                spender: SpenderFilter::Unexpected(vec![txid(1), txid(3)]),
            }
        );
    }

    #[test]
    fn unexpected_fires_for_each_expected_or_unknown_spender() {
        let watched = outpoint(1);
        let expected_a = spend_tx(watched, 9);
        let expected_b = spend_tx(watched, 8);
        let unknown = spend_tx(watched, 2);
        let mut matchers = MatcherMap::new();
        matchers.insert(
            Matcher::spent_by_other_than(
                watched,
                vec![expected_a.compute_txid(), expected_b.compute_txid()],
            ),
            TestEvent::A,
        );

        assert!(matchers
            .match_chain(&view(&[block_at(5, vec![expected_a.clone()])], 5))
            .is_empty());
        assert!(matchers
            .match_chain(&view(&[block_at(5, vec![expected_b.clone()])], 5))
            .is_empty());
        assert_eq!(
            matchers.match_chain(&view(&[block_at(5, vec![unknown])], 5)),
            vec![TestEvent::A]
        );
    }

    #[test]
    fn unexpected_fires_when_an_expected_tx_confirms_elsewhere() {
        let watched = outpoint(1);
        let other = outpoint(2);
        let expected_spender = spend_tx(other, 9);
        let unexpected_spender = spend_tx(watched, 2);

        let mut matchers = MatcherMap::new();
        matchers.insert(
            Matcher::spent_by_other_than(watched, vec![expected_spender.compute_txid()]),
            TestEvent::A,
        );

        assert_eq!(
            matchers.match_chain(&view(
                &[block_at(5, vec![expected_spender, unexpected_spender])],
                5
            )),
            vec![TestEvent::A],
            "the spender of this outpoint is unknown even if an expected tx sits in the same block"
        );
    }

    #[test]
    fn lower_height_is_applied_first() {
        let mut matchers = MatcherMap::new();
        matchers.insert(Matcher::spent(outpoint(2)), TestEvent::B);
        matchers.insert(Matcher::spent(outpoint(1)), TestEvent::A);

        let view = view(
            &[
                block_at(3, vec![spend_tx(outpoint(2), 2)]),
                block_at(1, vec![spend_tx(outpoint(1), 1)]),
            ],
            3,
        );
        assert_eq!(matchers.match_chain(&view), vec![TestEvent::A]);
    }

    #[test]
    fn spend_at_a_height_is_served_before_the_deadline() {
        let mut matchers = MatcherMap::new();
        matchers.insert(Matcher::BlockHeight(5), TestEvent::Deadline);
        matchers.insert(Matcher::spent(outpoint(1)), TestEvent::Spend);

        let view = view(&[block_at(5, vec![spend_tx(outpoint(1), 1)])], 5);
        assert_eq!(matchers.match_chain(&view), vec![TestEvent::Spend]);
    }
}
