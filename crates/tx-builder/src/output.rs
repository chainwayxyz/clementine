use bitcoin::amount::Amount;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::taproot::{LeafVersion, NodeInfo, TaprootSpendInfo};
use bitcoin::{Address, Network, ScriptBuf, TxOut};
use clementine_primitives::{SECP, UNSPENDABLE_XONLY_PUBKEY};
use std::sync::Arc;

use crate::script::ScriptLeaf;

/// Taproot spend data of an output: its named script leaves and spend info.
#[derive(Debug, Clone)]
pub struct TaprootMeta<L> {
    named_leaves: Vec<(L, ScriptLeaf)>,
    spend_info: Option<Arc<TaprootSpendInfo>>,
}

impl<L> TaprootMeta<L> {
    pub fn new(
        named_leaves: Vec<(L, ScriptLeaf)>,
        spend_info: Option<Arc<TaprootSpendInfo>>,
    ) -> Self {
        Self {
            named_leaves,
            spend_info,
        }
    }

    pub fn named_leaves(&self) -> &Vec<(L, ScriptLeaf)> {
        &self.named_leaves
    }

    pub fn spendinfo(&self) -> &Option<Arc<TaprootSpendInfo>> {
        &self.spend_info
    }
}

/// A transaction output descriptor with optional taproot spend info.
///
/// Created via [`from_leaves`](UnspentTxOut::from_leaves) for taproot outputs, or
/// [`from_partial`](UnspentTxOut::from_partial) for non-taproot outputs (anchors, OP_RETURN).
#[derive(Debug, Clone)]
pub struct UnspentTxOut<L> {
    /// The Bitcoin `TxOut` (value + script_pubkey).
    pub txout: TxOut,
    /// Taproot witness metadata used when the output is spent later.
    taproot: TaprootMeta<L>,
}

/// A fully resolved transaction output stored inside [`TxHandler`].
#[derive(Debug, Clone)]
pub struct ResolvedOutput<O, L> {
    id: O,
    unspent: UnspentTxOut<L>,
}

impl<O, L> ResolvedOutput<O, L> {
    pub fn new(id: O, unspent: UnspentTxOut<L>) -> Self {
        Self { id, unspent }
    }

    pub fn id(&self) -> &O {
        &self.id
    }

    pub fn unspent(&self) -> &UnspentTxOut<L> {
        &self.unspent
    }
}

impl<L: Clone> UnspentTxOut<L> {
    pub fn new(
        txout: TxOut,
        named_leaves: Vec<(L, ScriptLeaf)>,
        spend_info: Option<Arc<TaprootSpendInfo>>,
    ) -> Self {
        Self {
            txout,
            taproot: TaprootMeta::new(named_leaves, spend_info),
        }
    }

    pub fn key_path(amount: Amount, internal_key: Option<XOnlyPublicKey>) -> Self {
        Self::from_leaves(amount, internal_key, Vec::new())
    }

    /// Builds a key-path-only output from a script-free `spend_info` shared between outputs.
    pub fn from_key_spend_info(amount: Amount, spend_info: Arc<TaprootSpendInfo>) -> Self {
        Self::new(
            TxOut {
                value: amount,
                script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
            },
            Vec::new(),
            Some(spend_info),
        )
    }

    /// Builds a taproot output whose script tree holds `leaves` in order.
    ///
    /// `internal_key` defaults to the BIP-341 unspendable key, so `None` disables the key path.
    pub fn from_leaves(
        amount: Amount,
        internal_key: Option<XOnlyPublicKey>,
        leaves: Vec<(L, ScriptLeaf)>,
    ) -> Self {
        let spend_info = taproot_spend_info(
            internal_key,
            leaves.iter().map(|(_, script)| script.to_script_buf()),
        );
        Self::new(
            TxOut {
                value: amount,
                script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
            },
            leaves,
            Some(Arc::new(spend_info)),
        )
    }

    /// Wrap a pre-built `TxOut` (e.g. an anchor or OP_RETURN output).
    ///
    /// No taproot spend info is stored.
    pub fn from_partial(txout: TxOut) -> Self {
        Self::new(txout, Vec::new(), None)
    }

    pub fn txout(&self) -> &TxOut {
        &self.txout
    }

    pub fn txout_mut(&mut self) -> &mut TxOut {
        &mut self.txout
    }

    pub fn named_leaves(&self) -> &Vec<(L, ScriptLeaf)> {
        self.taproot.named_leaves()
    }

    pub fn spendinfo(&self) -> &Option<Arc<TaprootSpendInfo>> {
        self.taproot.spendinfo()
    }
}

/// Creates a taproot address with the given scripts and internal key.
pub fn create_taproot_address(
    scripts: &[ScriptBuf],
    internal_key: Option<XOnlyPublicKey>,
    network: Network,
) -> (Address, TaprootSpendInfo) {
    let spend_info = taproot_spend_info(internal_key, scripts.iter().cloned());
    (
        Address::p2tr_tweaked(spend_info.output_key(), network),
        spend_info,
    )
}

/// Builds the taproot spend info for `scripts` as leaves of the smallest complete tree, leaves
/// in order, with the deepest leaves first. No scripts gives a key-path-only output.
fn taproot_spend_info(
    internal_key: Option<XOnlyPublicKey>,
    scripts: impl IntoIterator<Item = ScriptBuf>,
) -> TaprootSpendInfo {
    let internal_key = internal_key.unwrap_or(*UNSPENDABLE_XONLY_PUBKEY);
    let mut nodes = scripts
        .into_iter()
        .map(|script| NodeInfo::new_leaf_with_ver(script, LeafVersion::TapScript))
        .collect::<Vec<_>>();
    while nodes.len() > 1 {
        let deepest_layer_depth = (nodes.len() - 1).ilog2() + 1;
        let num_empty_nodes_in_final_depth = 2_usize.pow(deepest_layer_depth) - nodes.len();
        let num_nodes_in_final_depth = nodes.len() - num_empty_nodes_in_final_depth;

        let (pairs, _) = nodes[..num_nodes_in_final_depth].as_chunks::<2>();
        let mut parents = pairs
            .iter()
            .map(|[left, right]| {
                NodeInfo::combine(left.clone(), right.clone()).expect("valid taproot tree")
            })
            .collect::<Vec<_>>();
        parents.extend_from_slice(&nodes[num_nodes_in_final_depth..]);
        nodes = parents;
    }
    match nodes.pop() {
        Some(root) => TaprootSpendInfo::from_node_info(&SECP, internal_key, root),
        None => TaprootSpendInfo::new_key_spend(&SECP, internal_key, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{create_taproot_address, UnspentTxOut};
    use crate::script::SpendableScript;
    use crate::scripts::CheckSig;
    use bitcoin::amount::Amount;
    use bitcoin::key::TapTweak;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::taproot::LeafVersion;
    use bitcoin::{AddressType, Network, ScriptBuf};
    use clementine_primitives::{SECP, UNSPENDABLE_XONLY_PUBKEY};

    fn checksig(seed: u8) -> CheckSig {
        let sk = SecretKey::from_slice(&[seed; 32]).expect("valid secret key");
        CheckSig::new(sk.x_only_public_key(&SECP).0)
    }

    #[test]
    fn key_path_output_builds_spendinfo() {
        let output = UnspentTxOut::<u8>::key_path(Amount::from_sat(10_000), None);

        assert!(output.named_leaves().is_empty());
        assert!(output.spendinfo().is_some());
    }

    #[test]
    fn from_leaves_keeps_named_leaves_and_their_proofs() {
        let output = UnspentTxOut::from_leaves(
            Amount::from_sat(50_000),
            None,
            vec![("a", checksig(1).into()), ("b", checksig(2).into())],
        );

        assert_eq!(output.named_leaves().len(), 2);
        let spend_info = output.spendinfo().as_ref().expect("spend info present");
        for seed in [1, 2] {
            assert!(spend_info
                .script_map()
                .contains_key(&(checksig(seed).to_script_buf(), LeafVersion::TapScript)));
        }
    }

    #[test]
    fn taproot_address_commits_to_internal_key_and_scripts() {
        let internal_key = SecretKey::from_slice(&[7; 32])
            .expect("valid secret key")
            .x_only_public_key(&SECP)
            .0;
        for (scripts, key) in [
            (vec![], None),
            (vec![], Some(internal_key)),
            (vec![ScriptBuf::new()], Some(internal_key)),
            (vec![ScriptBuf::new(), ScriptBuf::new()], Some(internal_key)),
        ] {
            let (address, spend_info) = create_taproot_address(&scripts, key, Network::Regtest);
            let expected_key = key.unwrap_or(*UNSPENDABLE_XONLY_PUBKEY);
            assert_eq!(address.address_type(), Some(AddressType::P2tr));
            assert!(address.is_related_to_xonly_pubkey(
                &expected_key
                    .tap_tweak(&SECP, spend_info.merkle_root())
                    .0
                    .to_x_only_public_key()
            ));
            assert_eq!(spend_info.internal_key(), expected_key);
            assert_eq!(spend_info.merkle_root().is_some(), !scripts.is_empty());
        }
    }

    #[test]
    fn taproot_tree_holds_every_script() {
        for count in [0, 1, 10, 50, 100, 1000] {
            let scripts = (0..count)
                .map(|k| ScriptBuf::builder().push_int(k).into_script())
                .collect::<Vec<_>>();
            let (_, spend_info) = create_taproot_address(&scripts, None, Network::Regtest);
            assert_eq!(spend_info.script_map().len(), count as usize);
        }
    }
}
