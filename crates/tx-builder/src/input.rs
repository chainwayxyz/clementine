use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, TxOut};
use std::sync::Arc;

use crate::output::{TaprootMeta, UnspentTxOut};
use crate::script::ScriptLeaf;
use crate::spec::SpendSpec;

/// A spendable transaction input — an outpoint plus the information needed to
/// construct its witness.
#[derive(Debug, Clone)]
pub struct SpendableTxIn<L> {
    /// The outpoint (txid + vout) of the output being spent.
    pub outpoint: OutPoint,
    /// The previous output being spent (value + script_pubkey).
    pub prevout: TxOut,
    /// Taproot witness metadata used when spending this input.
    taproot: TaprootMeta<L>,
}

impl<L: Clone> SpendableTxIn<L> {
    pub fn new_partial(previous_output: OutPoint, prevout: TxOut) -> Self {
        Self::new(previous_output, prevout, vec![], None)
    }

    pub fn from_output(previous_output: OutPoint, output: &UnspentTxOut<L>) -> Self {
        Self::new(
            previous_output,
            output.txout().clone(),
            output.named_leaves().clone(),
            output.spendinfo().clone(),
        )
    }

    pub fn new(
        previous_output: OutPoint,
        prevout: TxOut,
        named_leaves: Vec<(L, ScriptLeaf)>,
        spend_info: Option<Arc<TaprootSpendInfo>>,
    ) -> Self {
        let this = Self {
            outpoint: previous_output,
            prevout,
            taproot: TaprootMeta::new(named_leaves, spend_info),
        };
        if cfg!(debug_assertions) {
            this.check()
                .unwrap_or_else(|msg| panic!("invalid SpendableTxIn: {msg}"));
        }
        this
    }

    pub fn get_prevout(&self) -> &TxOut {
        &self.prevout
    }

    pub fn get_prevout_mut(&mut self) -> &mut TxOut {
        &mut self.prevout
    }

    pub fn get_prev_outpoint(&self) -> &OutPoint {
        &self.outpoint
    }

    pub fn get_named_leaves(&self) -> &Vec<(L, ScriptLeaf)> {
        self.taproot.named_leaves()
    }

    pub fn get_named_leaf_script(&self, leaf: impl Into<L>) -> Option<&ScriptLeaf>
    where
        L: PartialEq,
    {
        let leaf = leaf.into();
        self.taproot
            .named_leaves()
            .iter()
            .find_map(|(candidate, script)| (candidate == &leaf).then_some(script))
    }

    pub fn get_spend_info(&self) -> &Option<Arc<TaprootSpendInfo>> {
        self.taproot.spendinfo()
    }

    fn check(&self) -> Result<(), String> {
        let Some(spend_info) = self.taproot.spendinfo().as_ref() else {
            if !self.taproot.named_leaves().is_empty() {
                return Err("named leaves require spend info".to_string());
            }
            return Ok(());
        };

        if ScriptBuf::new_p2tr_tweaked(spend_info.output_key()) != self.prevout.script_pubkey {
            return Err("script_pubkey does not match taproot spend info".to_string());
        }

        for (_, named_leaf) in self.taproot.named_leaves() {
            let script = named_leaf.to_script_buf();
            if spend_info
                .script_map()
                .get(&(script, bitcoin::taproot::LeafVersion::TapScript))
                .is_none()
            {
                return Err("named leaf is missing a script leaf proof".to_string());
            }
        }

        Ok(())
    }
}

pub(crate) fn debug_validate_spend_for_spendable<Leaf: Clone + std::fmt::Debug + PartialEq>(
    spend: &SpendSpec<Leaf>,
    spendable: &SpendableTxIn<Leaf>,
) -> Result<(), String> {
    match spend {
        SpendSpec::KeySpend { .. } => Ok(()),
        SpendSpec::NamedLeaf { leaf, .. } => {
            if spendable.get_named_leaf_script(leaf.clone()).is_none() {
                return Err(format!(
                    "named leaf {leaf:?} is not available on spendable input"
                ));
            }

            if spendable.get_spend_info().is_none() {
                return Err(format!(
                    "named leaf {leaf:?} requires taproot spend info on spendable input"
                ));
            }

            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedInput<Input, Leaf> {
    id: Input,
    spendable: SpendableTxIn<Leaf>,
    sequence: Sequence,
    spend: SpendSpec<Leaf>,
}

impl<Input, Leaf: Clone> ResolvedInput<Input, Leaf> {
    pub fn new(
        id: Input,
        spendable: SpendableTxIn<Leaf>,
        sequence: Sequence,
        spend: SpendSpec<Leaf>,
    ) -> Self {
        Self {
            id,
            spendable,
            sequence,
            spend,
        }
    }

    pub fn id(&self) -> &Input {
        &self.id
    }

    pub fn spendable(&self) -> &SpendableTxIn<Leaf> {
        &self.spendable
    }

    pub fn sighash_type(&self) -> bitcoin::TapSighashType {
        self.spend.sighash_type()
    }

    pub fn spend(&self) -> &SpendSpec<Leaf> {
        &self.spend
    }

    pub fn to_txin(&self) -> TxIn {
        TxIn {
            previous_output: *self.spendable.get_prev_outpoint(),
            sequence: self.sequence,
            script_sig: bitcoin::ScriptBuf::default(),
            witness: bitcoin::Witness::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::TaprootMeta;
    use crate::scripts::CheckSig;
    use bitcoin::amount::Amount;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
    use bitcoin::Txid;

    fn xonly(seed: u8) -> XOnlyPublicKey {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).expect("valid secret key bytes");
        let keypair = Keypair::from_secret_key(&secp, &sk);
        XOnlyPublicKey::from_keypair(&keypair).0
    }

    #[test]
    fn spendable_check_rejects_named_leaf_outside_script_tree() {
        let output = UnspentTxOut::<u8>::from_leaves(
            Amount::from_sat(10_000),
            None,
            vec![(0, CheckSig::new(xonly(1)).into())],
        );
        let spendable = SpendableTxIn {
            outpoint: OutPoint::new(Txid::from_slice(&[1; 32]).expect("valid txid"), 0),
            prevout: output.txout().clone(),
            taproot: TaprootMeta::new(
                vec![(0, CheckSig::new(xonly(2)).into())],
                output.spendinfo().clone(),
            ),
        };

        let err = spendable
            .check()
            .expect_err("named leaf outside the script tree should fail");
        assert!(err.contains("named leaf is missing a script leaf proof"));
    }

    #[test]
    fn spendable_check_rejects_taproot_metadata_without_spend_info() {
        let spendable = SpendableTxIn {
            outpoint: OutPoint::new(Txid::from_slice(&[2; 32]).expect("valid txid"), 0),
            prevout: TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            },
            taproot: TaprootMeta::new(vec![(0, CheckSig::new(xonly(3)).into())], None),
        };

        let err = spendable
            .check()
            .expect_err("taproot metadata without spend info should fail");
        assert!(err.contains("require spend info"));
    }
}
