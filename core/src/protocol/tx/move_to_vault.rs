//! Move-to-vault transaction.
//!
//! This transaction moves the deposited funds into the bridge-controlled vault
//! output and creates the initial anchor output.

use crate::constants::V3;
use crate::protocol::deposit::{DepositSpendTree, DepositTreeLeaf};
use crate::protocol::ids::{Input, Leaf, Output, TransactionType};
use crate::protocol::spec::{ExternalInput, InputSpec, TxSpec};
use crate::protocol::{
    anchor_output, BuildContextView, SpendableTxIn, TxCache, UnspentTxOut, DEFAULT_SEQUENCE,
};
use bitcoin::{Amount, TapSighashType};
use clementine_errors::{BridgeError, TxError};
use eyre::eyre;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MoveToVaultInput {
    DepositOutpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MoveToVaultOutput {
    DepositInMove,
    Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MoveToVaultLeaf {
    SignerMultisigSpend,
    SecurityCouncilMultisig,
}

pub(crate) fn spec() -> TxSpec<MoveToVaultInput, MoveToVaultOutput> {
    TxSpec::new(
        V3,
        bitcoin::absolute::LockTime::ZERO,
        vec![MoveToVaultInput::DepositOutpoint],
        vec![MoveToVaultOutput::DepositInMove, MoveToVaultOutput::Anchor],
    )
}

/// The outpoint holding a deposit's bridge funds, which every reimbursement path spends.
pub(crate) fn vault_outpoint(move_to_vault_txid: bitcoin::Txid) -> bitcoin::OutPoint {
    let vout = spec()
        .output_index(&MoveToVaultOutput::DepositInMove)
        .expect("move-to-vault spec always has a vault output");
    bitcoin::OutPoint::new(
        move_to_vault_txid,
        u32::try_from(vout).expect("move-to-vault output index fits u32"),
    )
}

impl MoveToVaultInput {
    pub(crate) fn resolve(
        self,
        _tx_type: &TransactionType,
        _datasources: &impl BuildContextView,
    ) -> InputSpec {
        match self {
            Self::DepositOutpoint => {
                InputSpec::external(ExternalInput::DepositOutpoint, DEFAULT_SEQUENCE)
                    .leaf(DepositTreeLeaf::DepositScript, TapSighashType::Default)
            }
        }
    }
}

impl From<MoveToVaultInput> for Input {
    fn from(value: MoveToVaultInput) -> Self {
        Input::MoveToVault(value)
    }
}

impl MoveToVaultOutput {
    pub(crate) fn materialize(
        self,
        _tx_type: &TransactionType,
        datasources: &mut impl BuildContextView,
        _cache: &TxCache,
    ) -> Result<UnspentTxOut, BridgeError> {
        let paramset = datasources.params();
        let deposit_data = datasources.deposit()?;
        match self {
            Self::DepositInMove => {
                let tree = DepositSpendTree::from_move_to_vault_output(
                    deposit_data.get_signer_xonly_pks(),
                    deposit_data.security_council.clone(),
                )?;
                let output = tree.unspent_txout(paramset.bridge_amount);
                Ok(UnspentTxOut::new(
                    output.txout().clone(),
                    vec![
                        (
                            MoveToVaultLeaf::SignerMultisigSpend.into(),
                            tree.leaf_script(DepositTreeLeaf::DepositScript)
                                .cloned()
                                .ok_or_else(|| {
                                    TxError::Other(eyre!("move-to-vault tree missing deposit leaf"))
                                })?,
                        ),
                        (
                            MoveToVaultLeaf::SecurityCouncilMultisig.into(),
                            tree.leaf_script(DepositTreeLeaf::SecurityCouncilMultisig)
                                .cloned()
                                .ok_or_else(|| {
                                    TxError::Other(eyre!(
                                        "move-to-vault tree missing security council leaf"
                                    ))
                                })?,
                        ),
                    ],
                    output.spendinfo().clone(),
                ))
            }
            Self::Anchor => Ok(UnspentTxOut::from_partial(anchor_output(Amount::ZERO))),
        }
    }
}

impl From<MoveToVaultOutput> for Output {
    fn from(value: MoveToVaultOutput) -> Self {
        Output::MoveToVault(value)
    }
}

pub(crate) fn materialize_deposit_input(
    datasources: &mut impl BuildContextView,
) -> Result<SpendableTxIn, BridgeError> {
    let paramset = datasources.params();
    let deposit_data = datasources.deposit()?;
    let tree = deposit_data.spend_tree(paramset)?;
    let deposit_output = tree.unspent_txout(paramset.bridge_amount);
    let output = UnspentTxOut::new(
        deposit_output.txout().clone(),
        deposit_output
            .named_leaves()
            .iter()
            .cloned()
            .map(|(leaf, script)| (Leaf::External(leaf), script))
            .collect(),
        deposit_output.spendinfo().clone(),
    );

    Ok(SpendableTxIn::from_output(
        deposit_data.get_deposit_outpoint(),
        &output,
    ))
}
