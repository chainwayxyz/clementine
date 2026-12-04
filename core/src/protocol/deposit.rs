//! This module defines the data structures related to Citrea deposits in the Clementine bridge.
//!
//! It includes structures for representing deposit data, actors involved (signers, operators),
//! and security council configurations. The module also provides functionality for managing different types
//! of deposits (base and replacement) and deriving the necessary scripts these deposits must have.

use crate::config::protocol::ProtocolParamset;
use crate::config::SecurityCouncil;
use crate::protocol::ids::{KickoffId, TransactionType};
use crate::protocol::tx::emergency_stop::EmergencyStopInput;
use crate::protocol::tx::move_to_vault::MoveToVaultInput;
use crate::protocol::{
    build_batch, build_tx, BatchName, DepositBuildContext, OperatorBuildData, TxCacheExt,
};
use crate::utils::ScriptBufExt;
use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::script::PushBytesBuf;
use bitcoin::{Address, Amount, OutPoint, ScriptBuf, TapSighash, Txid, XOnlyPublicKey};
use clementine_errors::BridgeError;
use clementine_primitives::EVMAddress;
use eyre::Context;
use tx_builder::input::SpendableTxIn;
use tx_builder::output::create_taproot_address;
use tx_builder::output::UnspentTxOut;
use tx_builder::script::ScriptLeaf;
use tx_builder::scripts::{InscriptionScript, Multisig, TimelockScript};

/// Data structure to represent a single kickoff path for an operator.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, Ord, PartialOrd,
)]
pub struct KickoffData {
    pub operator_xonly_pk: XOnlyPublicKey,
    pub kickoff_id: KickoffId,
}

impl KickoffData {
    pub fn new(operator_xonly_pk: XOnlyPublicKey, kickoff_id: KickoffId) -> Self {
        Self {
            operator_xonly_pk,
            kickoff_id,
        }
    }
}

impl std::fmt::Display for KickoffData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Kickoff(operator_xonly_pk: {}, kickoff_id: {})",
            self.operator_xonly_pk, self.kickoff_id
        )
    }
}

/// Data structure to represent a deposit.
/// - deposit includes the actual information about the deposit.
/// - signers includes the public keys of signers that will participate in the deposit.
/// - security_council includes the public keys of the security council that can unlock the deposit to create a replacement deposit in case a bug is found in the bridge.
#[derive(Debug, Clone, serde::Serialize, Eq)]
pub struct DepositData {
    pub bridge_version: u16,
    pub deposit: DepositInfo,
    signers: Vec<XOnlyPublicKey>,
    pub security_council: SecurityCouncil,
}

impl PartialEq for DepositData {
    fn eq(&self, other: &Self) -> bool {
        // for security council, order of keys matter as it will change the m of n multisig script,
        // thus change the scriptpubkey of move to vault tx
        self.security_council == other.security_council
            && self.bridge_version == other.bridge_version
            && self.deposit.deposit_outpoint == other.deposit.deposit_outpoint
            && self.signers == other.signers
            && self.deposit.deposit_type == other.deposit.deposit_type
    }
}

impl<'de> serde::Deserialize<'de> for DepositData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct RawDepositData {
            bridge_version: u16,
            deposit: DepositInfo,
            signers: Vec<XOnlyPublicKey>,
            security_council: SecurityCouncil,
        }

        let raw = RawDepositData::deserialize(deserializer)?;
        Self::new(
            raw.bridge_version,
            raw.deposit,
            raw.signers,
            raw.security_council,
        )
        .map_err(serde::de::Error::custom)
    }
}

/// The sighashes a signer signs to finalize a deposit, as produced by
/// [`DepositData::finalization_sighashes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositFinalizationSighashes {
    pub move_to_vault: TapSighash,
    pub emergency_stop: TapSighash,
}

/// Data structure to represent the deposit outpoint and type.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DepositInfo {
    pub deposit_outpoint: OutPoint,
    pub deposit_type: DepositType,
}

/// Type to represent the type of deposit, and related specific data for each type..
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum DepositType {
    BaseDeposit(BaseDepositData),
    ReplacementDeposit(ReplacementDepositData),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DepositTreeLeaf {
    DepositScript,
    UserTakeBack,
    SecurityCouncilMultisig,
}

#[derive(Debug, Clone)]
pub struct DepositSpendTree {
    named_leaves: Vec<(DepositTreeLeaf, ScriptLeaf)>,
}

impl DepositSpendTree {
    pub fn from_move_to_vault_output(
        mut signer_xonly_pks: Vec<XOnlyPublicKey>,
        security_council: SecurityCouncil,
    ) -> Result<Self, BridgeError> {
        canonicalize_signers(&mut signer_xonly_pks)?;
        let threshold = signer_xonly_pks.len() as u32;
        let deposit_script: ScriptLeaf = Multisig::new(signer_xonly_pks, threshold)?.into();
        let security_council_script: ScriptLeaf = Multisig::new(
            security_council.pks().to_vec(),
            security_council.threshold(),
        )?
        .into();
        Ok(Self {
            named_leaves: vec![
                (DepositTreeLeaf::DepositScript, deposit_script),
                (
                    DepositTreeLeaf::SecurityCouncilMultisig,
                    security_council_script,
                ),
            ],
        })
    }

    pub fn from_base_deposit(
        mut signer_xonly_pks: Vec<XOnlyPublicKey>,
        recovery_taproot_address: &Address<NetworkUnchecked>,
        user_evm_address: EVMAddress,
        user_takes_after: u16,
    ) -> Result<Self, BridgeError> {
        canonicalize_signers(&mut signer_xonly_pks)?;
        let deposit_script: ScriptLeaf = InscriptionScript::new(
            signer_xonly_pks,
            vec![
                PushBytesBuf::from(b"citrea"),
                PushBytesBuf::from(user_evm_address.0),
            ],
        )
        .into();
        let recovery_script_pubkey = recovery_taproot_address
            .clone()
            .assume_checked()
            .script_pubkey();
        let recovery_extracted_xonly_pk = recovery_script_pubkey
            .try_get_taproot_pk()
            .wrap_err("Recovery taproot address is not a valid taproot address")?;
        let user_take_back: ScriptLeaf =
            TimelockScript::new(Some(recovery_extracted_xonly_pk), user_takes_after).into();

        Ok(Self {
            named_leaves: vec![
                (DepositTreeLeaf::DepositScript, deposit_script),
                (DepositTreeLeaf::UserTakeBack, user_take_back),
            ],
        })
    }

    pub fn from_replacement_deposit(
        mut signer_xonly_pks: Vec<XOnlyPublicKey>,
        old_move_txid: Txid,
        security_council: SecurityCouncil,
    ) -> Result<Self, BridgeError> {
        canonicalize_signers(&mut signer_xonly_pks)?;
        let deposit_script: ScriptLeaf = InscriptionScript::new(
            signer_xonly_pks,
            vec![
                PushBytesBuf::from(b"citreaReplace"),
                PushBytesBuf::from(old_move_txid.to_byte_array()),
            ],
        )
        .into();
        let security_council_script: ScriptLeaf = Multisig::new(
            security_council.pks().to_vec(),
            security_council.threshold(),
        )?
        .into();
        Ok(Self {
            named_leaves: vec![
                (DepositTreeLeaf::DepositScript, deposit_script),
                (
                    DepositTreeLeaf::SecurityCouncilMultisig,
                    security_council_script,
                ),
            ],
        })
    }

    fn script_bufs(&self) -> Vec<ScriptBuf> {
        self.named_leaves
            .iter()
            .map(|(_, script)| script.to_script_buf())
            .collect()
    }

    pub fn taproot_address(
        &self,
        network: bitcoin::Network,
    ) -> Result<(Address, bitcoin::taproot::TaprootSpendInfo), BridgeError> {
        Ok(create_taproot_address(&self.script_bufs(), None, network))
    }

    pub fn script_pubkey(&self, network: bitcoin::Network) -> Result<ScriptBuf, BridgeError> {
        Ok(self.taproot_address(network)?.0.script_pubkey())
    }

    pub fn unspent_txout(&self, amount: Amount) -> UnspentTxOut<DepositTreeLeaf> {
        UnspentTxOut::from_leaves(amount, None, self.named_leaves.clone())
    }

    pub fn spendable_input(
        &self,
        outpoint: OutPoint,
        amount: Amount,
    ) -> SpendableTxIn<DepositTreeLeaf> {
        SpendableTxIn::from_output(outpoint, &self.unspent_txout(amount))
    }

    pub fn leaf_script(&self, leaf: DepositTreeLeaf) -> Option<&ScriptLeaf> {
        self.named_leaves
            .iter()
            .find_map(|(candidate, script)| (*candidate == leaf).then_some(script))
    }
}

impl DepositData {
    /// Creates deposit data with signers canonicalized to Bridge script order.
    pub fn new(
        bridge_version: u16,
        deposit: DepositInfo,
        mut signers: Vec<XOnlyPublicKey>,
        security_council: SecurityCouncil,
    ) -> Result<Self, BridgeError> {
        canonicalize_signers(&mut signers)?;
        Ok(Self {
            bridge_version,
            deposit,
            signers,
            security_council,
        })
    }

    /// Returns the outpoint of the deposit.
    pub fn get_deposit_outpoint(&self) -> OutPoint {
        self.deposit.deposit_outpoint
    }

    /// Rebuilds this deposit's unsigned MoveToVault transaction and returns its txid.
    pub fn calc_move_txid(&self, paramset: &'static ProtocolParamset) -> Result<Txid, BridgeError> {
        let mut ctx = DepositBuildContext::new(paramset, self.clone());
        Ok(build_tx(&mut ctx, TransactionType::MoveToVault)?
            .transaction()
            .compute_txid())
    }

    /// Rebuilds this deposit's MoveToVault and EmergencyStop transactions and returns the sighash
    /// a signer signs for each.
    ///
    /// Determined entirely by `paramset` and this deposit's data, so each actor derives the pair
    /// from its own validated input instead of trusting a value supplied by a peer. In particular
    /// the pair does not depend on the active operator set, which is why persisted finalization
    /// signatures stay valid across operator-set changes.
    pub fn finalization_sighashes(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<DepositFinalizationSighashes, BridgeError> {
        let mut ctx = DepositBuildContext::new(paramset, self.clone());
        let txhandlers = build_batch(
            &mut ctx,
            &BatchName::Txs(vec![
                TransactionType::MoveToVault,
                TransactionType::EmergencyStop,
            ]),
        )?;

        Ok(DepositFinalizationSighashes {
            move_to_vault: txhandlers
                .get_required(TransactionType::MoveToVault)?
                .tap_sighash_for_input(MoveToVaultInput::DepositOutpoint)?,
            emergency_stop: txhandlers
                .get_required(TransactionType::EmergencyStop)?
                .tap_sighash_for_input(EmergencyStopInput::DepositInMove)?,
        })
    }

    /// Returns the number of signers in the deposit.
    pub fn get_num_signers(&self) -> usize {
        self.signers.len()
    }
    /// Returns signer x-only public keys in the Bitcoin script order.
    pub fn get_signer_xonly_pks(&self) -> Vec<XOnlyPublicKey> {
        self.signers.clone()
    }

    pub fn spend_tree(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<DepositSpendTree, BridgeError> {
        let signer_xonly_pks = self.get_signer_xonly_pks();

        match &self.deposit.deposit_type {
            DepositType::BaseDeposit(original_deposit_data) => DepositSpendTree::from_base_deposit(
                signer_xonly_pks,
                &original_deposit_data.recovery_taproot_address,
                original_deposit_data.evm_address,
                paramset.user_takes_after,
            ),
            DepositType::ReplacementDeposit(replacement_deposit_data) => {
                DepositSpendTree::from_replacement_deposit(
                    signer_xonly_pks,
                    replacement_deposit_data.old_move_txid,
                    self.security_council.clone(),
                )
            }
        }
    }
}

/// Sorts signers as required by Bridge and rejects duplicate keys.
pub(crate) fn canonicalize_signers(signers: &mut [XOnlyPublicKey]) -> Result<(), BridgeError> {
    if signers.is_empty() {
        return Err(eyre::eyre!("deposit signer set cannot be empty").into());
    }
    signers.sort_unstable();
    if let Some(pair) = signers.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(eyre::eyre!("duplicate deposit signer x-only key: {}", pair[0]).into());
    }
    Ok(())
}

/// Data structure to represent the data for a base deposit. These kinds of deposits are created by users.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct BaseDepositData {
    /// User's EVM address.
    pub evm_address: EVMAddress,
    /// User's recovery taproot address.
    pub recovery_taproot_address: bitcoin::Address<NetworkUnchecked>,
}

/// Data structure to represent the data for a replacement deposit. These kinds of deposits are created by the bridge, using
/// security council to unlock the previous deposit and move the funds to create a new deposit. Signers will sign the new deposit again.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplacementDepositData {
    /// old move_to_vault txid that was replaced
    pub old_move_txid: Txid,
}

/// Operator identity as known from a garbled setup or from the operator itself.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct OperatorData {
    pub xonly_pk: XOnlyPublicKey,
    pub collateral_funding_outpoint: OutPoint,
}

impl OperatorData {
    /// Build identity for graphs that presign or verify but never pay the operator.
    pub fn presigning_build_data(&self) -> OperatorBuildData {
        OperatorBuildData::presigning(self.xonly_pk, self.collateral_funding_outpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::{canonicalize_signers, DepositSpendTree, DepositTreeLeaf};
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::config::SecurityCouncil;
    use bitcoin::address::NetworkUnchecked;
    use bitcoin::hashes::Hash as _;
    use bitcoin::key::rand;
    use bitcoin::secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
    use bitcoin::{Address, Amount, Network, OutPoint, Txid};
    use clementine_primitives::EVMAddress;

    fn random_xonly() -> XOnlyPublicKey {
        let secret_key = SecretKey::new(&mut rand::thread_rng());
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &clementine_primitives::SECP,
            &secret_key,
        ))
        .0
    }

    fn dummy_recovery_address() -> Address<NetworkUnchecked> {
        Address::p2tr(
            &clementine_primitives::SECP,
            random_xonly(),
            None,
            Network::Regtest,
        )
        .as_unchecked()
        .clone()
    }

    #[test]
    fn signer_order_is_canonicalized_for_bridge_contract() {
        let mut signers = (0..3).map(|_| random_xonly()).collect::<Vec<_>>();
        signers.sort_unstable();
        signers.swap(0, 1);

        canonicalize_signers(&mut signers).unwrap();
        assert!(signers.windows(2).all(|pair| pair[0] < pair[1]));

        let mut duplicates = [signers[0], signers[0]];
        assert!(canonicalize_signers(&mut duplicates).is_err());
        assert!(canonicalize_signers(&mut []).is_err());

        let reversed: Vec<_> = signers.iter().copied().rev().collect();
        let recovery = dummy_recovery_address();
        assert_eq!(
            DepositSpendTree::from_base_deposit(
                signers.clone(),
                &recovery,
                EVMAddress([7; 20]),
                REGTEST_PARAMSET.user_takes_after,
            )
            .unwrap()
            .script_pubkey(Network::Regtest)
            .unwrap(),
            DepositSpendTree::from_base_deposit(
                reversed.clone(),
                &recovery,
                EVMAddress([7; 20]),
                REGTEST_PARAMSET.user_takes_after,
            )
            .unwrap()
            .script_pubkey(Network::Regtest)
            .unwrap(),
        );
        let council = SecurityCouncil::new(vec![random_xonly()], 1).unwrap();
        assert_eq!(
            DepositSpendTree::from_replacement_deposit(
                signers,
                Txid::from_byte_array([3; 32]),
                council.clone(),
            )
            .unwrap()
            .script_pubkey(Network::Regtest)
            .unwrap(),
            DepositSpendTree::from_replacement_deposit(
                reversed,
                Txid::from_byte_array([3; 32]),
                council,
            )
            .unwrap()
            .script_pubkey(Network::Regtest)
            .unwrap(),
        );
    }

    #[test]
    fn spend_tree_exposes_expected_leaves() {
        for (tree, expected) in [
            (
                DepositSpendTree::from_base_deposit(
                    vec![random_xonly()],
                    &dummy_recovery_address(),
                    EVMAddress([7; 20]),
                    REGTEST_PARAMSET.user_takes_after,
                )
                .expect("base tree"),
                vec![
                    DepositTreeLeaf::DepositScript,
                    DepositTreeLeaf::UserTakeBack,
                ],
            ),
            (
                DepositSpendTree::from_replacement_deposit(
                    vec![random_xonly()],
                    Txid::from_byte_array([3; 32]),
                    SecurityCouncil::new(vec![random_xonly()], 1).expect("valid security council"),
                )
                .expect("replacement tree"),
                vec![
                    DepositTreeLeaf::DepositScript,
                    DepositTreeLeaf::SecurityCouncilMultisig,
                ],
            ),
        ] {
            let (_, spend_info) = tree.taproot_address(Network::Regtest).expect("address");
            let output = tree.unspent_txout(Amount::from_sat(1000));
            let spendable = tree.spendable_input(OutPoint::default(), Amount::from_sat(1000));
            assert!(spend_info.merkle_root().is_some());
            assert_eq!(
                tree.script_pubkey(Network::Regtest).expect("script"),
                output.txout().script_pubkey
            );
            assert_eq!(
                output
                    .named_leaves()
                    .iter()
                    .map(|(leaf, _)| *leaf)
                    .collect::<Vec<_>>(),
                expected
            );
            for leaf in expected {
                assert!(tree.leaf_script(leaf).is_some());
                assert!(spendable.get_named_leaf_script(leaf).is_some());
            }
        }
    }
}
