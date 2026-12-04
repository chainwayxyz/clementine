use crate::config::protocol::ProtocolParamset;
use crate::config::SecurityCouncil;
use crate::protocol::create;
use crate::protocol::deposit::{DepositData, KickoffData};
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::assert_tx::DisproveHash;
use crate::protocol::tx::circuit_generated::{
    challenge_path_source_unspent, CircuitGeneratedInput,
};
use crate::protocol::{TxHandler, UnspentTxOut};
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::{Address, Amount, OutPoint, ScriptBuf, TapSighash, TxOut, Txid, XOnlyPublicKey};
use clementine_errors::{BridgeError, KickoffOperatorMismatch, TxError};
use clementine_primitives::{SECP, UTXO};
use rand010::rngs::ChaCha12Rng;
use rand010::seq::SliceRandom;
use rand010::SeedableRng;
use std::collections::BTreeMap;
use std::sync::Arc;

pub type TxCache = BTreeMap<TransactionType, TxHandler>;

fn insufficient_context() -> BridgeError {
    TxError::InsufficientContext.into()
}

#[derive(Debug, Clone)]
pub struct WithdrawalData {
    pub input_utxo: UTXO,
    pub output_txout: TxOut,
}

/// Additional data required to fund a regular operator payout.
#[derive(Debug, Clone)]
pub struct PayoutData {
    pub withdrawal: WithdrawalData,
    /// The operator the payout's marker output names.
    pub operator_xonly_pk: XOnlyPublicKey,
    pub liquidity_utxo: UTXO,
    pub payout_wallet_xonly_pk: XOnlyPublicKey,
    pub fee_collector_address: Address,
}

/// Operator identity one transaction graph is built against.
///
/// `reimburse_script` is derived from the operator's payout key, so no other node can compute it.
/// It is therefore optional, and [`BuildContextView::operator_reimburse_script`] fails when it is
/// missing instead of letting Reimburse pay somewhere else.
#[derive(Debug, Clone)]
pub struct OperatorBuildData {
    xonly_pk: XOnlyPublicKey,
    /// Spend info of the operator's key-path-only outputs. A graph holds tens of thousands of
    /// them, so the key tweak is computed once here instead of once per output.
    key_spend_info: Arc<TaprootSpendInfo>,
    collateral_funding_outpoint: OutPoint,
    reimburse_script: Option<ScriptBuf>,
}

impl OperatorBuildData {
    fn new(
        xonly_pk: XOnlyPublicKey,
        collateral_funding_outpoint: OutPoint,
        reimburse_script: Option<ScriptBuf>,
    ) -> Self {
        Self {
            xonly_pk,
            key_spend_info: Arc::new(TaprootSpendInfo::new_key_spend(&SECP, xonly_pk, None)),
            collateral_funding_outpoint,
            reimburse_script,
        }
    }

    /// Identity for the operator itself, the only node that pays its reimbursement outputs.
    pub fn owning(
        xonly_pk: XOnlyPublicKey,
        collateral_funding_outpoint: OutPoint,
        reimburse_script: ScriptBuf,
    ) -> Self {
        Self::new(
            xonly_pk,
            collateral_funding_outpoint,
            Some(reimburse_script),
        )
    }

    /// Identity for a node that presigns or verifies a graph without any reimbursement output.
    pub fn presigning(xonly_pk: XOnlyPublicKey, collateral_funding_outpoint: OutPoint) -> Self {
        Self::new(xonly_pk, collateral_funding_outpoint, None)
    }

    /// The same identity with the reimbursement output made unspendable.
    ///
    /// Only sound where the signatures taken from the graph do not commit to outputs.
    pub(crate) fn for_output_independent_sighashes(self) -> Self {
        Self {
            reimburse_script: Some(ScriptBuf::new_op_return([])),
            ..self
        }
    }

    pub fn xonly_pk(&self) -> XOnlyPublicKey {
        self.xonly_pk
    }

    /// A key-path-only output paying `amount` to the operator's key.
    pub(crate) fn key_path_output(&self, amount: Amount) -> UnspentTxOut {
        UnspentTxOut::from_key_spend_info(amount, Arc::clone(&self.key_spend_info))
    }

    pub fn collateral_funding_outpoint(&self) -> OutPoint {
        self.collateral_funding_outpoint
    }

    fn reimburse_script(&self) -> Result<ScriptBuf, BridgeError> {
        self.reimburse_script.clone().ok_or_else(|| {
            eyre::eyre!(
                "operator {} reimbursement script is unknown here, so its reimbursement outputs cannot be built",
                self.xonly_pk
            )
            .into()
        })
    }
}

/// The old move-to-vault output that a replacement deposit spends. The new output comes from
/// the replacement deposit's [`DepositData`].
#[derive(Debug, Clone)]
pub struct ReplacementDepositBuildData {
    pub old_signer_xonly_pks: Vec<XOnlyPublicKey>,
    pub input_outpoint: OutPoint,
    pub old_security_council: crate::config::SecurityCouncil,
}

/// Participant data for one side of a challenge path.
#[derive(Debug, Clone)]
pub struct ChallengePathParticipantData {
    pub xonly_pk: XOnlyPublicKey,
}

/// Build data for one operator x one watchtower challenge path.
#[derive(Debug, Clone)]
pub struct ChallengePathBuildData {
    /// Bridge version inscribed into the setup's source UTXO.
    ///
    /// Stored per setup so older-version setups still build their `CircuitGenerated` and
    /// `FreezeRound` transactions after a `BRIDGE_VERSION` upgrade.
    pub bridge_version: u16,
    pub participating_operator: ChallengePathParticipantData,
    pub participating_watchtower: ChallengePathParticipantData,
    pub operator_collateral_outpoint: OutPoint,
    /// External source UTXO locked to the operator+watchtower inscription script.
    pub source_utxo: UTXO,
    /// Security council recovery path for the main output.
    pub security_council: SecurityCouncil,
    /// Watchtower Winternitz public key committed by the challenge connector.
    pub watchtower_challenge_winternitz_pk: winternitz::PublicKey,
    /// The watchtower's per-setup key for the Assert adaptor pre-signatures.
    /// `None` until the watchtower sends it; PostChallenge and later need it.
    pub assert_adaptor_key: Option<XOnlyPublicKey>,
    /// HASH160 of the disprove preimage of each hidden Argo instance, one
    /// Disprove leaf each. Empty until the garbling is verified; Assert needs it.
    pub disprove_hashes: Vec<DisproveHash>,
    /// Hash of the operator's garbling commitment. It picks the BurnConnectors connectors this
    /// setup presigns a BurnChallenge for. `None` until the commitment is sent.
    pub burn_seed: Option<[u8; 32]>,
}

impl ChallengePathBuildData {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bridge_version: u16,
        participating_operator: ChallengePathParticipantData,
        participating_watchtower: ChallengePathParticipantData,
        operator_collateral_outpoint: OutPoint,
        source_utxo: UTXO,
        security_council: SecurityCouncil,
        watchtower_challenge_winternitz_pk: winternitz::PublicKey,
        assert_adaptor_key: Option<XOnlyPublicKey>,
        disprove_hashes: Vec<DisproveHash>,
        burn_seed: Option<[u8; 32]>,
    ) -> Self {
        Self {
            bridge_version,
            participating_operator,
            participating_watchtower,
            operator_collateral_outpoint,
            source_utxo,
            security_council,
            watchtower_challenge_winternitz_pk,
            assert_adaptor_key,
            disprove_hashes,
            burn_seed,
        }
    }

    /// The BurnConnectors connectors this setup presigns a BurnChallenge for in every round:
    /// `num_burn_connectors_per_setup` distinct indices the burn seed draws, in ascending order.
    ///
    /// Only the operator influences the seed, so watchtowers cannot steer their setups onto the
    /// same connectors.
    pub fn burn_connector_indices(
        &self,
        paramset: &ProtocolParamset,
    ) -> Result<Vec<usize>, BridgeError> {
        let seed = self.burn_seed.ok_or_else(|| {
            TxError::Other(eyre::eyre!("challenge path is missing the burn seed"))
        })?;
        let mut indices: Vec<usize> = (0..paramset.num_burn_connectors).collect();
        indices.shuffle(&mut ChaCha12Rng::from_seed(seed));
        indices.truncate(paramset.num_burn_connectors_per_setup);
        indices.sort_unstable();
        Ok(indices)
    }

    /// The Assert adaptor key, which PostChallenge and Assert outputs need.
    pub fn required_assert_adaptor_key(&self) -> Result<XOnlyPublicKey, BridgeError> {
        self.assert_adaptor_key.ok_or_else(|| {
            TxError::Other(eyre::eyre!(
                "challenge path is missing the watchtower Assert adaptor key"
            ))
            .into()
        })
    }

    pub fn expected_source_txout(&self) -> TxOut {
        challenge_path_source_unspent(self).txout
    }

    /// The operator identity this challenge path was set up against.
    pub fn operator_build_data(&self) -> OperatorBuildData {
        OperatorBuildData::presigning(
            self.participating_operator.xonly_pk,
            self.operator_collateral_outpoint,
        )
    }

    pub fn circuit_generated_txhandler(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<TxHandler, BridgeError> {
        let mut ctx = ChallengePathBuildContext::new(paramset, self.clone());
        create::build_tx(&mut ctx, TransactionType::CircuitGenerated)
    }

    pub fn expected_circuit_generated_txid(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<Txid, BridgeError> {
        Ok(self.circuit_generated_txhandler(paramset)?.txid())
    }

    pub fn source_sighash(
        &self,
        paramset: &'static ProtocolParamset,
    ) -> Result<TapSighash, BridgeError> {
        self.circuit_generated_txhandler(paramset)?
            .tap_sighash_for_input(CircuitGeneratedInput::Source)
    }
}

#[derive(Debug, Clone)]
pub struct DepositBuildContext {
    paramset: &'static ProtocolParamset,
    deposit_data: DepositData,
}

impl DepositBuildContext {
    pub fn new(paramset: &'static ProtocolParamset, deposit_data: DepositData) -> Self {
        Self {
            paramset,
            deposit_data,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RoundBuildContext {
    paramset: &'static ProtocolParamset,
    operator_data: OperatorBuildData,
}

impl RoundBuildContext {
    pub fn new(paramset: &'static ProtocolParamset, operator_data: OperatorBuildData) -> Self {
        Self {
            paramset,
            operator_data,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KickoffBuildContext {
    paramset: &'static ProtocolParamset,
    deposit_data: DepositData,
    kickoff_data: KickoffData,
    operator_data: OperatorBuildData,
    pub move_to_vault_txid: bitcoin::Txid,
}

#[derive(Debug, Clone)]
pub struct KickoffSharedContext {
    paramset: &'static ProtocolParamset,
    deposit_data: DepositData,
    operator_data: OperatorBuildData,
    move_to_vault_txid: bitcoin::Txid,
}

impl KickoffSharedContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paramset: &'static ProtocolParamset,
        deposit_data: DepositData,
        operator_data: OperatorBuildData,
        move_to_vault_txid: bitcoin::Txid,
    ) -> Self {
        Self {
            paramset,
            deposit_data,
            operator_data,
            move_to_vault_txid,
        }
    }

    /// Builds the context for one operator+deposit pair, deriving the move txid from the deposit.
    pub fn for_deposit(
        paramset: &'static ProtocolParamset,
        operator_data: OperatorBuildData,
        deposit_data: DepositData,
    ) -> Result<Self, BridgeError> {
        let move_to_vault_txid = deposit_data.calc_move_txid(paramset)?;
        Ok(Self::new(
            paramset,
            deposit_data,
            operator_data,
            move_to_vault_txid,
        ))
    }

    pub fn for_kickoff(
        &self,
        kickoff_data: KickoffData,
    ) -> Result<KickoffBuildContext, BridgeError> {
        // Only the round/kickoff identity varies here; the hydrated operator/deposit
        // data is static for this operator+deposit pair.
        if kickoff_data.operator_xonly_pk != self.operator_data.xonly_pk() {
            return Err(
                TxError::KickoffOperatorMismatch(Box::new(KickoffOperatorMismatch {
                    expected: self.operator_data.xonly_pk(),
                    actual: kickoff_data.operator_xonly_pk,
                }))
                .into(),
            );
        }

        Ok(KickoffBuildContext::new(
            self.paramset,
            self.deposit_data.clone(),
            kickoff_data,
            self.operator_data.clone(),
            self.move_to_vault_txid,
        ))
    }
}

impl KickoffBuildContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paramset: &'static ProtocolParamset,
        deposit_data: DepositData,
        kickoff_data: KickoffData,
        operator_data: OperatorBuildData,
        move_to_vault_txid: bitcoin::Txid,
    ) -> Self {
        Self {
            paramset,
            deposit_data,
            kickoff_data,
            operator_data,
            move_to_vault_txid,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PayoutBuildContext {
    paramset: &'static ProtocolParamset,
    payout: PayoutData,
}

impl PayoutBuildContext {
    pub fn new(paramset: &'static ProtocolParamset, payout: PayoutData) -> Self {
        Self { paramset, payout }
    }
}

#[derive(Debug, Clone)]
pub struct WithdrawalBuildContext {
    paramset: &'static ProtocolParamset,
    deposit_data: Option<DepositData>,
    withdrawal: WithdrawalData,
}

impl WithdrawalBuildContext {
    pub fn new(
        paramset: &'static ProtocolParamset,
        deposit_data: Option<DepositData>,
        withdrawal: WithdrawalData,
    ) -> Self {
        Self {
            paramset,
            deposit_data,
            withdrawal,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplacementDepositBuildContext {
    paramset: &'static ProtocolParamset,
    deposit_data: DepositData,
    replacement_deposit: ReplacementDepositBuildData,
}

impl ReplacementDepositBuildContext {
    pub fn new(
        paramset: &'static ProtocolParamset,
        deposit_data: DepositData,
        replacement_deposit: ReplacementDepositBuildData,
    ) -> Self {
        Self {
            paramset,
            deposit_data,
            replacement_deposit,
        }
    }
}

/// Build context for transactions using challenge-path data.
#[derive(Debug, Clone)]
pub struct ChallengePathBuildContext {
    paramset: &'static ProtocolParamset,
    challenge_path: ChallengePathBuildData,
}

impl ChallengePathBuildContext {
    pub fn new(
        paramset: &'static ProtocolParamset,
        challenge_path: ChallengePathBuildData,
    ) -> Self {
        Self {
            paramset,
            challenge_path,
        }
    }

    pub fn challenge_path(&self) -> &ChallengePathBuildData {
        &self.challenge_path
    }

    pub fn operator_xonly_pk(&self) -> XOnlyPublicKey {
        self.challenge_path.participating_operator.xonly_pk
    }
}

/// Build context for garbling setup presignature batches.
#[derive(Debug, Clone)]
pub struct GarblingSetupBuildContext {
    paramset: &'static ProtocolParamset,
    operator_data: OperatorBuildData,
    challenge_path: ChallengePathBuildData,
}

impl GarblingSetupBuildContext {
    pub fn new(
        paramset: &'static ProtocolParamset,
        challenge_path: ChallengePathBuildData,
    ) -> Self {
        Self {
            paramset,
            operator_data: challenge_path.operator_build_data(),
            challenge_path,
        }
    }

    pub fn challenge_path(&self) -> &ChallengePathBuildData {
        &self.challenge_path
    }

    pub fn operator_xonly_pk(&self) -> XOnlyPublicKey {
        self.challenge_path.participating_operator.xonly_pk
    }

    pub fn watchtower_xonly_pk(&self) -> XOnlyPublicKey {
        self.challenge_path.participating_watchtower.xonly_pk
    }
}

pub trait BuildContextView {
    fn params(&self) -> &'static ProtocolParamset;

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        Err(insufficient_context())
    }

    fn withdrawal(&self) -> Result<&WithdrawalData, BridgeError> {
        Err(insufficient_context())
    }

    fn payout(&self) -> Result<&PayoutData, BridgeError> {
        Err(insufficient_context())
    }

    fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
        Err(insufficient_context())
    }

    fn operator_xonly_pk(&self) -> Result<XOnlyPublicKey, BridgeError> {
        Ok(self.operator()?.xonly_pk())
    }

    fn operator_collateral_outpoint(&self) -> Result<OutPoint, BridgeError> {
        Ok(self.operator()?.collateral_funding_outpoint())
    }

    /// The script the operator's own reimbursement outputs pay.
    ///
    /// Only the operator itself knows it, so every other context fails here instead of building a
    /// reimbursement that pays the wrong place.
    fn operator_reimburse_script(&self) -> Result<ScriptBuf, BridgeError> {
        self.operator()?.reimburse_script()
    }

    fn kickoff_data(&self) -> Result<KickoffData, BridgeError> {
        Err(insufficient_context())
    }

    fn replacement_deposit(&self) -> Result<&ReplacementDepositBuildData, BridgeError> {
        Err(insufficient_context())
    }

    fn challenge_path(&self) -> Result<&ChallengePathBuildData, BridgeError> {
        Err(insufficient_context())
    }

    fn move_to_vault_txid(&self) -> Result<bitcoin::Txid, BridgeError> {
        Err(insufficient_context())
    }
}

impl BuildContextView for DepositBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        Ok(&self.deposit_data)
    }
}

impl BuildContextView for RoundBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
        Ok(&self.operator_data)
    }
}

impl BuildContextView for KickoffSharedContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        Ok(&self.deposit_data)
    }

    fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
        Ok(&self.operator_data)
    }

    fn move_to_vault_txid(&self) -> Result<bitcoin::Txid, BridgeError> {
        Ok(self.move_to_vault_txid)
    }
}

impl BuildContextView for KickoffBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        Ok(&self.deposit_data)
    }

    fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
        Ok(&self.operator_data)
    }

    fn kickoff_data(&self) -> Result<KickoffData, BridgeError> {
        Ok(self.kickoff_data)
    }

    fn move_to_vault_txid(&self) -> Result<bitcoin::Txid, BridgeError> {
        Ok(self.move_to_vault_txid)
    }
}

impl BuildContextView for PayoutBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn withdrawal(&self) -> Result<&WithdrawalData, BridgeError> {
        Ok(&self.payout.withdrawal)
    }

    fn payout(&self) -> Result<&PayoutData, BridgeError> {
        Ok(&self.payout)
    }
}

impl BuildContextView for WithdrawalBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        self.deposit_data.as_ref().ok_or_else(insufficient_context)
    }

    fn withdrawal(&self) -> Result<&WithdrawalData, BridgeError> {
        Ok(&self.withdrawal)
    }
}

impl BuildContextView for ReplacementDepositBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn deposit(&self) -> Result<&DepositData, BridgeError> {
        Ok(&self.deposit_data)
    }

    fn replacement_deposit(&self) -> Result<&ReplacementDepositBuildData, BridgeError> {
        Ok(&self.replacement_deposit)
    }
}

impl BuildContextView for ChallengePathBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn operator_xonly_pk(&self) -> Result<XOnlyPublicKey, BridgeError> {
        Ok(self.challenge_path.participating_operator.xonly_pk)
    }

    fn challenge_path(&self) -> Result<&ChallengePathBuildData, BridgeError> {
        Ok(&self.challenge_path)
    }
}

impl BuildContextView for GarblingSetupBuildContext {
    fn params(&self) -> &'static ProtocolParamset {
        self.paramset
    }

    fn operator(&self) -> Result<&OperatorBuildData, BridgeError> {
        Ok(&self.operator_data)
    }

    fn operator_xonly_pk(&self) -> Result<XOnlyPublicKey, BridgeError> {
        Ok(self.challenge_path.participating_operator.xonly_pk)
    }

    fn challenge_path(&self) -> Result<&ChallengePathBuildData, BridgeError> {
        Ok(&self.challenge_path)
    }
}

pub trait TxCacheExt {
    fn get_required(&self, tx_type: TransactionType) -> Result<&TxHandler, BridgeError>;

    fn take_required(&mut self, tx_type: TransactionType) -> Result<TxHandler, BridgeError>;
}

impl TxCacheExt for TxCache {
    fn get_required(&self, tx_type: TransactionType) -> Result<&TxHandler, BridgeError> {
        self.get(&tx_type)
            .ok_or(TxError::TxHandlerNotFound(tx_type).into())
    }

    fn take_required(&mut self, tx_type: TransactionType) -> Result<TxHandler, BridgeError> {
        self.remove(&tx_type)
            .ok_or(TxError::TxHandlerNotFound(tx_type).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::config::SecurityCouncil;
    use crate::protocol::deposit::{BaseDepositData, DepositData, DepositInfo, DepositType};
    use crate::protocol::ids::{KickoffId, KickoffSlot, RoundIdx};
    use bitcoin::hashes::Hash as _;
    use bitcoin::key::Keypair;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{Address, Network, OutPoint, Txid};
    use clementine_primitives::EVMAddress;
    use clementine_primitives::SECP;

    fn xonly(seed: u8) -> bitcoin::XOnlyPublicKey {
        let secret_key = SecretKey::from_slice(&[seed; 32]).expect("seed must create secret key");
        bitcoin::XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&SECP, &secret_key)).0
    }

    /// A deposit fixed in every field that affects transaction construction.
    fn sample_deposit_data() -> DepositData {
        DepositData::new(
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
                        xonly(4),
                        None,
                        Network::Regtest,
                    )
                    .as_unchecked()
                    .clone(),
                }),
            },
            vec![xonly(1)],
            SecurityCouncil::new(vec![xonly(8)], 1).expect("valid security council"),
        )
        .expect("test deposit data should be valid")
    }

    #[test]
    fn burn_connector_indices_fixture() {
        // Locked fixture for the ChaCha12 shuffle under a fixed seed. A change here changes the
        // BurnChallenges every setup presigns.
        use crate::garbled_setup::test_helpers::{actor, setup_challenge_path};
        let mut challenge_path = setup_challenge_path(&actor(1), &actor(2));
        assert_eq!(
            challenge_path
                .burn_connector_indices(&REGTEST_PARAMSET)
                .unwrap(),
            vec![22, 56, 58, 74, 116]
        );

        challenge_path.burn_seed = None;
        assert!(challenge_path
            .burn_connector_indices(&REGTEST_PARAMSET)
            .is_err());
    }

    #[test]
    fn direct_context_construction_exposes_required_data() {
        let deposit_data = sample_deposit_data();
        let replacement = ReplacementDepositBuildData {
            old_signer_xonly_pks: vec![xonly(10)],
            input_outpoint: OutPoint {
                txid: Txid::from_byte_array([11; 32]),
                vout: 1,
            },
            old_security_council: SecurityCouncil::new(vec![xonly(12)], 1)
                .expect("valid security council"),
        };
        let deposit_ctx = DepositBuildContext::new(&REGTEST_PARAMSET, deposit_data.clone());
        let replacement_ctx = ReplacementDepositBuildContext::new(
            &REGTEST_PARAMSET,
            deposit_data.clone(),
            replacement.clone(),
        );

        assert_eq!(deposit_ctx.params(), &REGTEST_PARAMSET);
        assert_eq!(deposit_ctx.deposit().unwrap(), &deposit_data);

        assert_eq!(replacement_ctx.params(), &REGTEST_PARAMSET);
        assert_eq!(replacement_ctx.deposit().unwrap(), &deposit_data);
        assert_eq!(
            replacement_ctx
                .replacement_deposit()
                .unwrap()
                .input_outpoint,
            replacement.input_outpoint
        );
    }

    #[test]
    fn shared_kickoff_context_derives_round_specific_contexts() {
        let deposit_data = sample_deposit_data();
        let operator_data = OperatorBuildData::presigning(
            xonly(13),
            OutPoint {
                txid: Txid::from_byte_array([15; 32]),
                vout: 0,
            },
        );
        let shared = KickoffSharedContext::new(
            &REGTEST_PARAMSET,
            deposit_data.clone(),
            operator_data.clone(),
            Txid::from_byte_array([20; 32]),
        );
        let kickoff_data = KickoffData::new(
            operator_data.xonly_pk(),
            KickoffId::new(RoundIdx::new(1), KickoffSlot::Regular(0)),
        );

        let kickoff_ctx = shared.for_kickoff(kickoff_data).unwrap();

        assert_eq!(kickoff_ctx.params(), &REGTEST_PARAMSET);
        assert_eq!(kickoff_ctx.deposit().unwrap(), &deposit_data);
        assert_eq!(kickoff_ctx.kickoff_data().unwrap(), kickoff_data);
        assert_eq!(
            kickoff_ctx.operator().unwrap().xonly_pk(),
            operator_data.xonly_pk()
        );
        assert_eq!(
            kickoff_ctx.move_to_vault_txid().unwrap(),
            Txid::from_byte_array([20; 32])
        );
    }

    #[test]
    fn shared_kickoff_context_rejects_operator_mismatch() {
        let shared_operator_xonly = xonly(13);
        let shared = KickoffSharedContext::new(
            &REGTEST_PARAMSET,
            sample_deposit_data(),
            OperatorBuildData::presigning(
                xonly(13),
                OutPoint {
                    txid: Txid::from_byte_array([15; 32]),
                    vout: 0,
                },
            ),
            Txid::from_byte_array([20; 32]),
        );

        let err = shared
            .for_kickoff(KickoffData::new(
                xonly(99),
                KickoffId::new(RoundIdx::new(1), KickoffSlot::Regular(0)),
            ))
            .unwrap_err();

        assert!(matches!(
            err,
            BridgeError::Transaction(TxError::KickoffOperatorMismatch(mismatch))
                if mismatch.expected == shared_operator_xonly && mismatch.actual == xonly(99)
        ));
    }
}
