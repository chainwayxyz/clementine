//! # ECDSA Verification Signature
//!
//! This module contains the ECDSA verification signature for the Clementine protocol.
//! It is for additional verification that the request for optimistic payout and withdrawal is coming from the aggregator, which
//! is the owner of the address in operator/signers config.
//!
//! The address who signed the signature is retrieved by calculating the EIP-712 hash of the withdrawal params.
//! The address is then compared to the address in the config.
//!

use alloy::primitives::Signature as PrimitiveSignature;
use alloy::sol_types::Eip712Domain;
use bitcoin::hashes::Hash;
use bitcoin::{taproot, OutPoint, TxOut, Txid};
use bitcoin::{Amount, ScriptBuf};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use clementine_primitives::UTXO;
use eyre::{Context, Result};
use tonic::Status;
use tx_builder::witness::WitnessInput;
use tx_builder::witness_material::WitnessMaterialExt;

use crate::citrea::state::{CitreaStateResolver, VerifiedBridgeState};
use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use crate::config::BridgeConfig;
use crate::database::Database;
use crate::protocol::deposit::DepositData;
use crate::protocol::ids::TransactionType;
use crate::protocol::tx::optimistic_payout::OptimisticPayoutInput;
use crate::protocol::{TxHandler, WithdrawalBuildContext, WithdrawalData};
use clementine_errors::BridgeError;

alloy_sol_types::sol! {
    #[derive(Debug)]
    struct OptimisticPayoutMessage {
        uint32 withdrawal_id;
        bytes input_signature;
        bytes32 input_outpoint_txid;
        uint32 input_outpoint_vout;
        bytes output_script_pubkey;
        uint64 output_amount;
    }

    #[derive(Debug)]
    struct OperatorWithdrawalMessage  {
        uint32 withdrawal_id;
        bytes input_signature;
        bytes32 input_outpoint_txid;
        uint32 input_outpoint_vout;
        bytes output_script_pubkey;
        uint64 output_amount;
    }
}

pub static CLEMENTINE_EIP712_DOMAIN: Eip712Domain = alloy_sol_types::eip712_domain! {
    name: "ClementineVerification",
    version: "1",
};

pub trait WithdrawalMessage {
    fn new(
        deposit_id: u32,
        input_signature: taproot::Signature,
        input_outpoint: OutPoint,
        output_script_pubkey: ScriptBuf,
        output_amount: Amount,
    ) -> Self;
}

impl WithdrawalMessage for OptimisticPayoutMessage {
    fn new(
        deposit_id: u32,
        input_signature: taproot::Signature,
        input_outpoint: OutPoint,
        output_script_pubkey: ScriptBuf,
        output_amount: Amount,
    ) -> Self {
        OptimisticPayoutMessage {
            withdrawal_id: deposit_id,
            input_signature: input_signature.serialize().to_vec().into(),
            input_outpoint_txid: input_outpoint.txid.to_byte_array().into(),
            input_outpoint_vout: input_outpoint.vout,
            output_script_pubkey: output_script_pubkey.as_bytes().to_vec().into(),
            output_amount: output_amount.to_sat(),
        }
    }
}

impl WithdrawalMessage for OperatorWithdrawalMessage {
    fn new(
        deposit_id: u32,
        input_signature: taproot::Signature,
        input_outpoint: OutPoint,
        output_script_pubkey: ScriptBuf,
        output_amount: Amount,
    ) -> Self {
        OperatorWithdrawalMessage {
            withdrawal_id: deposit_id,
            input_signature: input_signature.serialize().to_vec().into(),
            input_outpoint_txid: input_outpoint.txid.to_byte_array().into(),
            input_outpoint_vout: input_outpoint.vout,
            output_script_pubkey: output_script_pubkey.as_bytes().to_vec().into(),
            output_amount: output_amount.to_sat(),
        }
    }
}

/// Recover the address from the signature
/// EIP712 hash is calculated from optimistic payout params
/// Signature is the signature of the eip712 hash
///
/// Parameters:
/// - deposit_id: The id of the deposit
/// - input_signature: The signature of the withdrawal input
/// - input_outpoint: The outpoint of the withdrawal input
/// - output_script_pubkey: The script pubkey of the withdrawal output
/// - output_amount: The amount of the withdrawal output
/// - signature: The signature of the eip712 hash of the withdrawal params
///
/// Returns:
/// - The address recovered from the signature
pub fn recover_address_from_ecdsa_signature<M: WithdrawalMessage + alloy_sol_types::SolStruct>(
    deposit_id: u32,
    input_signature: taproot::Signature,
    input_outpoint: OutPoint,
    output_script_pubkey: ScriptBuf,
    output_amount: Amount,
    signature: PrimitiveSignature,
) -> Result<alloy::primitives::Address, BridgeError> {
    let params = M::new(
        deposit_id,
        input_signature,
        input_outpoint,
        output_script_pubkey,
        output_amount,
    );

    let eip712_hash = params.eip712_signing_hash(&CLEMENTINE_EIP712_DOMAIN);

    let address = signature
        .recover_address_from_prehash(&eip712_hash)
        .wrap_err("Invalid signature")?;
    Ok(address)
}

/// When `config` names an aggregator verification address, requires `signature` and checks that
/// the address signed the withdrawal fields as message `M`.
pub(crate) fn require_aggregator_verification<M: WithdrawalMessage + alloy_sol_types::SolStruct>(
    config: &BridgeConfig,
    deposit_id: u32,
    input_signature: taproot::Signature,
    input_outpoint: OutPoint,
    output_script_pubkey: &ScriptBuf,
    output_amount: Amount,
    signature: Option<PrimitiveSignature>,
) -> Result<(), BridgeError> {
    let Some(address_in_config) = config.aggregator_verification_address else {
        return Ok(());
    };
    let signature = signature.ok_or(BridgeError::ECDSAVerificationSignatureMissing)?;
    let address_from_sig = recover_address_from_ecdsa_signature::<M>(
        deposit_id,
        input_signature,
        input_outpoint,
        output_script_pubkey.clone(),
        output_amount,
        signature,
    )
    .map_err(|_| BridgeError::InvalidECDSAVerificationSignature)?;
    if address_from_sig != address_in_config {
        return Err(BridgeError::InvalidECDSAVerificationSignature);
    }
    Ok(())
}

/// Checks that `input_outpoint` matches the proved Citrea state of withdrawal `index` and is
/// confirmed and unspent, and fetches its prevout. Returns the proved Bridge state and the payout
/// input and output.
pub(crate) async fn resolve_withdrawal<C: CitreaClientT>(
    citrea_client: &C,
    rpc: &ExtendedBitcoinRpc,
    db: &Database,
    config: &BridgeConfig,
    index: u32,
    input_outpoint: OutPoint,
    output_txout: TxOut,
) -> Result<(VerifiedBridgeState, WithdrawalData), BridgeError> {
    let bridge_state =
        CitreaStateResolver::new(citrea_client.clone(), rpc.clone(), config, Some(db.clone()))
            .latest_bridge_state(index)
            .await?;
    if bridge_state.withdrawal_outpoint != input_outpoint {
        return Err(Status::invalid_argument(format!(
            "Withdrawal utxo does not match proved Citrea state: {:?} != {input_outpoint:?}",
            bridge_state.withdrawal_outpoint,
        ))
        .into());
    }
    if rpc.is_utxo_spent(&input_outpoint).await? {
        return Err(Status::invalid_argument(format!(
            "Withdrawal utxo is already spent: {input_outpoint:?}"
        ))
        .into());
    }
    let input_prevout = rpc.get_txout_from_outpoint(&input_outpoint).await?;
    Ok((
        bridge_state,
        WithdrawalData {
            input_utxo: UTXO {
                outpoint: input_outpoint,
                txout: input_prevout,
            },
            output_txout,
        },
    ))
}

/// Builds the optimistic payout of `withdrawal` from the deposit behind `move_txid`, with the
/// user's key-spend signature filled in.
pub(crate) async fn build_optimistic_payout(
    db: &Database,
    paramset: &'static ProtocolParamset,
    move_txid: Txid,
    withdrawal: WithdrawalData,
    user_signature: taproot::Signature,
) -> Result<(DepositData, TxHandler), BridgeError> {
    let deposit_data = db
        .get_deposit_data_with_move_tx(None, move_txid)
        .await?
        .ok_or_else(|| {
            Status::not_found(format!("Deposit data not found for move txid {move_txid}"))
        })?;
    let mut ctx = WithdrawalBuildContext::new(paramset, Some(deposit_data.clone()), withdrawal);
    let mut txhandler = crate::protocol::build_tx(&mut ctx, TransactionType::OptimisticPayout)?;
    txhandler.fill_witness_entry(
        OptimisticPayoutInput::WithdrawalUtxo.witness_input(WitnessInput::KeySpend(user_signature)),
    )?;
    Ok((deposit_data, txhandler))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::signers::k256::ecdsa::SigningKey;
    use alloy_sol_types::SolStruct;
    use bitcoin::secp256k1::schnorr;
    use bitcoin::TapSighashType;

    const WITHDRAWAL_ID: u32 = 3;

    /// Fixed withdrawal fields: input signature, input outpoint, output script and amount.
    fn withdrawal() -> (taproot::Signature, OutPoint, ScriptBuf, Amount) {
        (
            taproot::Signature {
                signature: schnorr::Signature::from_slice(&[1; 64]).expect("64 bytes"),
                sighash_type: TapSighashType::SinglePlusAnyoneCanPay,
            },
            OutPoint {
                txid: Txid::from_byte_array([2; 32]),
                vout: 1,
            },
            ScriptBuf::from_bytes(vec![0x51]),
            Amount::from_sat(10_000),
        )
    }

    /// `key`'s verification signature over the fixed withdrawal as message `M`.
    fn sign<M: WithdrawalMessage + SolStruct>(key: &SigningKey) -> PrimitiveSignature {
        let (input_signature, input_outpoint, script, amount) = withdrawal();
        let hash = M::new(
            WITHDRAWAL_ID,
            input_signature,
            input_outpoint,
            script,
            amount,
        )
        .eip712_signing_hash(&CLEMENTINE_EIP712_DOMAIN);
        PrimitiveSignature::from(
            key.sign_prehash_recoverable(hash.as_slice())
                .expect("signable prehash"),
        )
    }

    fn verify(
        config: &BridgeConfig,
        signature: Option<PrimitiveSignature>,
    ) -> Result<(), BridgeError> {
        let (input_signature, input_outpoint, script, amount) = withdrawal();
        require_aggregator_verification::<OperatorWithdrawalMessage>(
            config,
            WITHDRAWAL_ID,
            input_signature,
            input_outpoint,
            &script,
            amount,
            signature,
        )
    }

    #[test]
    fn aggregator_verification_accepts_only_the_configured_signer() {
        let mut config = BridgeConfig::default_regtest_config();
        let aggregator_key = config
            .test_params
            .aggregator_verification_secret_key
            .clone()
            .expect("test aggregator verification key");
        let other_key = SigningKey::from_slice(&[7; 32]).expect("valid key");

        verify(
            &config,
            Some(sign::<OperatorWithdrawalMessage>(&aggregator_key)),
        )
        .expect("aggregator signature verifies");
        assert!(matches!(
            verify(&config, None),
            Err(BridgeError::ECDSAVerificationSignatureMissing)
        ));
        assert!(matches!(
            verify(&config, Some(sign::<OperatorWithdrawalMessage>(&other_key))),
            Err(BridgeError::InvalidECDSAVerificationSignature)
        ));
        assert!(matches!(
            verify(
                &config,
                Some(sign::<OptimisticPayoutMessage>(&aggregator_key))
            ),
            Err(BridgeError::InvalidECDSAVerificationSignature)
        ));

        config.aggregator_verification_address = None;
        verify(&config, None).expect("no configured address needs no signature");
    }
}
