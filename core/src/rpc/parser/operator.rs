use crate::proto::{WithdrawParams, XOnlyPublicKeyRpc};
use bitcoin::{taproot, Amount, OutPoint, ScriptBuf, TapSighashType, XOnlyPublicKey};
use tonic::Status;

impl From<XOnlyPublicKey> for XOnlyPublicKeyRpc {
    fn from(xonly_pk: XOnlyPublicKey) -> Self {
        XOnlyPublicKeyRpc {
            xonly_pk: xonly_pk.serialize().to_vec(),
        }
    }
}

impl TryFrom<XOnlyPublicKeyRpc> for XOnlyPublicKey {
    type Error = Status;

    fn try_from(xonly_pk_rpc: XOnlyPublicKeyRpc) -> Result<Self, Self::Error> {
        XOnlyPublicKey::from_slice(&xonly_pk_rpc.xonly_pk)
            .map_err(|e| Status::invalid_argument(format!("Failed to parse xonly public key: {e}")))
    }
}

pub fn parse_withdrawal_sig_params(
    params: WithdrawParams,
) -> Result<(u32, taproot::Signature, OutPoint, ScriptBuf, Amount), Status> {
    let mut input_signature =
        taproot::Signature::from_slice(&params.input_signature).map_err(|e| {
            Status::invalid_argument(format!("Can't convert input to taproot Signature - {e}"))
        })?;

    // If the Taproot sighash type is Default (no explicit type attached; i.e. a 64-byte
    // signature without a sighash flag), normalize it to SinglePlusAnyoneCanPay.
    // Prior to v0.5 this was Clementine's implicit behavior; we retain it here for
    // backwards compatibility when a 64-byte signature is provided.
    if input_signature.sighash_type == TapSighashType::Default {
        tracing::warn!(
            "Input signature for withdrawal {} has sighash type default, setting to SinglePlusAnyoneCanPay", params.withdrawal_id,
        );
        input_signature.sighash_type = TapSighashType::SinglePlusAnyoneCanPay;
    }

    // enforce sighash type here
    if input_signature.sighash_type != TapSighashType::SinglePlusAnyoneCanPay {
        return Err(Status::invalid_argument(format!(
            "Input signature has wrong sighash type, SinglePlusAnyoneCanPay expected, got {}",
            input_signature.sighash_type
        )));
    }

    let input_outpoint: OutPoint = params
        .input_outpoint
        .ok_or_else(|| Status::invalid_argument("No input outpoint received"))?
        .try_into()?;

    let users_intent_script_pubkey = ScriptBuf::from_bytes(params.output_script_pubkey);
    let output_amount = Amount::from_sat(params.output_amount);
    crate::protocol::tx::payout::validate_user_withdrawal_output(
        &users_intent_script_pubkey,
        output_amount,
    )
    .map_err(|error| Status::invalid_argument(error.to_string()))?;

    Ok((
        params.withdrawal_id,
        input_signature,
        input_outpoint,
        users_intent_script_pubkey,
        output_amount,
    ))
}
