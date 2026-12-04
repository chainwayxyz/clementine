use crate::node::server::{serve_grpc, ServerHandle};
use std::str::FromStr;

use crate::citrea::CitreaClientT;
use crate::proto::{
    clementine_signer_server::ClementineSigner, Empty, FinalizeDepositRequest,
    FinalizeDepositResponse, OperatorDepositSignRequest, OptimisticPayoutParams, OrderedSignatures,
    SaveDepositSigsRequest, SchnorrSig, SendDepositSignaturesRequest,
    SendDepositSignaturesResponse,
};
use crate::rpc::parser::{self};
use crate::signer::Signer;
use alloy::primitives::Signature as PrimitiveSignature;
use tonic::{async_trait, Request, Response, Status};

#[async_trait]
impl<C> ClementineSigner for Signer<C>
where
    C: CitreaClientT,
{
    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn send_deposit_signatures(
        &self,
        request: Request<SendDepositSignaturesRequest>,
    ) -> Result<Response<SendDepositSignaturesResponse>, Status> {
        crate::rpc::deposit_signatures::build_send_deposit_signatures_response(
            &self.db,
            &self.config,
            request.into_inner(),
        )
        .await
        .map(Response::new)
    }

    #[tracing::instrument(
        skip_all,
        fields(optimistic_withdraw_params = ?request.get_ref().opt_withdrawal.as_ref()),
        err(level = tracing::Level::ERROR)
    )]
    async fn optimistic_payout_sign(
        &self,
        request: Request<OptimisticPayoutParams>,
    ) -> Result<Response<SchnorrSig>, Status> {
        let params = request.into_inner();
        let opt_withdraw_params = params.opt_withdrawal.ok_or(Status::invalid_argument(
            "Withdrawal params not found for optimistic payout",
        ))?;

        let verification_signature_str = opt_withdraw_params.verification_signature.clone();
        let withdrawal_params = opt_withdraw_params
            .withdrawal
            .ok_or(Status::invalid_argument(
                "Withdrawal params not found for optimistic payout",
            ))?;
        let (withdrawal_id, input_signature, input_outpoint, output_script_pubkey, output_amount) =
            parser::operator::parse_withdrawal_sig_params(withdrawal_params)?;

        let verification_signature = match verification_signature_str {
            Some(sig) => Some(PrimitiveSignature::from_str(&sig).map_err(|e| {
                Status::invalid_argument(format!("Invalid verification signature: {e}"))
            })?),
            None => None,
        };

        let partial_sig = self
            .sign_optimistic_payout(
                withdrawal_id,
                input_signature,
                input_outpoint,
                output_script_pubkey,
                output_amount,
                verification_signature,
            )
            .await?;
        tracing::info!("Optimistic payout sign rpc completed successfully");
        Ok(Response::new(SchnorrSig {
            schnorr_sig: partial_sig.serialize().to_vec(),
        }))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn sign_deposit(
        &self,
        request: Request<OperatorDepositSignRequest>,
    ) -> Result<Response<OrderedSignatures>, Status> {
        let request = request.into_inner();
        let deposit_data = request
            .deposit_params
            .ok_or_else(|| Status::invalid_argument("deposit_params missing"))?
            .try_into()?;
        let operator_xonly_pk = request
            .operator_xonly_pk
            .ok_or_else(|| Status::invalid_argument("operator_xonly_pk missing"))?
            .try_into()?;
        let signatures = self.sign_deposit(deposit_data, operator_xonly_pk).await?;
        Ok(Response::new(signatures))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn save_deposit_sigs(
        &self,
        request: Request<SaveDepositSigsRequest>,
    ) -> Result<Response<Empty>, Status> {
        let request = request.into_inner();
        let deposit_data = request
            .deposit_params
            .ok_or_else(|| Status::invalid_argument("deposit_params missing"))?
            .try_into()?;
        let operator_xonly_pk = request
            .operator_xonly_pk
            .ok_or_else(|| Status::invalid_argument("operator_xonly_pk missing"))?
            .try_into()?;
        let bundle = request
            .signatures
            .ok_or_else(|| Status::invalid_argument("signatures missing"))?;

        self.save_deposit_sigs(deposit_data, operator_xonly_pk, bundle)
            .await?;
        Ok(Response::new(Empty {}))
    }

    #[tracing::instrument(skip_all, err(level = tracing::Level::ERROR))]
    async fn finalize_deposit(
        &self,
        request: Request<FinalizeDepositRequest>,
    ) -> Result<Response<FinalizeDepositResponse>, Status> {
        let request = request.into_inner();
        let deposit_data = request
            .deposit_params
            .ok_or_else(|| Status::invalid_argument("deposit_params missing"))?
            .try_into()?;
        let (move_to_vault_signature, emergency_stop_signature) =
            self.finalize_deposit(deposit_data).await?;
        Ok(Response::new(FinalizeDepositResponse {
            move_to_vault_signature,
            emergency_stop_signature,
        }))
    }
}

/// Builds the signer, starts its background tasks and serves it on `listener`.
pub async fn serve<C: CitreaClientT>(
    config: crate::config::BridgeConfig,
    listener: tokio::net::TcpListener,
) -> Result<ServerHandle, clementine_errors::BridgeError> {
    let signer = Signer::<C>::new(config.clone()).await?;
    let tasks = signer.start_background_tasks().await?;
    let registered = signer.registered_keys.clone();
    let service =
        crate::proto::clementine_signer_server::ClementineSignerServer::new(signer.clone())
            .max_encoding_message_size(config.grpc.max_message_size)
            .max_decoding_message_size(config.grpc.max_message_size);
    serve_grpc(
        listener, service, signer, tasks, "Signer", &config, registered,
    )
    .await
}
