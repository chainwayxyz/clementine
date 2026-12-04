//! Verified Citrea checkpoint acquisition.

use bitcoin::hashes::Hash as _;
use bitcoincore_rpc::RpcApi;
use bridge_circuit_host::sp1::{verify_light_client, Verified};
use circuits_lib::common::light_client::LightClientCircuitOutput;
use circuits_lib::common::receipt::Receipt;
use clementine_config::FinalityDepth;
use clementine_errors::BridgeError;
use eyre::Context;

use crate::citrea::CitreaClientT;
use crate::config::protocol::ProtocolParamset;
use clementine_extended_rpc::ExtendedBitcoinRpc;

/// Checkpoint data derived from a verified LCP receipt.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedL2Checkpoint {
    pub(crate) l1_height: u32,
    pub(crate) l1_block_hash: bitcoin::BlockHash,
    pub(crate) l2_height: u64,
    pub(crate) l2_state_root: [u8; 32],
    pub(crate) lcp_receipt: Receipt,
}

/// Resolves the newest available checkpoint up to the finalized Bitcoin tip.
pub(super) async fn latest_available<C: CitreaClientT>(
    client: &C,
    bitcoin_rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    finality_depth: FinalityDepth,
) -> Result<VerifiedL2Checkpoint, BridgeError> {
    let finalized_height = latest_finalized_height(bitcoin_rpc, finality_depth).await?;
    let last_scanned_height = client.get_last_scanned_l1_height().await?;
    let height = last_scanned_height.min(u64::from(finalized_height));
    let height = u32::try_from(height).wrap_err("Citrea LCP height does not fit u32")?;
    let block_hash = bitcoin_rpc
        .get_block_hash(u64::from(height))
        .await
        .wrap_err_with(|| format!("failed to get Bitcoin block at height {height}"))?;
    let receipt = client
        .get_light_client_receipt(u64::from(height), block_hash)
        .await?
        .ok_or_else(|| eyre::eyre!("Citrea LCP is not available for Bitcoin height {height}"))?;
    checkpoint(paramset, height, block_hash, receipt).await
}

/// Resolves the checkpoint at one Bitcoin height.
pub(super) async fn at_l1_height<C: CitreaClientT>(
    client: &C,
    bitcoin_rpc: &ExtendedBitcoinRpc,
    paramset: &'static ProtocolParamset,
    l1_height: u32,
) -> Result<VerifiedL2Checkpoint, BridgeError> {
    let block_hash = bitcoin_rpc
        .get_block_hash(u64::from(l1_height))
        .await
        .wrap_err_with(|| format!("failed to get Bitcoin block at height {l1_height}"))?;
    let receipt = client
        .get_light_client_receipt(u64::from(l1_height), block_hash)
        .await?
        .ok_or_else(|| eyre::eyre!("Citrea LCP is not available for Bitcoin height {l1_height}"))?;
    checkpoint(paramset, l1_height, block_hash, receipt).await
}

async fn checkpoint(
    paramset: &'static ProtocolParamset,
    l1_height: u32,
    block_hash: bitcoin::BlockHash,
    receipt: Receipt,
) -> Result<VerifiedL2Checkpoint, BridgeError> {
    let lcp = verified_lcp(paramset, l1_height, block_hash, receipt).await?;
    Ok(VerifiedL2Checkpoint {
        l1_height,
        l1_block_hash: block_hash,
        l2_height: lcp.output.last_l2_height,
        l2_state_root: lcp.output.l2_state_root,
        lcp_receipt: lcp.into_receipt(),
    })
}

/// Verifies the LCP of the Bitcoin block at `l1_height`.
///
/// Citrea proves light client proofs only on mainnet. On every other network, testnet4 and
/// citrea-e2e regtest included, its light client prover publishes mock receipts, so there is no
/// proof to verify and the output is trusted as served by the Citrea node. Mainnet rejects them.
async fn verified_lcp(
    paramset: &'static ProtocolParamset,
    l1_height: u32,
    block_hash: bitcoin::BlockHash,
    receipt: Receipt,
) -> Result<Verified<LightClientCircuitOutput>, BridgeError> {
    let lcp = verify_light_client(receipt, paramset.network)
        .await
        .wrap_err("failed to verify Citrea LCP")?;
    let output = &lcp.output;
    if output.latest_da_state.block_height != u64::from(l1_height) {
        return Err(eyre::eyre!(
            "Citrea LCP DA height mismatch: requested {l1_height}, proved {}",
            output.latest_da_state.block_height
        )
        .into());
    }

    if output.latest_da_state.block_hash != block_hash.to_byte_array() {
        return Err(eyre::eyre!(
            "Citrea LCP DA block hash does not match Bitcoin block {block_hash} at height {l1_height}"
        )
        .into());
    }
    Ok(lcp)
}

/// Whether `checkpoint`'s Bitcoin block is final under `finality_depth` and still on the best
/// chain. A persisted checkpoint must pass this before use, because the finality depth or the
/// chain may have changed since it was verified.
pub(super) async fn is_final(
    bitcoin_rpc: &ExtendedBitcoinRpc,
    finality_depth: FinalityDepth,
    checkpoint: &VerifiedL2Checkpoint,
) -> Result<bool, BridgeError> {
    let l1_height = checkpoint.l1_height;
    if l1_height > latest_finalized_height(bitcoin_rpc, finality_depth).await? {
        return Ok(false);
    }
    let block_hash = bitcoin_rpc
        .get_block_hash(u64::from(l1_height))
        .await
        .wrap_err_with(|| format!("failed to get Bitcoin block at height {l1_height}"))?;
    Ok(block_hash == checkpoint.l1_block_hash)
}

async fn latest_finalized_height(
    bitcoin_rpc: &ExtendedBitcoinRpc,
    finality_depth: FinalityDepth,
) -> Result<u32, BridgeError> {
    let tip = bitcoin_rpc
        .get_block_count()
        .await
        .wrap_err("failed to get Bitcoin RPC chain height")?;
    let tip = u32::try_from(tip).wrap_err("Bitcoin RPC chain height does not fit u32")?;
    finality_depth
        .latest_finalized_height(tip)
        .ok_or_else(|| eyre::eyre!("Bitcoin RPC has not reached finality depth").into())
}
