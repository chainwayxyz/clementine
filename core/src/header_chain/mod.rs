//! # Header Chain Prover
//!
//! This module contains utilities for proving Bitcoin block headers. This
//! module must be fed with new blocks via the database. Proofs are generated
//! only when a flow requests one.

mod db;
pub mod task;

use crate::config::protocol::ProtocolParamset;
use crate::database::DatabaseTransaction;
use crate::{config::BridgeConfig, database::Database};
use bitcoin::block::Header;
use bitcoin::params::Params;
use bitcoin::{hashes::Hash, BlockHash, CompactTarget, Network};
use bitcoincore_rpc::RpcApi;
use bridge_circuit_host::guests;
use bridge_circuit_host::sp1::{prove_compressed, verify_header_chain, Backend, Guest};
use circuits_lib::common::receipt::Receipt;
use circuits_lib::header_chain::mmr_guest::MMRGuest;
use circuits_lib::header_chain::mmr_native::{MMRInclusionProof, MMRNative};
use circuits_lib::header_chain::{
    BlockHeaderCircuitOutput, ChainState, CircuitBlockHeader, HeaderChainCircuitInput,
    HeaderChainPrevProofType,
};
use clementine_errors::{BridgeError, ResultExt};
use clementine_extended_rpc::ExtendedBitcoinRpc;
use eyre::{eyre, Context};
use std::{
    fs::File,
    io::{BufReader, Read},
};

pub use clementine_errors::HeaderChainProverError;

/// A finalized block in the header chain proofs table, with its total work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedTip {
    pub hash: BlockHash,
    pub height: u64,
    /// Bitcoin Core's chainwork of the block, big-endian.
    pub total_work: [u8; 32],
}

impl FinalizedTip {
    /// The low 16 bytes of [`Self::total_work`], which the circuits compare.
    pub fn circuit_total_work(&self) -> [u8; 16] {
        self.total_work[16..32]
            .try_into()
            .expect("slice length is 16 bytes")
    }
}

#[derive(Debug, Clone)]
pub struct HeaderChainProver {
    db: Database,
    rpc: ExtendedBitcoinRpc,
    header_chain: Guest,
    backend: Backend,
    paramset: &'static ProtocolParamset,
}

impl HeaderChainProver {
    /// Creates a new [`HeaderChainProver`] instance. Also saves a proof
    /// assumption if specified in the config.
    pub async fn new(
        config: &BridgeConfig,
        rpc: ExtendedBitcoinRpc,
        db: Database,
    ) -> Result<Self, HeaderChainProverError> {
        let tip_height = rpc.get_current_chain_height().await.map_to_eyre()?;
        let genesis_height = config.protocol_paramset().genesis_height;
        if !config
            .finality_depth
            .is_block_finalized(genesis_height, tip_height)
        {
            return Err(eyre::eyre!(
                "Genesis height is not finalized: {} < {}",
                tip_height,
                genesis_height + config.finality_depth.get() - 1
            )
            .into());
        }

        let hcp = config.hcp_config().map_to_eyre()?;
        let network = config.protocol_paramset().network;
        let prover = Self {
            db: db.clone(),
            rpc: rpc.clone(),
            header_chain: guests::header_chain(network)?,
            backend: config.sp1_backend,
            paramset: config.protocol_paramset(),
        };
        if let Some(proof_file) = &hcp.header_chain_proof_path {
            tracing::info!("Starting prover with assumption file {:?}.", proof_file);
            let file = File::open(proof_file)
                .wrap_err_with(|| format!("Failed to open proof assumption file {proof_file:?}"))?;

            let mut reader = BufReader::new(file);
            let mut assumption = Vec::new();
            reader
                .read_to_end(&mut assumption)
                .wrap_err("Can't read assumption file")?;

            let proof: Receipt = borsh::from_slice(&assumption)
                .wrap_err(HeaderChainProverError::ProverDeSerializationError)?;
            let proof = verify_header_chain(proof, network).await.wrap_err_with(|| {
                format!("Header chain proof assumption file verification failed for our current network ({network:?})")
            })?;
            let proof_output = &proof.output;

            let paramset = config.protocol_paramset();
            let block_hash = BlockHash::from_raw_hash(
                Hash::from_slice(&proof_output.chain_state.best_block_hash).map_to_eyre()?,
            );
            let assumption_height = proof_output.chain_state.block_height;
            if proof_output.genesis_state_hash != paramset.genesis_chain_state_hash {
                return Err(eyre::eyre!(
                    "Header chain proof assumption genesis state hash does not match protocol paramset"
                )
                .into());
            }
            if assumption_height < genesis_height {
                return Err(eyre::eyre!(
                    "Header chain proof assumption height {assumption_height} is below genesis height {genesis_height}"
                )
                .into());
            }
            if !config
                .finality_depth
                .is_block_finalized(assumption_height, tip_height)
            {
                return Err(eyre::eyre!(
                    "Header chain proof assumption height {assumption_height} is not finalized at tip {tip_height}"
                )
                .into());
            }
            let canonical_hash = rpc
                .get_block_hash(assumption_height.into())
                .await
                .wrap_err(format!(
                    "Failed to get canonical block hash at assumption height {assumption_height}"
                ))?;
            if canonical_hash != block_hash {
                return Err(eyre::eyre!(
                    "Header chain proof assumption tip {block_hash} is not the canonical block at height {assumption_height} (canonical {canonical_hash})"
                )
                .into());
            }
            let block_header = rpc.get_block_header(&block_hash).await.wrap_err(format!(
                "Failed to get block header with block hash {block_hash} (retrieved from assumption file)",
            ))?;
            tracing::info!(
                "Adding proof assumption for a block with hash of {:?}, header of {:?} and height of {}",
                block_hash,
                block_header,
                assumption_height
            );

            // The finalized-block cursor starts after the highest stored header and never
            // backfills below it, so an assumption tip stored alone would leave a permanent
            // gap below the tip. Persist the inclusive genesis..=tip range before attaching
            // the assumption proof.
            save_block_infos_within_range(&db, None, &rpc, genesis_height, assumption_height)
                .await
                .map_to_eyre()?;

            db.set_block_proof(None, block_hash, proof.into_receipt())
                .await
                .map_to_eyre()?;
        } else {
            let genesis_block_hash = rpc
                .get_block_hash(config.protocol_paramset().genesis_height.into())
                .await
                .wrap_err(format!(
                    "Failed to get genesis block hash at height {}",
                    config.protocol_paramset().genesis_height
                ))?;

            tracing::debug!(
                "Genesis block hash: {}, height: {}",
                genesis_block_hash,
                config.protocol_paramset().genesis_height
            ); // Should be debug

            let genesis_block_header =
                rpc.get_block_header(&genesis_block_hash)
                    .await
                    .wrap_err(format!(
                        "Failed to get genesis block header at height {}",
                        config.protocol_paramset().genesis_height
                    ))?;

            db.save_unproven_finalized_block(
                None,
                genesis_block_hash,
                genesis_block_header,
                config.protocol_paramset().genesis_height.into(),
            )
            .await
            .map_to_eyre()?;
        }

        Ok(prover)
    }

    /// Generates a block-hash MMR inclusion proof against the same leaf sequence
    /// used by the provided HCP output.
    pub async fn generate_mmr_inclusion_proof(
        &self,
        dbtx: Option<DatabaseTransaction<'_>>,
        hcp: &BlockHeaderCircuitOutput,
        proof_block_height: u32,
    ) -> Result<MMRInclusionProof, BridgeError> {
        let hcp_tip_height = hcp.chain_state.block_height;
        if proof_block_height < self.paramset.genesis_height {
            return Err(eyre!(
                "MMR proof block height {proof_block_height} is below genesis height {}",
                self.paramset.genesis_height
            )
            .into());
        }
        if proof_block_height > hcp_tip_height {
            return Err(eyre!(
                "MMR proof block height {proof_block_height} is above HCP tip height {hcp_tip_height}"
            )
            .into());
        }

        let block_infos = self
            .db
            .get_block_info_from_range(
                dbtx,
                u64::from(self.paramset.genesis_height),
                u64::from(hcp_tip_height),
            )
            .await?;
        let expected_len = hcp_tip_height
            .checked_sub(self.paramset.genesis_height)
            .and_then(|height_delta| height_delta.checked_add(1))
            .ok_or_else(|| {
                eyre!(
                    "failed to calculate HCP MMR block count for heights {}..={hcp_tip_height}",
                    self.paramset.genesis_height
                )
            })?;
        let expected_len = usize::try_from(expected_len)
            .wrap_err("failed to convert HCP MMR block count to usize")?;
        if block_infos.len() != expected_len {
            return Err(eyre!(
                "HCP DB block range is incomplete: got {} blocks for heights {}..={}, expected {}",
                block_infos.len(),
                self.paramset.genesis_height,
                hcp_tip_height,
                expected_len
            )
            .into());
        }

        let mut mmr = MMRNative::new();
        for (block_hash, _header) in block_infos {
            mmr.append(block_hash.to_byte_array());
        }
        if mmr.to_guest_mmr() != hcp.chain_state.block_hashes_mmr {
            return Err(eyre!("HCP DB block hashes do not match HCP MMR state").into());
        }

        let proof_index = proof_block_height - self.paramset.genesis_height;
        let (_leaf, proof) = mmr
            .generate_proof(proof_index)
            .wrap_err("failed to generate HCP MMR inclusion proof")?;
        Ok(proof)
    }

    pub async fn get_chain_state_from_height(
        rpc: &ExtendedBitcoinRpc,
        height: u64,
        network: Network,
    ) -> Result<ChainState, HeaderChainProverError> {
        let block_hash = rpc
            .get_block_hash(height)
            .await
            .wrap_err(format!("Failed to get block hash at height {height}"))?;

        let block_header = rpc.get_block_header(&block_hash).await.wrap_err(format!(
            "Failed to get block header with block hash {block_hash}"
        ))?;

        let mut last_11_block_timestamps: [u32; 11] = [0; 11];
        let mut last_block_hash = block_hash;
        let mut last_block_height = height;
        for _ in 0..11 {
            let block_header = rpc
                .get_block_header(&last_block_hash)
                .await
                .wrap_err(format!(
                    "Failed to get block header with block hash {last_block_hash}"
                ))?;

            last_11_block_timestamps[last_block_height as usize % 11] = block_header.time;

            last_block_hash = block_header.prev_blockhash;
            last_block_height = last_block_height.wrapping_sub(1);

            if last_block_hash.to_byte_array() == [0u8; 32] {
                break;
            }
        }

        let epoch_start_block_height = height / 2016 * 2016;

        let (epoch_start_timestamp, expected_bits) = if network == Network::Regtest {
            (0, block_header.bits.to_consensus())
        } else {
            let epoch_start_block_hash = rpc
                .get_block_hash(epoch_start_block_height)
                .await
                .wrap_err(format!(
                    "Failed to get block hash at height {epoch_start_block_height}"
                ))?;
            let epoch_start_block_header = rpc
                .get_block_header(&epoch_start_block_hash)
                .await
                .wrap_err(format!(
                    "Failed to get block header with block hash {epoch_start_block_hash}"
                ))?;
            let bits = if network == Network::Testnet4 {
                // Real difficulty will show up at epoch start block no matter what
                epoch_start_block_header.bits.to_consensus()
            } else {
                block_header.bits.to_consensus()
            };

            (epoch_start_block_header.time, bits)
        };

        // After the last block of an epoch, the guest already holds the next epoch's target.
        let expected_bits = if network != Network::Regtest && height % 2016 == 2015 {
            next_epoch_bits(
                network,
                epoch_start_timestamp,
                block_header.time,
                expected_bits,
            )
        } else {
            expected_bits
        };

        let block_info = rpc.get_block_info(&block_hash).await.wrap_err(format!(
            "Failed to get block info with block hash {block_hash}"
        ))?;

        let total_work = block_info.chainwork;

        let total_work: [u8; 32] = total_work.try_into().expect("Total work is 32 bytes");

        let mut block_hashes_mmr = MMRGuest::new();
        block_hashes_mmr.append(block_hash.to_byte_array());

        let chain_state = ChainState {
            block_height: height as u32,
            total_work,
            best_block_hash: block_hash.to_byte_array(),
            current_target_bits: expected_bits,
            epoch_start_time: epoch_start_timestamp,
            prev_11_timestamps: last_11_block_timestamps,
            block_hashes_mmr,
        };
        Ok(chain_state)
    }

    /// Proves blocks till the block with hash `current_block_hash`.
    ///
    /// # Parameters
    ///
    /// - `current_block_hash`: Hash of the target block
    /// - `block_headers`: Previous block headers before the target block
    /// - `previous_proof`: Previous proof's receipt
    #[tracing::instrument(skip_all)]
    async fn prove_and_save_block(
        &self,
        current_block_hash: BlockHash,
        block_headers: Vec<Header>,
        previous_proof: Receipt,
    ) -> Result<Receipt, BridgeError> {
        tracing::debug!(
            "Prover starts proving {} blocks ending with block with hash {}",
            block_headers.len(),
            current_block_hash
        );

        let headers: Vec<CircuitBlockHeader> = block_headers.into_iter().map(Into::into).collect();
        let receipt = self
            .prove_block_headers(previous_proof, headers)
            .await
            .wrap_err("Failed to prove block headers")?;

        self.db
            .set_block_proof(None, current_block_hash, receipt.clone())
            .await?;

        Ok(receipt)
    }

    /// Proves the chain from the genesis chain state to the block with hash `block_hash` at
    /// `height` and saves the proof. Used when no stored proof exists at or below `height`.
    async fn prove_from_genesis_and_save(
        &self,
        block_hash: BlockHash,
        height: u32,
    ) -> Result<Receipt, BridgeError> {
        let genesis_height = self.paramset.genesis_height;
        if height < genesis_height {
            return Err(
                eyre!("Block height {height} is below genesis height {genesis_height}").into(),
            );
        }
        let genesis_chain_state = Self::get_chain_state_from_height(
            &self.rpc,
            genesis_height.into(),
            self.paramset.network,
        )
        .await?;
        if genesis_chain_state.to_hash() != self.paramset.genesis_chain_state_hash {
            return Err(eyre!(
                "Genesis chain state hash from Bitcoin RPC does not match protocol paramset"
            )
            .into());
        }

        let block_headers = self
            .db
            .get_block_info_from_range(None, u64::from(genesis_height) + 1, height.into())
            .await?
            .into_iter()
            .map(|(_hash, header)| header.into())
            .collect();
        let receipt = self
            .prove_genesis_block(genesis_chain_state, block_headers)
            .await
            .wrap_err("Failed to prove block headers from genesis")?;

        self.db
            .set_block_proof(None, block_hash, receipt.clone())
            .await?;

        Ok(receipt)
    }

    /// Proves given block headers.
    ///
    /// # Parameters
    ///
    /// - `prev_receipt`: Previous proof's receipt, if not genesis block
    /// - `block_headers`: Block headers to prove
    ///
    /// # Returns
    ///
    /// - [`Receipt`]: Proved block headers' proof receipt.
    async fn prove_block_headers(
        &self,
        prev_receipt: Receipt,
        block_headers: Vec<CircuitBlockHeader>,
    ) -> Result<Receipt, HeaderChainProverError> {
        // Prepare proof input.
        let prev_output: BlockHeaderCircuitOutput = borsh::from_slice(&prev_receipt.journal.bytes)
            .wrap_err(HeaderChainProverError::ProverDeSerializationError)?;
        let method_id = prev_output.method_id;

        let prev_proof = HeaderChainPrevProofType::PrevProof(prev_output);

        let input = HeaderChainCircuitInput {
            method_id,
            prev_proof,
            block_headers,
        };
        self.prove_with_input(input, Some(&prev_receipt)).await
    }

    /// Proves `block_headers` on top of `genesis_chain_state`, without a previous proof.
    pub async fn prove_genesis_block(
        &self,
        genesis_chain_state: ChainState,
        block_headers: Vec<CircuitBlockHeader>,
    ) -> Result<Receipt, HeaderChainProverError> {
        let header_chain_circuit_type = HeaderChainPrevProofType::GenesisBlock(genesis_chain_state);
        let input = HeaderChainCircuitInput {
            method_id: self.header_chain.key.recursion,
            prev_proof: header_chain_circuit_type,
            block_headers,
        };

        self.prove_with_input(input, None).await
    }

    async fn prove_with_input(
        &self,
        input: HeaderChainCircuitInput,
        prev_receipt: Option<&Receipt>,
    ) -> Result<Receipt, HeaderChainProverError> {
        let started = std::time::Instant::now();
        // The proof is verified against our own ELF's key rather than the caller-supplied
        // `input.method_id`, which is what binds the receipt to this circuit.
        let receipt = prove_compressed(
            &self.header_chain,
            &input,
            prev_receipt.as_slice(),
            self.backend,
        )
        .await
        .wrap_err("Failed to prove the header chain")?;
        let output: BlockHeaderCircuitOutput = borsh::from_slice(&receipt.journal.bytes)
            .wrap_err(HeaderChainProverError::ProverDeSerializationError)?;
        Self::check_output_matches_input(&input, &output)?;

        tracing::info!(
            elapsed_secs = started.elapsed().as_secs_f64(),
            blocks_proved = input.block_headers.len(),
            "Proved header chain"
        );

        Ok(receipt)
    }

    /// Checks that a header chain output extends `input` to the requested tip.
    ///
    /// Receipt verification only binds the receipt to the circuit, so a valid receipt for an older
    /// tip of the same chain would pass it.
    fn check_output_matches_input(
        input: &HeaderChainCircuitInput,
        output: &BlockHeaderCircuitOutput,
    ) -> Result<(), HeaderChainProverError> {
        let (genesis_state_hash, start) = match &input.prev_proof {
            HeaderChainPrevProofType::GenesisBlock(state) => (state.to_hash(), state),
            HeaderChainPrevProofType::PrevProof(prev) => {
                (prev.genesis_state_hash, &prev.chain_state)
            }
        };
        let expected_tip_hash = input.block_headers.last().map_or(
            start.best_block_hash,
            CircuitBlockHeader::compute_block_hash,
        );
        let header_count =
            u32::try_from(input.block_headers.len()).wrap_err("Too many block headers to prove")?;
        let expected_tip_height = start.block_height.wrapping_add(header_count);

        if output.method_id != input.method_id
            || output.genesis_state_hash != genesis_state_hash
            || output.chain_state.best_block_hash != expected_tip_hash
            || output.chain_state.block_height != expected_tip_height
        {
            return Err(eyre!(
                "Header chain receipt proves height {} instead of the requested height {expected_tip_height}",
                output.chain_state.block_height
            )
            .into());
        }
        Ok(())
    }

    /// Produces a proof for the chain up to the block with the given hash.
    ///
    /// # Returns
    ///
    /// - [`Receipt`]: Specified block's proof receipt
    /// - [`u64`]: Height of the proven header chain
    pub async fn prove_till_hash(
        &self,
        block_hash: BlockHash,
    ) -> Result<(Receipt, u64), BridgeError> {
        let (_, _, height) = self
            .db
            .get_block_info_from_hash_hcp(None, block_hash)
            .await?
            .ok_or(eyre::eyre!("Block not found in prove_till_hash"))?;

        let Some(latest_proven_block) = self
            .db
            .get_latest_proven_block_info_until_height(None, height)
            .await?
        else {
            let receipt = self.prove_from_genesis_and_save(block_hash, height).await?;
            tracing::info!("Generated new proof from genesis for height {}", height);
            return Ok((receipt, height as u64));
        };

        if latest_proven_block.2 == height as u64 {
            let receipt = self
                .db
                .get_block_proof_by_hash(None, latest_proven_block.0)
                .await
                .wrap_err("Failed to get block proof")?
                .ok_or(eyre!("Failed to get block proof"))?;
            return Ok((receipt, height as u64));
        }

        let block_headers = self
            .db
            .get_block_info_from_range(None, latest_proven_block.2 + 1, height.into())
            .await?
            .into_iter()
            .map(|(_hash, header)| header)
            .collect::<Vec<_>>();

        let previous_proof = self
            .db
            .get_block_proof_by_hash(None, latest_proven_block.0)
            .await?
            .ok_or(eyre::eyre!("No proven block found"))?;
        let receipt = self
            .prove_and_save_block(block_hash, block_headers, previous_proof)
            .await?;
        tracing::info!("Generated new proof for height {}", height);
        Ok((receipt, height as u64))
    }

    /// Returns the finalized tip with its total work, without proving it.
    pub async fn finalized_tip_with_work(&self) -> Result<FinalizedTip, BridgeError> {
        let (block_hash, height) = self.finalized_tip().await?;
        self.tip_with_work(block_hash, height).await
    }

    /// Returns the latest block with a stored proof, with its total work, or `None` if no block
    /// is proven.
    pub async fn latest_proven_tip_with_work(&self) -> Result<Option<FinalizedTip>, BridgeError> {
        match self.db.get_latest_proven_block_info(None).await? {
            Some((block_hash, _, height)) => {
                Ok(Some(self.tip_with_work(block_hash, height).await?))
            }
            None => Ok(None),
        }
    }

    async fn tip_with_work(
        &self,
        block_hash: BlockHash,
        height: u64,
    ) -> Result<FinalizedTip, BridgeError> {
        let header_info = self
            .rpc
            .get_block_header_info(&block_hash)
            .await
            .wrap_err(format!(
                "Failed to get block header info with block hash {block_hash}"
            ))?;
        let total_work = header_info
            .chainwork
            .try_into()
            .map_err(|_| eyre!("Chainwork of block {block_hash} is not 32 bytes"))?;
        Ok(FinalizedTip {
            hash: block_hash,
            height,
            total_work,
        })
    }

    /// Returns the hash and height of the latest finalized block in the header chain proofs table.
    pub async fn finalized_tip(&self) -> Result<(BlockHash, u64), BridgeError> {
        Ok(self
            .db
            .get_latest_finalized_block(None)
            .await?
            .ok_or(eyre!("No finalized blocks in header chain proofs table"))?)
    }

    /// Gets the HCP output and its receipt for the chain up to `block_hash`, proving it if no
    /// proof is stored.
    pub async fn hcp_output_and_receipt(
        &self,
        block_hash: BlockHash,
    ) -> Result<(BlockHeaderCircuitOutput, Receipt), BridgeError> {
        let (receipt, _height) = self.prove_till_hash(block_hash).await?;
        let output = borsh::from_slice(&receipt.journal.bytes)
            .wrap_err(BridgeError::BorshError)
            .wrap_err("failed to deserialize HCP output")?;
        Ok((output, receipt))
    }

    /// Saves a finalized block header to database, later to be proven.
    pub async fn save_unproven_header(
        &self,
        dbtx: Option<DatabaseTransaction<'_>>,
        header: Header,
        block_height: u32,
    ) -> Result<(), BridgeError> {
        self.db
            .save_unproven_finalized_block(dbtx, header.block_hash(), header, block_height.into())
            .await?;

        Ok(())
    }
}

/// Target bits of the next epoch, computed from the epoch's start time, the time of its last
/// block and its target bits, with the retarget rules of the header chain guest.
fn next_epoch_bits(
    network: Network,
    epoch_start_time: u32,
    last_block_time: u32,
    bits: u32,
) -> u32 {
    let mut params = Params::new(network);
    if network == Network::Signet {
        // Citrea's signet has 10-second blocks (`EXPECTED_EPOCH_TIMESPAN` in the guest).
        params.pow_target_timespan = 60 * 24 * 14;
    }
    CompactTarget::from_next_work_required(
        CompactTarget::from_consensus(bits),
        last_block_time.saturating_sub(epoch_start_time).into(),
        &params,
    )
    .to_consensus()
}

/// Collect block info from rpc and save it to hcp table.
async fn save_block_infos_within_range(
    db: &Database,
    mut dbtx: Option<DatabaseTransaction<'_>>,
    rpc: &ExtendedBitcoinRpc,
    height_start: u32,
    height_end: u32,
) -> Result<(), BridgeError> {
    const BATCH_SIZE: u32 = 100;

    for batch_start in (height_start..=height_end).step_by(BATCH_SIZE as usize) {
        let batch_end = std::cmp::min(batch_start + BATCH_SIZE - 1, height_end);

        // Collect all block headers in this batch
        let mut block_infos = Vec::with_capacity((batch_end - batch_start + 1) as usize);
        for height in batch_start..=batch_end {
            let (block_hash, block_header) = rpc.get_block_info_by_height(height as u64).await?;
            block_infos.push((block_hash, block_header, height));
        }

        // Save all blocks in this batch
        let mut db_tx = match dbtx {
            Some(_) => None, // no nested transaction
            None => Some(db.begin_transaction().await?),
        };
        for (block_hash, block_header, height) in block_infos {
            db.save_unproven_finalized_block(
                db_tx.as_mut().or(dbtx.as_deref_mut()),
                block_hash,
                block_header,
                height as u64,
            )
            .await?;
        }
        if let Some(db_tx) = db_tx {
            db_tx.commit().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::header_chain::HeaderChainProver;
    use crate::test::common::*;
    use clementine_extended_rpc::ExtendedBitcoinRpc;

    use crate::database::Database;
    use bitcoin::{block::Header, hashes::Hash, BlockHash, Network};
    use bitcoincore_rpc::RpcApi;
    use circuits_lib::header_chain::{
        mmr_guest::MMRGuest, BlockHeaderCircuitOutput, ChainState, CircuitBlockHeader,
        HeaderChainCircuitInput, HeaderChainPrevProofType,
    };
    use rand010::{self as rand, RngExt};

    /// Mines `block_num` amount of blocks (if not already mined) and returns
    /// the first `block_num` block headers in blockchain.
    async fn mine_and_get_first_n_block_headers(
        rpc: ExtendedBitcoinRpc,
        db: Database,
        block_num: u64,
    ) -> Vec<Header> {
        let height = rpc.get_block_count().await.unwrap();
        tracing::debug!(
            "Current tip height: {}, target block height: {}",
            height,
            block_num
        );
        if height < block_num {
            tracing::debug!(
                "Mining {} blocks to reach block number {}",
                block_num - height,
                block_num
            );
            rpc.mine_blocks(block_num - height + 1).await.unwrap();
        }

        tracing::debug!("Getting first {} block headers from blockchain", block_num);
        let mut headers = Vec::new();
        for i in 0..block_num + 1 {
            let hash = rpc.get_block_hash(i).await.unwrap();
            let header = rpc.get_block_header(&hash).await.unwrap();

            headers.push(header);

            let _ignore_errors = db
                .save_unproven_finalized_block(None, hash, header, i)
                .await;
        }

        headers
    }

    #[ignore = "This test is requires env var at build time, but it works, try it out"]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_generate_chain_state_from_height() {
        // set BITCOIN_NETWORK to regtest
        std::env::set_var("BITCOIN_NETWORK", "regtest");
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();

        // randomly select a number of blocks from 12 to 2116
        let num_blocks: u64 = rand::rng().random_range(12..2116);

        // Save some initial blocks.
        let headers = mine_and_get_first_n_block_headers(rpc.clone(), db.clone(), num_blocks).await;

        let chain_state =
            HeaderChainProver::get_chain_state_from_height(&rpc, num_blocks, Network::Regtest)
                .await
                .unwrap();

        let mut expected_chain_state = ChainState::genesis_state();
        expected_chain_state.apply_block_headers(
            headers
                .iter()
                .map(|header| CircuitBlockHeader::from(*header))
                .collect::<Vec<_>>(),
        );

        expected_chain_state.block_hashes_mmr = MMRGuest::new();

        println!("Chain state: {chain_state:#?}");
        println!("Expected chain state: {expected_chain_state:#?}");

        assert_eq!(chain_state, expected_chain_state);
    }

    #[ignore = "This test requires env var at build time & testnet4, but it works, try it out"]
    #[tokio::test]
    #[serial_test::serial]
    async fn test_generate_chain_state_from_height_testnet4() {
        // set BITCOIN_NETWORK to testnet4
        std::env::set_var("BITCOIN_NETWORK", "testnet4");
        let rpc = ExtendedBitcoinRpc::connect(
            &clementine_config::BitcoinRpcConfig {
                url: "http://127.0.0.1:48332".to_string(),
                user: "admin".to_string().into(),
                password: "admin".to_string().into(),
            },
            clementine_config::FinalityDepth::MIN,
            None,
        )
        .await
        .unwrap();

        // randomly select a number of blocks from 12 to 2116
        let num_blocks: u64 = rand::rng().random_range(12..2116);

        // Save some initial blocks.
        let mut headers = Vec::new();
        for i in 0..=num_blocks {
            let hash = rpc.get_block_hash(i).await.unwrap();
            let header = rpc.get_block_header(&hash).await.unwrap();
            headers.push(header);
        }

        let chain_state =
            HeaderChainProver::get_chain_state_from_height(&rpc, num_blocks, Network::Testnet4)
                .await
                .unwrap();

        let mut expected_chain_state = ChainState::genesis_state();
        expected_chain_state.apply_block_headers(
            headers
                .iter()
                .map(|header| CircuitBlockHeader::from(*header))
                .collect::<Vec<_>>(),
        );

        expected_chain_state.block_hashes_mmr = MMRGuest::new();

        println!("Chain state: {chain_state:#?}");
        println!("Expected chain state: {expected_chain_state:#?}");

        assert_eq!(chain_state, expected_chain_state);
    }

    #[test]
    fn next_epoch_bits_matches_guest_retargets() {
        // Mainnet epochs from `DIFFICULTY_ADJUSTMENTS` in the header chain circuit tests:
        // capped at the maximum target, a normal retarget, clamped, and a recent retarget.
        for (start_time, end_time, bits, next_bits) in [
            (1231006505, 1233061996, 486604799, 486604799),
            (1261130161, 1262152739, 486604799, 486594666),
            (1279008237, 1279297671, 470131700, 469854461),
            (1728456399, 1729620194, 386076365, 386068776),
        ] {
            assert_eq!(
                super::next_epoch_bits(Network::Bitcoin, start_time, end_time, bits),
                next_bits
            );
        }
        // An epoch of exactly 14 days keeps the target on Citrea's signet.
        assert_eq!(
            super::next_epoch_bits(Network::Signet, 0, 60 * 24 * 14, 0x1d00ffff),
            0x1d00ffff
        );
    }

    #[tokio::test]
    async fn test_fetch_and_save_missing_blocks() {
        // test these functions:
        // save_block_infos_within_range
        // fetch_and_save_missing_blocks
        // get_block_info_from_hash_hcp
        // get_latest_proven_block_info_until_height
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let prover =
            HeaderChainProver::new(&config, rpc.clone(), Database::new(&config).await.unwrap())
                .await
                .unwrap();

        let current_height = rpc.get_block_count().await.unwrap();
        let current_hcp_height = prover
            .db
            .get_latest_finalized_block_height(None)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(current_height, current_hcp_height);

        fetch_and_save_missing_blocks(
            &prover.db,
            None,
            &rpc,
            config.protocol_paramset().genesis_height,
            current_height as u32 + 1,
        )
        .await
        .unwrap();

        let current_hcp_height = prover
            .db
            .get_latest_finalized_block_height(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current_height, current_hcp_height);

        let test_height = current_height as u32 / 2;

        let block_hash = rpc.get_block_hash(test_height as u64).await.unwrap();
        let block_info = prover
            .db
            .get_block_info_from_hash_hcp(None, block_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(block_info.2, test_height);

        let receipt_1 = prover.prove_till_hash(block_hash).await.unwrap();
        let latest_proven_block = prover
            .db
            .get_latest_proven_block_info_until_height(None, current_hcp_height as u32)
            .await
            .unwrap()
            .unwrap();

        let receipt_2 = prover.prove_till_hash(block_hash).await.unwrap();

        assert_eq!(receipt_1.0.journal, receipt_2.0.journal);

        assert_eq!(latest_proven_block.2, test_height as u64);
    }

    #[tokio::test]
    async fn new() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();

        let db = Database::new(&config).await.unwrap();
        let _should_not_panic = HeaderChainProver::new(&config, rpc, db.clone())
            .await
            .unwrap();
        assert!(db
            .get_latest_proven_block_info(None)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn assumption_above_genesis_persists_headers_for_mmr_proofs() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let prover =
            HeaderChainProver::new(&config, rpc.clone(), Database::new(&config).await.unwrap())
                .await
                .unwrap();

        mine_and_get_first_n_block_headers(rpc.clone(), prover.db.clone(), 2).await;
        let assumption_height = 2u32;
        let assumption_hash = rpc.get_block_hash(assumption_height.into()).await.unwrap();
        let (receipt, _) = prover.prove_till_hash(assumption_hash).await.unwrap();

        let assumption_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            assumption_file.path(),
            borsh::to_vec(&receipt).expect("assumption receipt should serialize"),
        )
        .unwrap();

        let mut assumption_config = config.clone();
        assumption_config.postgres.dbname = format!("{}_assumption", config.postgres.dbname);
        initialize_database(&assumption_config).await;
        assumption_config
            .operator_config_mut()
            .hcp
            .header_chain_proof_path = Some(assumption_file.path().to_path_buf());

        let assumption_prover = HeaderChainProver::new(
            &assumption_config,
            rpc.clone(),
            Database::new(&assumption_config).await.unwrap(),
        )
        .await
        .unwrap();
        let genesis_height = assumption_config.protocol_paramset().genesis_height;
        let stored = assumption_prover
            .db
            .get_block_info_from_range(None, genesis_height.into(), assumption_height.into())
            .await
            .unwrap();
        assert_eq!(
            stored.len(),
            (assumption_height - genesis_height + 1) as usize
        );

        let hcp: BlockHeaderCircuitOutput = borsh::from_slice(&receipt.journal.bytes).unwrap();
        assumption_prover
            .generate_mmr_inclusion_proof(None, &hcp, genesis_height)
            .await
            .expect("genesis header must be in the assumption MMR leaf sequence");
        assumption_prover
            .generate_mmr_inclusion_proof(None, &hcp, assumption_height)
            .await
            .expect("assumption tip header must be in the stored range");
    }

    #[tokio::test]
    async fn prove_a_block_from_database() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let prover =
            HeaderChainProver::new(&config, rpc.clone(), Database::new(&config).await.unwrap())
                .await
                .unwrap();

        // Set up the next non proven block.
        let height = 1;
        let hash = rpc.get_block_hash(height).await.unwrap();
        let genesis_hash = rpc.get_block_hash(0).await.unwrap();
        let (genesis_receipt, _) = prover.prove_till_hash(genesis_hash).await.unwrap();
        let block = rpc.get_block(&hash).await.unwrap();
        let header = block.header;
        prover
            .db
            .save_unproven_finalized_block(None, hash, header, height)
            .await
            .unwrap();

        let receipt = prover
            .prove_and_save_block(hash, vec![header], genesis_receipt)
            .await
            .unwrap();

        let (read_recipt, _) = prover.prove_till_hash(hash).await.unwrap();
        assert_eq!(receipt.journal, read_recipt.journal);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn prove_block_headers_genesis() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let prover =
            HeaderChainProver::new(&config, rpc.clone(), Database::new(&config).await.unwrap())
                .await
                .unwrap();
        let genesis_state = ChainState::genesis_state();

        let receipt = prover
            .prove_genesis_block(genesis_state, vec![])
            .await
            .unwrap();

        let output: BlockHeaderCircuitOutput = borsh::from_slice(&receipt.journal.bytes).unwrap();
        println!("Proof journal output: {output:?}");

        assert_eq!(output.chain_state.block_height, u32::MAX);
        assert_eq!(
            output.chain_state.best_block_hash,
            BlockHash::all_zeros().as_raw_hash().to_byte_array()
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn prove_block_headers_second() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let prover =
            HeaderChainProver::new(&config, rpc.clone(), Database::new(&config).await.unwrap())
                .await
                .unwrap();

        // Prove genesis block and get it's receipt.
        let genesis_state = ChainState::genesis_state();

        let receipt = prover
            .prove_genesis_block(genesis_state, vec![])
            .await
            .unwrap();

        let block_headers = mine_and_get_first_n_block_headers(rpc, prover.db.clone(), 3)
            .await
            .iter()
            .map(|header| CircuitBlockHeader::from(*header))
            .collect::<Vec<_>>();
        let receipt = prover
            .prove_block_headers(receipt, block_headers[0..2].to_vec())
            .await
            .unwrap();
        let output: BlockHeaderCircuitOutput = borsh::from_slice(&receipt.journal.bytes).unwrap();

        println!("Proof journal output: {output:?}");

        assert_eq!(output.chain_state.block_height, 1);
    }

    #[test]
    fn output_for_older_tip_is_rejected() {
        let genesis_state = ChainState::genesis_state();
        let header =
            CircuitBlockHeader::from(bitcoin::constants::genesis_block(Network::Regtest).header);
        let input = HeaderChainCircuitInput {
            method_id: [1; 8],
            prev_proof: HeaderChainPrevProofType::GenesisBlock(genesis_state.clone()),
            block_headers: vec![header.clone()],
        };
        let mut output = BlockHeaderCircuitOutput {
            method_id: input.method_id,
            genesis_state_hash: genesis_state.to_hash(),
            chain_state: genesis_state,
        };

        assert!(HeaderChainProver::check_output_matches_input(&input, &output).is_err());

        output.chain_state.block_height = 0;
        output.chain_state.best_block_hash = header.compute_block_hash();
        HeaderChainProver::check_output_matches_input(&input, &output).unwrap();
    }

    #[tokio::test]
    async fn prove_till_hash_intermediate_blocks() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();

        let prover = HeaderChainProver::new(&config, rpc.clone(), db.clone())
            .await
            .unwrap();
        mine_and_get_first_n_block_headers(rpc.clone(), db.clone(), 5).await;

        for i in (0..3).rev() {
            let hash = rpc.get_block_hash(i).await.unwrap();
            let (proof, _) = prover.prove_till_hash(hash).await.unwrap();
            let db_proof = db
                .get_block_proof_by_hash(None, hash)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(proof.journal, db_proof.journal);
        }
        let hash = rpc.get_block_hash(5).await.unwrap();
        let (proof, _) = prover.prove_till_hash(hash).await.unwrap();
        let db_proof = db
            .get_block_proof_by_hash(None, hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(proof.journal, db_proof.journal);
    }

    #[tokio::test]
    async fn prove_tip_from_genesis_without_stored_proof() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();

        let prover = HeaderChainProver::new(&config, rpc.clone(), db.clone())
            .await
            .unwrap();
        mine_and_get_first_n_block_headers(rpc.clone(), db.clone(), 3).await;
        let tip_height = db
            .get_latest_finalized_block_height(None)
            .await
            .unwrap()
            .unwrap();

        let tip = prover.finalized_tip_with_work().await.unwrap();
        assert_eq!(tip.height, tip_height);
        assert_eq!(prover.latest_proven_tip_with_work().await.unwrap(), None);

        let (output, _receipt) = prover.hcp_output_and_receipt(tip.hash).await.unwrap();
        assert_eq!(
            prover.latest_proven_tip_with_work().await.unwrap(),
            Some(tip)
        );
        assert_eq!(
            output.genesis_state_hash,
            config.protocol_paramset().genesis_chain_state_hash
        );
        assert_eq!(u64::from(output.chain_state.block_height), tip_height);
        assert_eq!(output.chain_state.total_work, tip.total_work);
        let latest_proof = db
            .get_latest_proven_block_info(None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest_proof.2, tip_height);
    }

    #[tokio::test]
    async fn header_chain_prover_new_with_existing_blocks() {
        let mut config = create_test_config_with_thread_name().await;
        let regtest = create_regtest_rpc(&mut config).await;
        let rpc = regtest.rpc().clone();
        let db = Database::new(&config).await.unwrap();

        let count = rpc.get_block_count().await.unwrap();
        for i in 1..count + 1 {
            let hash = rpc.get_block_hash(i).await.unwrap();
            let block = rpc.get_block(&hash).await.unwrap();

            db.save_unproven_finalized_block(None, block.block_hash(), block.header, i)
                .await
                .unwrap();
        }

        HeaderChainProver::new(&config, rpc, db).await.unwrap();
    }

    /// This function assumes there are no blocks or some contiguous blocks starting from 0 already in the table.
    /// Saves the block hashes and headers until given height(exclusive)
    /// as they are needed for spv and hcp proofs.
    async fn fetch_and_save_missing_blocks(
        db: &Database,
        mut dbtx: Option<crate::database::DatabaseTransaction<'_>>,
        rpc: &ExtendedBitcoinRpc,
        genesis_height: u32,
        until_height: u32,
    ) -> Result<(), clementine_errors::BridgeError> {
        if until_height == 0 {
            return Ok(());
        }
        let max_height = db
            .get_latest_finalized_block_height(dbtx.as_deref_mut())
            .await?;
        if let Some(max_height) = max_height {
            if max_height < until_height as u64 {
                super::save_block_infos_within_range(
                    db,
                    dbtx.as_deref_mut(),
                    rpc,
                    max_height as u32 + 1,
                    until_height - 1,
                )
                .await?;
            }
        } else {
            tracing::debug!("Saving blocks from start until {}", until_height);
            super::save_block_infos_within_range(db, dbtx, rpc, genesis_height, until_height - 1)
                .await?;
        }
        Ok(())
    }
}
