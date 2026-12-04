//! Persisted entropy and source-bound secret derivation for garbled setup.

use bitcoin::key::Keypair;
use bitcoin::{consensus::encode, secp256k1::SecretKey, OutPoint};
use borsh::BorshSerialize;
use clementine_errors::BridgeError;
use clementine_primitives::SECP;
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use rand010::rngs::ChaCha20Rng;
use sha2::Sha256;
use vsss::GarblerSecrets;

use crate::config::protocol::ProtocolParamset;
use crate::garbled_setup::params::garbled_setup_params;
use crate::garbled_setup::protocol::Digest;

const SETUP_ROOT_PURPOSE: &str = "garbled-setup/root/v2";
/// Operator: the Argo instance seeds and VSSS polynomials.
pub(crate) const GARBLER_SECRETS_PURPOSE: &str = "garbled-setup/garbler-secrets/v3";
/// Watchtower: the hidden instances.
pub(crate) const CHALLENGE_PURPOSE: &str = "garbled-setup/challenge/v1";
/// Watchtower: the per-setup key of the Assert adaptor pre-signatures.
const ASSERT_ADAPTOR_KEY_PURPOSE: &str = "garbled-setup/assert-adaptor-key/v1";
/// Watchtower: the nonce key of each Assert adaptor pre-signature.
const ASSERT_ADAPTOR_NONCE_PURPOSE: &str = "garbled-setup/assert-adaptor-nonce/v1";

#[derive(Debug, thiserror::Error)]
pub(crate) enum SetupSecretError {
    #[error("source-bound setup KDF failed")]
    Kdf,
    #[error("setup secret derivation context serialization failed: {0}")]
    Serialize(std::io::Error),
}

/// Random entropy persisted when a setup source is accepted.
#[derive(Clone, Copy)]
pub(crate) struct PersistedSetupEntropy(Digest);

impl PersistedSetupEntropy {
    pub(crate) fn generate() -> Result<Self, BridgeError> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|err| eyre::eyre!("failed to generate garbled setup entropy: {err}"))?;
        Ok(Self(bytes))
    }

    pub(crate) const fn from_bytes(bytes: Digest) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &Digest {
        &self.0
    }
}

/// In-memory master key derived from the actor secret, persisted entropy, and source.
#[derive(Clone)]
pub(crate) struct GarbledSetupSecretRoot {
    bytes: Digest,
}

#[derive(BorshSerialize)]
struct SetupSecretDerivationContext {
    purpose: String,
    context: Vec<u8>,
}

impl GarbledSetupSecretRoot {
    pub(crate) fn derive(
        signer_secret: &SecretKey,
        entropy: &PersistedSetupEntropy,
        source_outpoint: &OutPoint,
    ) -> Result<Self, SetupSecretError> {
        let mut info = SETUP_ROOT_PURPOSE.as_bytes().to_vec();
        info.extend(encode::serialize(source_outpoint));
        let mut bytes = [0u8; 32];
        Hkdf::<Sha256>::new(Some(entropy.as_bytes()), &signer_secret.secret_bytes())
            .expand(&info, &mut bytes)
            .map_err(|_| SetupSecretError::Kdf)?;
        Ok(Self { bytes })
    }

    fn derive_bytes(
        &self,
        purpose: &'static str,
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), SetupSecretError> {
        let context = SetupSecretDerivationContext {
            purpose: purpose.to_owned(),
            context: context.to_vec(),
        };
        let info = borsh::to_vec(&context).map_err(SetupSecretError::Serialize)?;
        Hkdf::<Sha256>::new(None, &self.bytes)
            .expand(&info, output)
            .map_err(|_| SetupSecretError::Kdf)
    }

    pub(crate) fn derive_digest(&self, purpose: &'static str) -> Result<Digest, SetupSecretError> {
        self.derive_digest_with_context(purpose, &[])
    }

    pub(crate) fn derive_digest_with_context(
        &self,
        purpose: &'static str,
        context: &[u8],
    ) -> Result<Digest, SetupSecretError> {
        let mut output = [0u8; 32];
        self.derive_bytes(purpose, context, &mut output)?;
        Ok(output)
    }

    pub(crate) fn derive_stream(
        &self,
        purpose: &'static str,
    ) -> Result<DeterministicSetupStream, SetupSecretError> {
        Ok(DeterministicSetupStream::from_seed(
            self.derive_digest(purpose)?,
        ))
    }

    /// The operator's garbler secrets. Setup and Assert regenerate the same secrets from the root.
    pub(crate) fn operator_garbler_secrets(
        &self,
        paramset: &ProtocolParamset,
    ) -> Result<GarblerSecrets, BridgeError> {
        let mut garbler_stream = self.derive_stream(GARBLER_SECRETS_PURPOSE).map_err(|err| {
            BridgeError::from(eyre::eyre!("setup garbler stream derivation failed: {err}"))
        })?;
        let params = garbled_setup_params(paramset)?;
        Ok(GarblerSecrets::new(
            params.cut_count,
            params.hidden_count(),
            &mut garbler_stream,
        ))
    }

    /// The watchtower's per-setup key for the Assert adaptor pre-signatures.
    pub(crate) fn assert_adaptor_keypair(&self) -> Result<Keypair, SetupSecretError> {
        for counter in 0u32.. {
            let bytes = self
                .derive_digest_with_context(ASSERT_ADAPTOR_KEY_PURPOSE, &counter.to_le_bytes())?;
            if let Ok(secret) = SecretKey::from_slice(&bytes) {
                return Ok(Keypair::from_secret_key(&SECP, &secret));
            }
        }
        unreachable!("countered KDF must eventually produce a valid secret key")
    }

    /// The nonce key of the pre-signature for Assert row `row` with value `value`.
    pub(crate) fn assert_adaptor_nonce_key(
        &self,
        row: usize,
        value: u8,
    ) -> Result<Digest, SetupSecretError> {
        let mut context = (row as u64).to_le_bytes().to_vec();
        context.push(value);
        self.derive_digest_with_context(ASSERT_ADAPTOR_NONCE_PURPOSE, &context)
    }
}

pub(crate) struct DeterministicSetupStream {
    rng: ChaCha20Rng,
}

impl DeterministicSetupStream {
    fn from_seed(seed: Digest) -> Self {
        Self {
            rng: rand010::SeedableRng::from_seed(seed),
        }
    }
}

impl RngCore for DeterministicSetupStream {
    fn next_u32(&mut self) -> u32 {
        rand010::Rng::next_u32(&mut self.rng)
    }

    fn next_u64(&mut self) -> u64 {
        rand010::Rng::next_u64(&mut self.rng)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand010::Rng::fill_bytes(&mut self.rng, dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        rand010::Rng::fill_bytes(&mut self.rng, dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicSetupStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use bitcoin::Txid;

    fn source(seed: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([seed; 32]),
            vout: 0,
        }
    }

    fn secret(seed: u8) -> SecretKey {
        SecretKey::from_slice(&[seed; 32]).unwrap()
    }

    #[test]
    fn root_depends_on_entropy_signer_and_source() {
        let base = GarbledSetupSecretRoot::derive(
            &secret(1),
            &PersistedSetupEntropy::from_bytes([2; 32]),
            &source(3),
        )
        .unwrap()
        .derive_digest(CHALLENGE_PURPOSE)
        .unwrap();

        for root in [
            GarbledSetupSecretRoot::derive(
                &secret(9),
                &PersistedSetupEntropy::from_bytes([2; 32]),
                &source(3),
            ),
            GarbledSetupSecretRoot::derive(
                &secret(1),
                &PersistedSetupEntropy::from_bytes([9; 32]),
                &source(3),
            ),
            GarbledSetupSecretRoot::derive(
                &secret(1),
                &PersistedSetupEntropy::from_bytes([2; 32]),
                &source(9),
            ),
        ] {
            assert_ne!(
                base,
                root.unwrap().derive_digest(CHALLENGE_PURPOSE).unwrap()
            );
        }
    }
}
