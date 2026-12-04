//! Clementine bindings for the Argo cut-and-choose setup (`vsss::argo`).
//!
//! The operator garbles its own Argo instances; the watchtower evaluates them.

use super::codec;
use crate::config::protocol::ProtocolParamset;
use crate::config::SecurityCouncil;
use crate::protocol::tx::assert_tx::DisproveHash;
use crate::protocol::tx::circuit_generated::challenge_path_source_unspent_for_keys;
use crate::protocol::tx::post_challenge::{ASSERT_ROW_COUNT, ASSERT_ROW_VALUES};
use crate::protocol::{ChallengePathBuildData, ChallengePathParticipantData};
use ark_bn254::{Bn254, Fr as BnFr};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::VerifyingKey;
use ark_secp256k1::{Fr as SecpFr, Projective};
use bitcoin::{
    secp256k1::{PublicKey, SecretKey, XOnlyPublicKey},
    OutPoint, TxOut, Txid,
};
use borsh::{BorshDeserialize, BorshSerialize};
use clementine_errors::BridgeError;
use clementine_primitives::UTXO;
use rand::{CryptoRng, RngCore};
use sha2::{Digest as _, Sha256};
use std::{ops::Deref, str::FromStr};
use vsss::argo::{Commitment, Response, ScriptData, Statement};
use vsss::{EvaluatorData, GarblerSecrets};

pub type Digest = [u8; 32];
pub type Scalar = SecpFr;

#[derive(Debug, thiserror::Error)]
pub enum GarbledSetupProtocolError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("invalid session context: {0}")]
    InvalidSessionContext(String),
    #[error("commitment params do not match session params")]
    SessionParamsMismatch,
    #[error("challenge index {index} is outside committed circuit set")]
    ChallengeIndexOutOfRange { index: usize },
    #[error("duplicate challenge index {index}")]
    DuplicateChallengeIndex { index: usize },
    #[error("challenge must hide exactly the hidden instance count")]
    InvalidOpeningPartition,
    #[error("invalid adaptor point")]
    InvalidAdaptorPoint,
    #[error("invalid secp256k1 secret scalar")]
    InvalidSecretScalar,
    #[error("vsss verification error: {0}")]
    Vsss(String),
}

#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize)]
pub struct GarbledSetupParams {
    pub artifact_format_version: u16,
    #[borsh(serialize_with = "codec::usize_as_u32::serialize")]
    pub circuit_count: usize,
    #[borsh(serialize_with = "codec::usize_as_u32::serialize")]
    pub cut_count: usize,
}

impl GarbledSetupParams {
    pub fn new(circuit_count: usize, cut_count: usize) -> Result<Self, GarbledSetupProtocolError> {
        if circuit_count == 0 || cut_count == 0 || cut_count >= circuit_count {
            return Err(GarbledSetupProtocolError::InvalidParams(
                "circuit_count must be greater than cut_count > 0".into(),
            ));
        }
        Ok(Self {
            artifact_format_version: vsss::argo::ARTIFACT_FORMAT_VERSION,
            circuit_count,
            cut_count,
        })
    }

    pub fn hidden_count(&self) -> usize {
        self.circuit_count - self.cut_count
    }
}

/// Deserialization validates decoded params instead of accepting impossible counts.
impl BorshDeserialize for GarbledSetupParams {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let version = u16::deserialize_reader(reader)?;
        if version != vsss::argo::ARTIFACT_FORMAT_VERSION {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unsupported Argo artifact format {version}"),
            ));
        }
        let circuit_count = codec::usize_as_u32::deserialize(reader)?;
        let cut_count = codec::usize_as_u32::deserialize(reader)?;
        Self::new(circuit_count, cut_count)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))
    }
}

/// One operator/watchtower setup. Borsh-encoded as the `Start` body, so the
/// field order is wire format.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct GarbledSetupIdentity {
    #[borsh(
        serialize_with = "codec::xonly_public_key::serialize",
        deserialize_with = "codec::xonly_public_key::deserialize"
    )]
    pub operator_xonly_pk: XOnlyPublicKey,
    #[borsh(
        serialize_with = "codec::xonly_public_key::serialize",
        deserialize_with = "codec::xonly_public_key::deserialize"
    )]
    pub watchtower_xonly_pk: XOnlyPublicKey,
    pub bridge_version: u16,
    #[borsh(
        serialize_with = "codec::outpoint::serialize",
        deserialize_with = "codec::outpoint::deserialize"
    )]
    pub operator_collateral_outpoint: OutPoint,
    pub security_council: SecurityCouncil,
}

impl GarbledSetupIdentity {
    pub fn new(
        bridge_version: u16,
        operator_xonly_pk: XOnlyPublicKey,
        watchtower_xonly_pk: XOnlyPublicKey,
        operator_collateral_outpoint: OutPoint,
        security_council: SecurityCouncil,
    ) -> Self {
        Self {
            bridge_version,
            operator_xonly_pk,
            watchtower_xonly_pk,
            operator_collateral_outpoint,
            security_council,
        }
    }

    pub fn with_source(&self, source_outpoint: OutPoint) -> SourceBoundGarbledSetup {
        SourceBoundGarbledSetup {
            identity: self.clone(),
            source_outpoint,
        }
    }

    pub fn xonly_pk(&self, role: GarbledSetupParticipantRole) -> XOnlyPublicKey {
        match role {
            GarbledSetupParticipantRole::Operator => self.operator_xonly_pk,
            GarbledSetupParticipantRole::Watchtower => self.watchtower_xonly_pk,
        }
    }

    pub fn source_script_txout(&self, value: bitcoin::Amount) -> TxOut {
        challenge_path_source_unspent_for_keys(
            value,
            self.bridge_version,
            self.operator_collateral_outpoint,
            self.operator_xonly_pk,
            self.watchtower_xonly_pk,
            &self.security_council,
        )
        .txout
    }

    pub fn to_challenge_path_build_data(
        &self,
        source_utxo: UTXO,
        watchtower_challenge_winternitz_pk: winternitz::PublicKey,
        assert_adaptor_key: Option<XOnlyPublicKey>,
        disprove_hashes: Vec<DisproveHash>,
        burn_seed: Option<Digest>,
    ) -> ChallengePathBuildData {
        ChallengePathBuildData::new(
            self.bridge_version,
            ChallengePathParticipantData {
                xonly_pk: self.operator_xonly_pk,
            },
            ChallengePathParticipantData {
                xonly_pk: self.watchtower_xonly_pk,
            },
            self.operator_collateral_outpoint,
            source_utxo,
            self.security_council.clone(),
            watchtower_challenge_winternitz_pk,
            assert_adaptor_key,
            disprove_hashes,
            burn_seed,
        )
    }
}

#[derive(Clone, Debug)]
pub struct SourceBoundGarbledSetup {
    pub identity: GarbledSetupIdentity,
    pub source_outpoint: OutPoint,
}

impl SourceBoundGarbledSetup {
    pub fn bridge_version(&self) -> u16 {
        self.identity.bridge_version
    }

    pub fn source_utxo(&self, paramset: &'static ProtocolParamset) -> UTXO {
        UTXO {
            outpoint: self.source_outpoint,
            txout: self
                .identity
                .source_script_txout(paramset.challenge_source_utxo_value),
        }
    }

    /// What building `CircuitGenerated` needs. Its challenge connector commits to the watchtower's
    /// Winternitz key, so the txid is only known once the watchtower sends its setup keys.
    pub fn to_circuit_generated_build_data(
        &self,
        paramset: &'static ProtocolParamset,
        watchtower_challenge_winternitz_pk: &winternitz::PublicKey,
    ) -> ChallengePathBuildData {
        self.identity.to_challenge_path_build_data(
            self.source_utxo(paramset),
            watchtower_challenge_winternitz_pk.clone(),
            None,
            Vec::new(),
            None,
        )
    }

    pub fn expected_circuit_generated_txid(
        &self,
        paramset: &'static ProtocolParamset,
        watchtower_challenge_winternitz_pk: &winternitz::PublicKey,
    ) -> Result<Txid, BridgeError> {
        self.to_circuit_generated_build_data(paramset, watchtower_challenge_winternitz_pk)
            .expected_circuit_generated_txid(paramset)
    }
}

impl Deref for SourceBoundGarbledSetup {
    type Target = GarbledSetupIdentity;

    fn deref(&self) -> &Self::Target {
        &self.identity
    }
}

/// Groth16 verification data bound into a full garbled setup session.
#[derive(Clone, Debug)]
pub struct GarbledSetupProofInputs {
    pub groth16_verifying_key: VerifyingKey<Bn254>,
    pub public_inputs: Vec<BnFr>,
}

/// Which side of the garbled setup this node plays.
///
/// The operator garbles; the watchtower evaluates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GarbledSetupParticipantRole {
    Operator,
    Watchtower,
}

impl GarbledSetupParticipantRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Watchtower => "watchtower",
        }
    }

    pub fn peer(self) -> Self {
        match self {
            Self::Operator => Self::Watchtower,
            Self::Watchtower => Self::Operator,
        }
    }
}

impl FromStr for GarbledSetupParticipantRole {
    type Err = BridgeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "operator" => Self::Operator,
            "watchtower" => Self::Watchtower,
            other => {
                return Err(BridgeError::from(eyre::eyre!(
                    "unknown garbled setup participant role {other}"
                )));
            }
        })
    }
}

#[derive(Clone, Debug)]
pub struct GarbledSetupCryptoSession {
    /// The operator's Groth16 statement, with the public inputs fixed.
    pub statement: Statement,
    pub params: GarbledSetupParams,
}

impl GarbledSetupCryptoSession {
    /// Builds the Argo statement for the operator's proof.
    pub fn new(
        params: GarbledSetupParams,
        proof_inputs: GarbledSetupProofInputs,
    ) -> Result<Self, GarbledSetupProtocolError> {
        let statement = Statement::new(
            &proof_inputs.groth16_verifying_key,
            &proof_inputs.public_inputs,
        )
        .map_err(|err| GarbledSetupProtocolError::InvalidSessionContext(err.to_string()))?;
        Ok(Self { statement, params })
    }
}

/// The operator's commitment to its garbling (setup Step 5).
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct GarbledSetupCommitment {
    pub params: GarbledSetupParams,
    #[borsh(
        serialize_with = "codec::canonical::serialize",
        deserialize_with = "codec::canonical::deserialize"
    )]
    pub commitment: Commitment,
}

const BURN_SEED_DOMAIN: &[u8] = b"garbled-setup/burn-seed/v1";

impl GarbledSetupCommitment {
    /// The setup's burn seed: a hash of this commitment. The operator garbles from its own secret
    /// root before the watchtower challenges, so the watchtower cannot steer the seed.
    pub fn burn_seed(&self) -> Result<Digest, BridgeError> {
        let mut hasher = Sha256::new();
        hasher.update(BURN_SEED_DOMAIN);
        hasher.update(borsh::to_vec(self).map_err(|_| BridgeError::BorshError)?);
        Ok(hasher.finalize().into())
    }
}

/// The watchtower's choice of hidden instances (setup Step 6a).
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct GarbledSetupChallenge {
    pub hidden_indices: Vec<u32>,
}

impl GarbledSetupChallenge {
    pub fn new(
        params: &GarbledSetupParams,
        hidden_indices: Vec<u32>,
    ) -> Result<Self, GarbledSetupProtocolError> {
        let challenge = Self { hidden_indices };
        challenge.validate(params)?;
        Ok(challenge)
    }

    /// Checks the hidden indices against `params`: exactly `hidden_count` of them, in range and
    /// unique.
    ///
    /// The operator calls it in [`GarbledSetupGarbler::open_challenge`].
    pub fn validate(&self, params: &GarbledSetupParams) -> Result<(), GarbledSetupProtocolError> {
        if self.hidden_indices.len() != params.hidden_count() {
            return Err(GarbledSetupProtocolError::InvalidOpeningPartition);
        }
        let mut seen = std::collections::BTreeSet::new();
        for &index in &self.hidden_indices {
            let index = index as usize;
            if index >= params.circuit_count {
                return Err(GarbledSetupProtocolError::ChallengeIndexOutOfRange { index });
            }
            if !seen.insert(index) {
                return Err(GarbledSetupProtocolError::DuplicateChallengeIndex { index });
            }
        }
        Ok(())
    }

    pub fn random<R: CryptoRng + RngCore>(
        params: &GarbledSetupParams,
        rng: &mut R,
    ) -> Result<Self, GarbledSetupProtocolError> {
        use rand::seq::SliceRandom;
        let mut ids = (0..params.circuit_count).collect::<Vec<_>>();
        ids.shuffle(rng);
        ids.truncate(params.hidden_count());
        ids.sort_unstable();
        let ids = ids
            .into_iter()
            .map(|id| {
                u32::try_from(id).map_err(|_| {
                    GarbledSetupProtocolError::InvalidParams(
                        "challenge index does not fit in u32".to_owned(),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(params, ids)
    }

    /// The hidden ids in increasing order, as `vsss::argo` takes them.
    fn hidden_ids(&self) -> Vec<usize> {
        let mut ids: Vec<usize> = self
            .hidden_indices
            .iter()
            .map(|&index| index as usize)
            .collect();
        ids.sort_unstable();
        ids
    }
}

/// The operator's opening of the non-hidden instances (setup Step 6b).
#[derive(Clone, Debug, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct GarbledSetupResponse {
    #[borsh(
        serialize_with = "codec::canonical::serialize",
        deserialize_with = "codec::canonical::deserialize"
    )]
    pub response: Response,
}

/// The public garbling data that the challenge-path scripts use. Both parties derive the same
/// value after Step 6b.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarbledSetupScriptData {
    /// `adaptor_points[r][v] = P[r][v](0) * G`: the adaptor point for row `r` with value `v`.
    pub adaptor_points: Vec<Vec<PublicKey>>,
    /// One Disprove leaf hash per hidden instance, in hidden-id order.
    pub disprove_hashes: Vec<DisproveHash>,
}

impl GarbledSetupScriptData {
    fn from_vsss(script_data: ScriptData) -> Result<Self, GarbledSetupProtocolError> {
        if script_data.adaptor_points.len() != ASSERT_ROW_COUNT
            || script_data
                .adaptor_points
                .iter()
                .any(|row| row.len() != ASSERT_ROW_VALUES)
        {
            return Err(GarbledSetupProtocolError::InvalidAdaptorPoint);
        }
        Ok(Self {
            adaptor_points: script_data
                .adaptor_points
                .iter()
                .map(|row| row.iter().map(public_key_from_projective).collect())
                .collect::<Result<_, _>>()?,
            disprove_hashes: script_data.disprove_hashes,
        })
    }
}

/// The operator side of the setup: it garbles.
pub struct GarbledSetupGarbler {
    session: GarbledSetupCryptoSession,
    secrets: GarblerSecrets,
    commit_msg: GarbledSetupCommitment,
}

impl GarbledSetupGarbler {
    /// Samples the garbler secrets from `rng` and commits to them.
    pub fn setup<R: CryptoRng + RngCore>(session: GarbledSetupCryptoSession, rng: &mut R) -> Self {
        let secrets =
            GarblerSecrets::new(session.params.cut_count, session.params.hidden_count(), rng);
        let commit_msg = GarbledSetupCommitment {
            params: session.params.clone(),
            commitment: secrets.commit(&session.statement),
        };
        Self {
            session,
            secrets,
            commit_msg,
        }
    }

    pub fn commit_msg(&self) -> &GarbledSetupCommitment {
        &self.commit_msg
    }

    /// Opens the instances the watchtower did not hide, and returns the script data from the
    /// operator's own commitment and response. It does not verify its own garbling.
    pub fn open_challenge(
        &self,
        challenge: &GarbledSetupChallenge,
    ) -> Result<(GarbledSetupResponse, GarbledSetupScriptData), GarbledSetupProtocolError> {
        challenge.validate(&self.session.params)?;
        let response = self
            .secrets
            .open(&self.session.statement, &challenge.hidden_ids())
            .map_err(GarbledSetupProtocolError::Vsss)?;
        let script_data = GarbledSetupScriptData::from_vsss(ScriptData::new(
            &self.commit_msg.commitment,
            &response,
        ))?;
        Ok((GarbledSetupResponse { response }, script_data))
    }
}

/// The watchtower side of the setup: it evaluates.
pub struct GarbledSetupEvaluator {
    session: GarbledSetupCryptoSession,
    commit_msg: GarbledSetupCommitment,
}

impl GarbledSetupEvaluator {
    /// Accepts the operator's commitment if it is for this session. The full check is in
    /// [`Self::verify_response`].
    pub fn new(
        session: GarbledSetupCryptoSession,
        commit_msg: GarbledSetupCommitment,
    ) -> Result<Self, GarbledSetupProtocolError> {
        if commit_msg.params != session.params {
            return Err(GarbledSetupProtocolError::SessionParamsMismatch);
        }
        let instance_count = commit_msg.commitment.instance_commitments.len();
        if instance_count != session.params.circuit_count {
            return Err(GarbledSetupProtocolError::InvalidParams(format!(
                "commitment has {instance_count} instances, expected {}",
                session.params.circuit_count
            )));
        }
        Ok(Self {
            session,
            commit_msg,
        })
    }

    pub fn random_challenge<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
    ) -> Result<GarbledSetupChallenge, GarbledSetupProtocolError> {
        GarbledSetupChallenge::random(&self.session.params, rng)
    }

    /// Checks the operator's commitment and response completely (see
    /// [`EvaluatorData::verify`]). The check draws its random weights from the OS.
    pub fn verify_response(
        &self,
        challenge: &GarbledSetupChallenge,
        response: GarbledSetupResponse,
    ) -> Result<(EvaluatorData, GarbledSetupScriptData), GarbledSetupProtocolError> {
        challenge.validate(&self.session.params)?;
        let (evaluator_data, script_data) = EvaluatorData::verify(
            &self.session.statement,
            &self.commit_msg.commitment,
            &challenge.hidden_ids(),
            response.response,
            &mut rand::rngs::OsRng,
        )
        .map_err(GarbledSetupProtocolError::Vsss)?;
        Ok((
            evaluator_data,
            GarbledSetupScriptData::from_vsss(script_data)?,
        ))
    }
}

/// A secp256k1 scalar as a secret key. Zero is not a valid key.
pub fn secret_key_from_scalar(scalar: Scalar) -> Result<SecretKey, GarbledSetupProtocolError> {
    SecretKey::from_slice(&scalar_to_be_bytes(scalar))
        .map_err(|_| GarbledSetupProtocolError::InvalidSecretScalar)
}

/// A secret key as a secp256k1 scalar.
pub fn scalar_from_secret_key(secret: &SecretKey) -> Scalar {
    Scalar::from_be_bytes_mod_order(&secret.secret_bytes())
}

pub fn scalar_to_be_bytes(scalar: Scalar) -> [u8; 32] {
    let bytes = scalar.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let start = out.len().saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[bytes.len().saturating_sub(32)..]);
    out
}

fn public_key_from_projective(point: &Projective) -> Result<PublicKey, GarbledSetupProtocolError> {
    let affine = point.into_affine();
    let (x, y) = affine
        .xy()
        .ok_or(GarbledSetupProtocolError::InvalidAdaptorPoint)?;
    let mut bytes = [0u8; 33];
    bytes[0] = if y.into_bigint().is_odd() { 0x03 } else { 0x02 };
    let x_bytes = x.into_bigint().to_bytes_be();
    let start = 33usize.saturating_sub(x_bytes.len());
    bytes[start..].copy_from_slice(&x_bytes[x_bytes.len().saturating_sub(32)..]);
    PublicKey::from_slice(&bytes).map_err(|_| GarbledSetupProtocolError::InvalidAdaptorPoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::garbled_setup::test_helpers;

    #[test]
    fn selective_params_reject_other_artifact_formats() {
        let params = GarbledSetupParams::new(4, 2).unwrap();
        let bytes = borsh::to_vec(&params).unwrap();
        assert_eq!(
            borsh::from_slice::<GarbledSetupParams>(&bytes).unwrap(),
            params
        );
        for version in [0u16, 1, 2, 4, u16::MAX] {
            let mut invalid = bytes.clone();
            invalid[..2].copy_from_slice(&version.to_le_bytes());
            assert!(borsh::from_slice::<GarbledSetupParams>(&invalid).is_err());
        }
        assert!(borsh::from_slice::<GarbledSetupParams>(&bytes[2..]).is_err());
    }
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn evaluator_rejects_commitments_for_another_instance_count() {
        let session =
            test_helpers::setup_session_context(&test_helpers::actor(1), &test_helpers::actor(2));
        let garbler = GarbledSetupGarbler::setup(session.clone(), &mut StdRng::seed_from_u64(42));
        let mut commitment = garbler.commit_msg().clone();
        commitment.commitment.instance_commitments.pop();

        assert!(matches!(
            GarbledSetupEvaluator::new(session, commitment),
            Err(GarbledSetupProtocolError::InvalidParams(_))
        ));
    }

    #[test]
    fn scalar_and_secret_key_round_trip() {
        let secret = SecretKey::from_slice(&[7; 32]).unwrap();
        let scalar = scalar_from_secret_key(&secret);
        assert_eq!(secret_key_from_scalar(scalar).unwrap(), secret);
        assert!(matches!(
            secret_key_from_scalar(Scalar::from(0u64)),
            Err(GarbledSetupProtocolError::InvalidSecretScalar)
        ));
    }
}
