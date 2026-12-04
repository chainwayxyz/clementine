use bitcoin::hashes::{ripemd160, Hash as _};
use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use super::structs::{
    CircuitWinternitzPublicKey, WatchtowerClaimWinternitzSignature, WatchtowerKickoffClaimProof,
    WatchtowerKickoffClaimWinternitzClaim,
};
use crate::{
    common::groth16::Groth16VerificationKey,
    watchtower_kickoff_claim::structs::WorkOnlyCircuitOutput,
};

const WINTERNITZ_LOG_D: u32 = 4;

pub fn winternitz_pubkey_commitment(pubkey: &CircuitWinternitzPublicKey) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for digit_pubkey in &pubkey.digit_pubkeys {
        hasher.update(digit_pubkey);
    }
    hasher.finalize().into()
}

pub fn verify_watchtower_claim_winternitz_signature(
    pubkey: &CircuitWinternitzPublicKey,
    signature: &WatchtowerClaimWinternitzSignature,
    watchtower_claim_signing_payload: &[u8],
) -> bool {
    let Some(message_n_bits) = watchtower_claim_signing_payload
        .len()
        .checked_mul(8)
        .and_then(|n_bits| u32::try_from(n_bits).ok())
    else {
        return false;
    };
    let params = winternitz::Parameters::new_by_bit_length(message_n_bits, WINTERNITZ_LOG_D);
    if pubkey.digit_pubkeys.len() != params.total_digit_len() as usize {
        return false;
    }
    if signature.digit_signatures.len() != pubkey.digit_pubkeys.len() {
        return false;
    }

    let digits = winternitz::message_digits(&params, watchtower_claim_signing_payload);
    signature
        .digit_signatures
        .iter()
        .zip(pubkey.digit_pubkeys.iter())
        .zip(digits.iter())
        .all(|((digit_signature, digit_pubkey), digit)| {
            verify_digit(&params, *digit_signature, *digit_pubkey, *digit)
        })
}

/// One Winternitz digit, matching `verify_digit` in the `winternitz` crate. SHA-256 uses `sha2`,
/// which the guest patches onto SP1's precompile. RIPEMD-160 stays in `bitcoin_hashes`.
fn verify_digit(
    params: &winternitz::Parameters,
    signature: [u8; 20],
    public_key: [u8; 20],
    digit: u32,
) -> bool {
    if digit > params.max_digit() {
        return false;
    }
    let mut hash = signature;
    for _ in digit..params.max_digit() {
        hash = hash160(&hash);
    }
    hash == public_key
}

fn hash160(data: &[u8; 20]) -> [u8; 20] {
    let sha256 = Sha256::digest(data);
    *ripemd160::Hash::hash(sha256.as_slice()).as_byte_array()
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct WatchtowerClaimWinternitzPayload {
    compressed_g16_proof: [u8; 128],
    kickoff_tx_id: [u8; 32],
    total_work: [u8; 16],
    block_height: u32,
}

impl WatchtowerClaimWinternitzPayload {
    pub fn from_watchtower_claim_proof(proof: &WatchtowerKickoffClaimProof) -> Self {
        Self {
            compressed_g16_proof: proof.compressed_g16_proof,
            total_work: proof.work_only_output.total_work,
            kickoff_tx_id: proof.winternitz_claim.kickoff_tx_id,
            block_height: proof.winternitz_claim.block_height,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("watchtower proof Winternitz payload serialization cannot fail")
    }

    pub fn from_bytes(payload: &[u8]) -> Result<Self, borsh::io::Error> {
        Self::try_from_slice(payload)
    }

    pub fn into_watchtower_claim_proof(
        self,
        groth16_key: Groth16VerificationKey,
    ) -> WatchtowerKickoffClaimProof {
        WatchtowerKickoffClaimProof {
            compressed_g16_proof: self.compressed_g16_proof,
            groth16_key,
            work_only_output: WorkOnlyCircuitOutput {
                total_work: self.total_work,
            },
            winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
                kickoff_tx_id: self.kickoff_tx_id,
                block_height: self.block_height,
            },
        }
    }
}

/// Signs a watchtower-claim payload with a secret key.
///
/// Test-only. Production signing uses actor Winternitz derivation.
#[cfg(any(test, feature = "test-utils"))]
pub fn sign_watchtower_claim_winternitz(
    secret_key: &[u8],
    watchtower_claim_signing_payload: &[u8],
) -> (
    CircuitWinternitzPublicKey,
    WatchtowerClaimWinternitzSignature,
) {
    let message_n_bits = watchtower_claim_signing_payload
        .len()
        .checked_mul(8)
        .and_then(|n_bits| u32::try_from(n_bits).ok())
        .expect("watchtower claim payload bit length fits in u32");
    let params = winternitz::Parameters::new_by_bit_length(message_n_bits, WINTERNITZ_LOG_D);
    let digits = winternitz::message_digits(&params, watchtower_claim_signing_payload);
    let secret_key = secret_key.to_vec();

    let mut digit_pubkeys = Vec::with_capacity(params.total_digit_len() as usize);
    let mut digit_signatures = Vec::with_capacity(params.total_digit_len() as usize);
    for (idx, digit) in digits.iter().enumerate() {
        digit_signatures.push(winternitz::digit_signature(&secret_key, idx as u32, *digit));
        digit_pubkeys.push(winternitz::digit_signature(
            &secret_key,
            idx as u32,
            params.max_digit(),
        ));
    }

    (
        CircuitWinternitzPublicKey { digit_pubkeys },
        WatchtowerClaimWinternitzSignature { digit_signatures },
    )
}

#[cfg(test)]
mod tests {
    use super::{
        sign_watchtower_claim_winternitz, verify_watchtower_claim_winternitz_signature,
        WatchtowerClaimWinternitzPayload,
    };
    use crate::{
        common::groth16::Groth16VerificationKey,
        operator_kickoff_challenge::structs::{
            WatchtowerKickoffClaimProof, WatchtowerKickoffClaimWinternitzClaim,
        },
        watchtower_kickoff_claim::structs::WorkOnlyCircuitOutput,
    };

    /// Pins the digit math, checksum and signing, so the circuit keeps verifying exactly the
    /// signatures watchtowers produce with the `winternitz` crate.
    #[test]
    fn winternitz_signature_of_a_claim_payload_is_pinned() {
        use sha2::{Digest, Sha256};

        let payload = WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(
            &WatchtowerKickoffClaimProof {
                compressed_g16_proof: [3; 128],
                groth16_key: Groth16VerificationKey::Production,
                work_only_output: WorkOnlyCircuitOutput {
                    total_work: [5; 16],
                },
                winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
                    kickoff_tx_id: [4; 32],
                    block_height: 10,
                },
            },
        )
        .to_bytes();
        let (pubkey, signature) =
            sign_watchtower_claim_winternitz(b"golden-winternitz-secret", &payload);

        let mut hasher = Sha256::new();
        for digit_signature in &signature.digit_signatures {
            hasher.update(digit_signature);
        }
        let signature_digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(pubkey.digit_pubkeys.len(), 364);
        assert_eq!(
            hex::encode(super::winternitz_pubkey_commitment(&pubkey)),
            "27b6780d45aa058ffb954ffdd734b5366aaeb57ea263b1080f396f64201ee3b8"
        );
        assert_eq!(
            hex::encode(signature_digest),
            "2c24086ae402f9ee2fc1e6cc42259eba351d94cda66dca5b8620990256fbc6bc"
        );
        assert!(verify_watchtower_claim_winternitz_signature(
            &pubkey, &signature, &payload
        ));
    }

    #[test]
    fn verifies_winternitz_signature_for_watchtower_claim_proof_payload() {
        let proof = WatchtowerKickoffClaimProof {
            compressed_g16_proof: [3; 128],
            groth16_key: Groth16VerificationKey::Production,
            work_only_output: WorkOnlyCircuitOutput {
                total_work: [5; 16],
            },
            winternitz_claim: WatchtowerKickoffClaimWinternitzClaim {
                kickoff_tx_id: [4; 32],
                block_height: 10,
            },
        };
        let message =
            WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(&proof).to_bytes();
        let (pubkey, signature) =
            sign_watchtower_claim_winternitz(b"test-winternitz-secret", &message);

        assert!(verify_watchtower_claim_winternitz_signature(
            &pubkey, &signature, &message
        ));
        assert!(!verify_watchtower_claim_winternitz_signature(
            &pubkey,
            &signature,
            &WatchtowerClaimWinternitzPayload::from_watchtower_claim_proof(
                &WatchtowerKickoffClaimProof {
                    compressed_g16_proof: [8; 128],
                    groth16_key: proof.groth16_key,
                    work_only_output: proof.work_only_output.clone(),
                    winternitz_claim: proof.winternitz_claim.clone(),
                },
            )
            .to_bytes()
        ));
    }
}
