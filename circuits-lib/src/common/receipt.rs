//! Proofs that guests verify with SP1 recursion: header chain proofs and Citrea's light
//! client proofs. The Borsh layout of [`Receipt`] matches Citrea's SP1 proof envelope, so
//! light client proofs decode directly.

use borsh::{BorshDeserialize, BorshSerialize};

/// A compressed SP1 proof.
#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct CompressedProof {
    /// Recursion key of the proven program (`vk.hash_u32()`).
    pub native_vkey: [u32; 8],
    /// Bincode-encoded `SP1Proof::Compressed`.
    pub proof: Vec<u8>,
    /// Bincode-encoded `SP1VerifyingKey`.
    pub vkey: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Proof {
    /// Execution without a proof, labeled with the recursion key (`vk.hash_u32()`) of the
    /// executed program. Accepted only off mainnet.
    Mock {
        program: [u32; 8],
    } = 1,
    Compressed(CompressedProof) = 3,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct Journal {
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, BorshDeserialize, BorshSerialize)]
pub struct Receipt {
    pub inner: Proof,
    pub journal: Journal,
}

impl Receipt {
    /// An unproven receipt of an executed program.
    pub fn mock(program: [u32; 8], journal: Vec<u8>) -> Self {
        Self {
            inner: Proof::Mock { program },
            journal: Journal { bytes: journal },
        }
    }

    pub fn is_mock(&self) -> bool {
        matches!(self.inner, Proof::Mock { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_layout_matches_citrea() {
        let mut receipt = Receipt::mock([7; 8], vec![1, 2, 3]);
        let wire = borsh::to_vec(&receipt).unwrap();
        assert_eq!(wire[0], 1);
        assert_eq!(&wire[1..33], &[7, 0, 0, 0].repeat(8));
        assert_eq!(&wire[33..], &[3, 0, 0, 0, 1, 2, 3]);

        receipt.inner = Proof::Compressed(CompressedProof {
            native_vkey: [9; 8],
            proof: vec![1],
            vkey: vec![2],
        });
        let wire = borsh::to_vec(&receipt).unwrap();
        assert_eq!(wire[0], 3);
        assert_eq!(&wire[1..5], &[9, 0, 0, 0]);
        assert_eq!(borsh::from_slice::<Receipt>(&wire).unwrap(), receipt);
    }
}
