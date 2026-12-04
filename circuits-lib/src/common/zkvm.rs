//! # ZkVM Module
//! This module defines the `ZkvmGuest` trait for reading from the host, committing data and
//! verifying proofs. The `SP1Guest` struct implements it for the SP1 zkVM.

/// This module defines the traits and structures for zkVM guest and host interactions for convenience.
pub trait ZkvmGuest {
    fn read_from_host<T: borsh::BorshDeserialize>(&self) -> T;
    fn commit<T: borsh::BorshSerialize>(&self, item: &T);
    /// Asserts that `journal` is the output of a proven run of the program with recursion key
    /// `program`. The host must supply a compressed proof of it, or proving fails.
    fn verify(&self, program: [u32; 8], journal: &[u8]);
}

#[cfg(target_os = "zkvm")]
#[derive(Debug, Clone, Default)]
pub struct SP1Guest;

#[cfg(target_os = "zkvm")]
impl ZkvmGuest for SP1Guest {
    /// This uses little endianness in the items it deserializes
    fn read_from_host<T: borsh::BorshDeserialize>(&self) -> T {
        borsh::from_slice(&sp1_zkvm::io::read_vec()).expect("Failed to deserialize input from host")
    }

    /// This uses little endianness in the items it serializes
    fn commit<T: borsh::BorshSerialize>(&self, item: &T) {
        sp1_zkvm::io::commit_slice(
            &borsh::to_vec(item).expect("Serialization to vec is infallible"),
        );
    }

    fn verify(&self, program: [u32; 8], journal: &[u8]) {
        use sha2::{Digest, Sha256};
        sp1_zkvm::lib::verify::verify_sp1_proof(&program, &Sha256::digest(journal).into());
    }
}
