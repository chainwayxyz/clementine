//! Verifiable Secret Sharing Scheme (VSSS) with cut-and-choose over Argo garblings.

pub mod argo;
pub mod encryption;
pub mod gsv_vsss;
pub mod utils;

pub use crate::argo::{EvaluatorData, GarblerSecrets};
pub use crate::gsv_vsss::{
    Polynomial, PolynomialCommits, Secp256k1, ShareCommits, lagrange_interpolate_whole_polynomial,
};
pub use crate::utils::{KnownPoints, key_from_fr};
