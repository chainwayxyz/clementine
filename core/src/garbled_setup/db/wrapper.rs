//! Database wrappers of garbled-setup types.

use crate::database::wrapper::impl_bytea_wrapper_custom;
use crate::garbled_setup::setup_signatures::OrdinarySignatureShare;
use borsh::BorshDeserialize;
use sqlx::{
    error::BoxDynError,
    postgres::{PgArgumentBuffer, PgValueRef},
    Decode, Encode, Postgres,
};

impl_bytea_wrapper_custom!(
    ChallengePathSignaturesDB,
    Vec<OrdinarySignatureShare>,
    |signatures: &Vec<OrdinarySignatureShare>| {
        borsh::to_vec(signatures).expect("OrdinarySignatureShare borsh encode")
    },
    |x: &[u8]| -> Result<Vec<OrdinarySignatureShare>, BoxDynError> {
        Vec::<OrdinarySignatureShare>::try_from_slice(x).map_err(Into::into)
    }
);
