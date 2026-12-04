//! # Type Wrappers for Parsing
//!
//! This module includes wrappers for easy parsing of the foreign types.

use bitcoin::{
    block,
    consensus::{Decodable, Encodable},
    hashes::Hash,
    hex::DisplayHex,
    OutPoint, Txid, XOnlyPublicKey,
};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sqlx::{
    error::BoxDynError,
    postgres::{PgArgumentBuffer, PgValueRef},
    Decode, Encode, Postgres,
};
use std::str::FromStr;

/// Macro to reduce boilerplate for `impl_text_wrapper_custom`.
///
/// Implements the Type, Encode and Decode traits for a wrapper type.
/// Assumes the type is declared.
macro_rules! impl_text_wrapper_base {
    ($wrapper:ident, $inner:ty, $encode:expr, $decode:expr) => {
        impl sqlx::Type<sqlx::Postgres> for $wrapper {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                sqlx::postgres::PgTypeInfo::with_name("TEXT")
            }
        }

        impl Encode<'_, Postgres> for $wrapper {
            fn encode_by_ref(
                &self,
                buf: &mut PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                let s = $encode(&self.0);
                <&str as Encode<Postgres>>::encode_by_ref(&s.as_str(), buf)
            }
        }

        impl<'r> Decode<'r, Postgres> for $wrapper {
            fn decode(value: PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
                let s = <&str as Decode<Postgres>>::decode(value)?;
                Ok(Self($decode(s)?))
            }
        }
    };
}

/// Macro for implementing text-based SQL wrapper types with custom encoding/decoding
///
/// # Parameters
/// - `$wrapper`: The name of the wrapper type to create
/// - `$inner`: The inner type being wrapped
/// - `$encode`: Expression for converting inner type to string
/// - `$decode`: Expression for converting string back to inner type
///
/// The macro creates a new type that wraps the inner type and implements:
/// - SQLx Type trait to indicate TEXT column type
/// - SQLx Encode trait for converting to database format
/// - SQLx Decode trait for converting from database format
macro_rules! impl_text_wrapper_custom {
    // Default case (include serde)
    ($wrapper:ident, $inner:ty, $encode:expr, $decode:expr) => {
        impl_text_wrapper_custom!($wrapper, $inner, $encode, $decode, true);
    };

    // true case - with serde
    ($wrapper:ident, $inner:ty, $encode:expr, $decode:expr, true) => {
        #[derive(sqlx::FromRow, Debug, Clone, Serialize, Deserialize, PartialEq)]
        pub struct $wrapper(pub $inner);

        impl_text_wrapper_base!($wrapper, $inner, $encode, $decode);
    };

    // false case - without serde
    ($wrapper:ident, $inner:ty, $encode:expr, $decode:expr, false) => {
        #[derive(sqlx::FromRow, Debug, Clone, PartialEq)]
        pub struct $wrapper(pub $inner);

        impl_text_wrapper_base!($wrapper, $inner, $encode, $decode);
    };
}

/// Macro for implementing BYTEA-based SQL wrapper types with custom encoding/decoding
///
/// # Parameters
/// - `$wrapper`: The name of the wrapper type to create
/// - `$inner`: The inner type being wrapped
/// - `$encode`: Expression for converting inner type to bytes
/// - `$decode`: Expression for converting bytes back to inner type
///
/// The macro creates a new type that wraps the inner type and implements:
/// - SQLx Type trait to indicate BYTEA column type
/// - SQLx Encode trait for converting to database format
/// - SQLx Decode trait for converting from database format
macro_rules! impl_bytea_wrapper_custom {
    ($wrapper:ident, $inner:ty, $encode:expr, $decode:expr) => {
        #[derive(sqlx::FromRow, Debug, Clone, PartialEq)]
        pub struct $wrapper(pub $inner);

        impl sqlx::Type<sqlx::Postgres> for $wrapper {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                sqlx::postgres::PgTypeInfo::with_name("BYTEA")
            }
        }

        impl Encode<'_, Postgres> for $wrapper {
            fn encode_by_ref(
                &self,
                buf: &mut PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                let bytes = $encode(&self.0);
                <&[u8] as Encode<Postgres>>::encode(bytes.as_ref(), buf)
            }
        }

        impl<'r> Decode<'r, Postgres> for $wrapper {
            fn decode(value: PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
                let bytes = <Vec<u8> as Decode<Postgres>>::decode(value)?;
                Ok(Self($decode(&bytes)?))
            }
        }
    };
}

/// Macro for implementing text-based SQL wrapper types using standard string conversion
///
/// This macro creates a wrapper type that uses the inner type's default string conversion
/// methods (`to_string()` and `from_str()`) for encoding/decoding to/from TEXT columns.
///
/// # Parameters
/// - `$wrapper`: The name of the wrapper type to create
/// - `$inner`: The inner type being wrapped
///
/// The macro creates a new type that wraps the inner type and implements:
/// - SQLx Type trait to indicate TEXT column type
/// - SQLx Encode trait for converting to database format
/// - SQLx Decode trait for converting from database format
macro_rules! impl_text_wrapper_default {
    ($wrapper:ident, $inner:ty) => {
        impl_text_wrapper_custom!(
            $wrapper,
            $inner,
            <$inner as ToString>::to_string,
            <$inner as FromStr>::from_str
        );
    };
}

pub(crate) use impl_bytea_wrapper_custom;

impl_text_wrapper_default!(OutPointDB, OutPoint);

// Enable binding Vec<OutPointDB> as text[] in queries (e.g., WHERE outpoint = ANY($1))
impl sqlx::postgres::PgHasArrayType for OutPointDB {
    fn array_type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_name("_text")
    }
}

impl_text_wrapper_default!(BlockHashDB, block::BlockHash);
impl_text_wrapper_default!(XOnlyPublicKeyDB, XOnlyPublicKey);

impl_bytea_wrapper_custom!(
    TxidDB,
    Txid,
    |txid: &Txid| *txid, // Txid is Copy, which requires this hack
    |x: &[u8]| -> Result<Txid, BoxDynError> { Ok(Txid::from_slice(x)?) }
);

impl_text_wrapper_default!(TxidTextDB, Txid);

// Enable binding Vec<TxidDB> as bytea[] in queries (e.g., WHERE txid = ANY($1))
impl sqlx::postgres::PgHasArrayType for TxidDB {
    fn array_type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_name("_bytea") // PostgreSQL array type for bytea
    }
}

use crate::proto::OrderedSignatures;
impl_bytea_wrapper_custom!(
    SignaturesDB,
    OrderedSignatures,
    |signatures: &OrderedSignatures| { signatures.encode_to_vec() },
    |x: &[u8]| -> Result<OrderedSignatures, BoxDynError> {
        OrderedSignatures::decode(x).map_err(Into::into)
    }
);

use crate::proto::DepositParams;
impl_bytea_wrapper_custom!(
    DepositParamsDB,
    DepositParams,
    |deposit_params: &DepositParams| { deposit_params.encode_to_vec() },
    |x: &[u8]| -> Result<DepositParams, BoxDynError> {
        DepositParams::decode(x).map_err(Into::into)
    }
);

impl_text_wrapper_custom!(
    BlockHeaderDB,
    block::Header,
    |header: &block::Header| {
        let mut bytes = Vec::new();
        header
            .consensus_encode(&mut bytes)
            .expect("exceeded max Vec size or ran out of memory");
        bytes.to_hex_string(bitcoin::hex::Case::Lower)
    },
    |s: &str| -> Result<block::Header, BoxDynError> {
        let bytes = hex::decode(s)?;
        block::Header::consensus_decode(&mut bytes.as_slice()).map_err(Into::into)
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{database::Database, test::common::*};
    use bitcoin::{
        block::{self, Version},
        hashes::Hash,
        BlockHash, CompactTarget, OutPoint, TxMerkleNode, Txid,
    };
    use sqlx::{Executor, Type};

    macro_rules! test_encode_decode_invariant {
        ($db_type:ty, $inner:ty, $db_wrapper:expr, $table_name:expr, $column_type:expr) => {
            let db_wrapper = $db_wrapper;

            let config = create_test_config_with_thread_name().await;
            let database = Database::new(&config).await.unwrap();

            // Create table if it doesn't exist
            database
                .connection
                .execute(sqlx::query(sqlx::AssertSqlSafe(format!(
                    "CREATE TABLE IF NOT EXISTS {} ({} {} PRIMARY KEY)",
                    $table_name, $table_name, $column_type
                ))))
                .await
                .unwrap();

            // Insert the value
            database
                .connection
                .execute(
                    sqlx::query(sqlx::AssertSqlSafe(format!(
                        "INSERT INTO {} ({}) VALUES ($1)",
                        $table_name, $table_name
                    )))
                    .bind(db_wrapper.clone()),
                )
                .await
                .unwrap();

            // Retrieve the value
            let retrieved: $db_type = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT {} FROM {} WHERE {} = $1",
                $table_name, $table_name, $table_name
            )))
            .bind(db_wrapper.clone())
            .fetch_one(&database.connection)
            .await
            .unwrap();

            // Verify the retrieved value matches the original
            assert_eq!(retrieved, db_wrapper);

            // Clean up
            database
                .connection
                .execute(sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP TABLE {}",
                    $table_name
                ))))
                .await
                .unwrap();
        };
    }
    #[tokio::test]
    async fn outpoint_encode_decode_invariant() {
        assert_eq!(
            OutPointDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("TEXT")
        );

        test_encode_decode_invariant!(
            OutPointDB,
            OutPoint,
            OutPointDB(OutPoint {
                txid: Txid::all_zeros(),
                vout: 0x45
            }),
            "outpoint",
            "TEXT"
        );
    }

    #[tokio::test]
    async fn txiddb_encode_decode_invariant() {
        assert_eq!(
            TxidDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("BYTEA")
        );

        let txid = TxidDB(Txid::all_zeros());
        test_encode_decode_invariant!(TxidDB, Txid, txid, "txid", "BYTEA");
    }

    #[tokio::test]
    async fn txidtextdb_encode_decode_invariant() {
        assert_eq!(
            TxidTextDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("TEXT")
        );

        let txid = TxidTextDB(Txid::all_zeros());
        test_encode_decode_invariant!(TxidTextDB, Txid, txid, "txid", "TEXT");
    }

    #[tokio::test]
    async fn signaturesdb_encode_decode_invariant() {
        assert_eq!(
            SignaturesDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("BYTEA")
        );

        use crate::proto::OrderedSignatures;
        let signatures = OrderedSignatures {
            signatures: vec![vec![0x1Fu8; 64], vec![0x45u8; 64]],
        };
        test_encode_decode_invariant!(
            SignaturesDB,
            OrderedSignatures,
            SignaturesDB(signatures),
            "signatures",
            "BYTEA"
        );
    }

    #[tokio::test]
    async fn blockhashdb_encode_decode_invariant() {
        assert_eq!(
            OutPointDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("TEXT")
        );

        let blockhash = BlockHashDB(BlockHash::all_zeros());
        test_encode_decode_invariant!(BlockHashDB, BlockHash, blockhash, "blockhash", "TEXT");
    }

    #[tokio::test]
    async fn blockheaderdb_encode_decode_invariant() {
        assert_eq!(
            OutPointDB::type_info(),
            sqlx::postgres::PgTypeInfo::with_name("TEXT")
        );

        let blockheader = BlockHeaderDB(block::Header {
            version: Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::default(),
            nonce: 0,
        });
        test_encode_decode_invariant!(
            BlockHeaderDB,
            block::Header,
            blockheader,
            "blockheader",
            "TEXT"
        );
    }
}
