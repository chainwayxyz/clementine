//! # Node Identity
//!
//! Records which node owns a database, so that a database never serves two actors or two keys.

use super::{wrapper::XOnlyPublicKeyDB, Database};
use crate::config::ActorRole;
use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;

impl Database {
    /// Records `actor` and `xonly_pk` as the owner of this database if it has no owner yet.
    ///
    /// # Errors
    ///
    /// Returns a [`BridgeError`] if the database belongs to another actor or key.
    pub async fn check_node_identity(
        &self,
        actor: ActorRole,
        xonly_pk: XOnlyPublicKey,
    ) -> Result<(), BridgeError> {
        sqlx::query(
            "INSERT INTO node_identity (actor, xonly_pk) VALUES ($1, $2)
             ON CONFLICT (id) DO NOTHING;",
        )
        .bind(actor.to_string())
        .bind(XOnlyPublicKeyDB(xonly_pk))
        .execute(&self.connection)
        .await?;

        let (owner_actor, owner_xonly_pk, database) =
            sqlx::query_as::<_, (String, XOnlyPublicKeyDB, String)>(
                "SELECT actor, xonly_pk, current_database() FROM node_identity;",
            )
            .fetch_one(&self.connection)
            .await?;

        if owner_actor != actor.to_string() || owner_xonly_pk.0 != xonly_pk {
            return Err(BridgeError::ConfigError(format!(
                "Database `{database}` belongs to the {owner_actor} with public key {}, but this \
                 process is the {actor} with public key {xonly_pk}. Each node needs its own \
                 database.",
                owner_xonly_pk.0
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::config::ActorRole;
    use crate::{database::Database, test::common::*};

    #[tokio::test]
    async fn node_identity_must_match_the_first_node() {
        let config = create_test_config_with_thread_name().await;
        let database = Database::new(&config).await.unwrap();
        let xonly_pk = generate_random_xonly_pk();

        database
            .check_node_identity(ActorRole::Signer, xonly_pk)
            .await
            .unwrap();
        database
            .check_node_identity(ActorRole::Signer, xonly_pk)
            .await
            .unwrap();

        let other_actor = database
            .check_node_identity(ActorRole::Operator, xonly_pk)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            other_actor.contains("belongs to the signer")
                && other_actor.contains("this process is the operator"),
            "unexpected error: {other_actor}"
        );
        database
            .check_node_identity(ActorRole::Signer, generate_random_xonly_pk())
            .await
            .unwrap_err();
    }
}
