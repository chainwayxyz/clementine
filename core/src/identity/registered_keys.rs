//! The actor keys registered in the Bridge and ClementineActors contracts, which are the only
//! other entities this process exchanges RPCs with.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use bitcoin::XOnlyPublicKey;
use clementine_errors::BridgeError;
use tonic::async_trait;

use crate::citrea::CitreaClientT;
use crate::task::{Task, TaskVariant};

/// How often [`RefreshRegisteredKeys`] fetches the keys again.
pub const REGISTERED_KEYS_REFRESH_INTERVAL: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    Duration::from_secs(5 * 60)
};

/// How long a fetch may take before it counts as failed.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The keys of the last successful fetch. Clones share the keys, which [`RefreshRegisteredKeys`]
/// keeps current.
#[derive(Clone, Debug, Default)]
pub struct RegisteredKeys {
    keys: Arc<RwLock<HashSet<XOnlyPublicKey>>>,
}

impl RegisteredKeys {
    /// Fetches the keys through `citrea`. If that fails, no key is registered until a refresh
    /// succeeds.
    pub async fn new<C: CitreaClientT>(citrea: &C) -> Self {
        let keys = Self::default();
        if let Err(e) = keys.refresh(citrea).await {
            tracing::warn!("Failed to fetch the registered actor keys: {e}");
        }
        keys
    }

    /// Fetches the keys through `citrea` again. A failed fetch keeps the previous keys.
    pub async fn refresh<C: CitreaClientT>(&self, citrea: &C) -> Result<(), BridgeError> {
        self.update(citrea.get_registered_keys()).await
    }

    async fn update(
        &self,
        fetch: impl Future<Output = Result<Vec<XOnlyPublicKey>, BridgeError>>,
    ) -> Result<(), BridgeError> {
        let keys = tokio::time::timeout(FETCH_TIMEOUT, fetch)
            .await
            .map_err(|_| {
                eyre::eyre!("Timed out fetching the registered actor keys after {FETCH_TIMEOUT:?}")
            })??;
        let keys = keys.into_iter().collect();
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
        Ok(())
    }

    /// Whether the last successful fetch included `key`.
    pub fn contains(&self, key: &XOnlyPublicKey) -> bool {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(key)
    }
}

/// Refreshes [`RegisteredKeys`] on every pass.
#[derive(Clone, Debug)]
pub struct RefreshRegisteredKeys<C: CitreaClientT> {
    keys: RegisteredKeys,
    citrea: C,
}

impl<C: CitreaClientT> RefreshRegisteredKeys<C> {
    pub fn new(keys: RegisteredKeys, citrea: C) -> Self {
        Self { keys, citrea }
    }
}

#[async_trait]
impl<C: CitreaClientT> Task for RefreshRegisteredKeys<C> {
    const VARIANT: TaskVariant = TaskVariant::RegisteredKeysRefresh;

    async fn run_once(&mut self) -> Result<bool, BridgeError> {
        self.keys.refresh(&self.citrea).await?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::common::test_xonly_pk as key;

    #[tokio::test]
    async fn failed_fetches_keep_the_previous_keys() {
        let keys = RegisteredKeys::default();
        let unavailable = || async { Err(eyre::eyre!("unavailable").into()) };

        assert!(keys.update(unavailable()).await.is_err());
        assert!(!keys.contains(&key(1)), "no fetch has succeeded yet");

        keys.update(async { Ok(vec![key(1)]) }).await.unwrap();
        assert!(keys.contains(&key(1)));

        assert!(keys.update(unavailable()).await.is_err());
        assert!(
            keys.contains(&key(1)),
            "a failed fetch keeps the previous keys"
        );

        keys.update(async { Ok(vec![key(2)]) }).await.unwrap();
        assert!(
            !keys.contains(&key(1)),
            "a removed key is no longer registered"
        );
        assert!(keys.contains(&key(2)));
    }
}
