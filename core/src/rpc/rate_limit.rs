//! Per-caller token buckets.
//!
//! [`crate::rpc::access`] selects budgeted callers. Exhausted requests are rejected immediately.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use bitcoin::XOnlyPublicKey;
use tokio::time::Instant;

/// One caller's remaining allowance, refilled continuously.
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// A token bucket per caller key. Only keys registered in the contracts are budgeted, which bounds
/// the number of buckets.
pub struct Limiter {
    buckets: Mutex<HashMap<XOnlyPublicKey, Bucket>>,
    per_min: f64,
}

impl Limiter {
    pub fn new(per_min: u32) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            per_min: f64::from(per_min),
        }
    }

    /// Spends one token for a caller, independent of its connections.
    pub fn admit(&self, caller: XOnlyPublicKey) -> bool {
        let now = Instant::now();
        // Preserve usable counts after an earlier panic.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);

        let bucket = buckets.entry(caller).or_insert(Bucket {
            tokens: self.per_min,
            updated: now,
        });

        let elapsed_min = now.duration_since(bucket.updated).as_secs_f64() / 60.0;
        bucket.tokens = (bucket.tokens + elapsed_min * self.per_min).min(self.per_min);
        bucket.updated = now;

        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::common::test_xonly_pk as key;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn budget_is_per_caller() {
        let limiter = Limiter::new(2);
        let (alice, bob) = (key(1), key(2));

        assert!(limiter.admit(alice));
        assert!(limiter.admit(alice));
        assert!(!limiter.admit(alice), "Alice has spent her allowance");

        assert!(limiter.admit(bob), "Bob's allowance is his own");
    }

    #[tokio::test(start_paused = true)]
    async fn budget_refills_over_time() {
        let limiter = Limiter::new(60);
        let alice = key(1);

        for _ in 0..60 {
            assert!(limiter.admit(alice));
        }
        assert!(!limiter.admit(alice));

        // One per second at 60 per minute.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(limiter.admit(alice), "a token refilled");
        assert!(!limiter.admit(alice), "but only one");
    }

    #[tokio::test(start_paused = true)]
    async fn refill_does_not_exceed_the_budget() {
        let limiter = Limiter::new(5);
        let alice = key(1);

        tokio::time::advance(Duration::from_secs(600)).await;

        for _ in 0..5 {
            assert!(limiter.admit(alice));
        }
        assert!(
            !limiter.admit(alice),
            "idling must not bank more than one minute's worth"
        );
    }
}
