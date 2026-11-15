//! Bounded, time-windowed signature replay cache using monotonic `tokio::time::Instant`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;
use uuid::Uuid;

/// Default replay protection window matching `CANONICAL_V1` ±300s timestamp skew.
pub const DEFAULT_REPLAY_WINDOW: Duration = Duration::from_secs(300);
const DEFAULT_MAX_CAPACITY: usize = 65_536;

/// Thread-safe anti-replay guard rejecting duplicate `(key_id, signature)` pairs within the
/// configured validity window.
#[derive(Clone)]
pub struct ReplayGuard {
    inner: Arc<Mutex<ReplayState>>,
}

struct ReplayState {
    window: Duration,
    max_capacity: usize,
    seen: HashMap<String, Instant>,
    order: VecDeque<(String, Instant)>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW, DEFAULT_MAX_CAPACITY)
    }
}

impl ReplayGuard {
    /// Creates a new replay guard with the specified retention window and max entry cap.
    #[must_use]
    pub fn new(window: Duration, max_capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ReplayState {
                window,
                max_capacity: max_capacity.max(1),
                seen: HashMap::new(),
                order: VecDeque::new(),
            })),
        }
    }

    /// Checks and records `(key_id, signature)`. Returns `true` if fresh, `false` if replayed.
    pub async fn check_and_record(&self, key_id: Uuid, signature: &str) -> bool {
        let now = Instant::now();
        let composite = format!("{key_id}:{signature}");

        let mut guard = self.inner.lock().await;
        guard.purge_expired(now);

        if let Some(expires_at) = guard.seen.get(&composite)
            && *expires_at > now
        {
            return false;
        }

        while guard.seen.len() >= guard.max_capacity {
            if let Some((oldest_key, oldest_exp)) = guard.order.pop_front() {
                if guard.seen.get(&oldest_key).copied() == Some(oldest_exp) {
                    guard.seen.remove(&oldest_key);
                }
            } else {
                guard.seen.clear();
                break;
            }
        }

        let expires_at = now + guard.window;
        guard.seen.insert(composite.clone(), expires_at);
        guard.order.push_back((composite, expires_at));
        true
    }
}

impl ReplayState {
    fn purge_expired(&mut self, now: Instant) {
        while let Some((key, exp)) = self.order.front() {
            if *exp > now {
                break;
            }
            let key = key.clone();
            let exp = *exp;
            self.order.pop_front();
            if self.seen.get(&key).copied() == Some(exp) {
                self.seen.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replay_guard_rejects_within_window_and_expires_after() {
        tokio::time::pause();
        let guard = ReplayGuard::new(Duration::from_secs(300), 128);
        let id = Uuid::new_v4();
        assert!(guard.check_and_record(id, "sha256=deadbeef").await);
        assert!(!guard.check_and_record(id, "sha256=deadbeef").await);

        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(guard.check_and_record(id, "sha256=deadbeef").await);
    }

    #[tokio::test]
    async fn replay_guard_respects_capacity_bound() {
        tokio::time::pause();
        let guard = ReplayGuard::new(Duration::from_secs(300), 2);
        let id = Uuid::new_v4();
        assert!(guard.check_and_record(id, "s1").await);
        assert!(guard.check_and_record(id, "s2").await);
        assert!(guard.check_and_record(id, "s3").await);
        // s1 was evicted due to cap=2, so inserting s1 again succeeds.
        assert!(guard.check_and_record(id, "s1").await);
    }
}
