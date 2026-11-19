//! Bounded, monotonic anti-replay cache for verified `CANONICAL_V1` signatures.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

use crate::crypto::MAX_TIMESTAMP_SKEW_SECS;

/// Default replay retention window: `2 * MAX_TIMESTAMP_SKEW_SECS` (`600` seconds).
///
/// Using twice the symmetric timestamp skew ensures a captured request stamped near `+300s`
/// remains remembered across its entire possible validity lifetime `[t0 - 300s, t0 + 300s]`.
pub const DEFAULT_REPLAY_WINDOW_SECS: i64 = MAX_TIMESTAMP_SKEW_SECS * 2;

const PRUNE_INTERVAL_DIVISOR: u32 = 4;
const CAPACITY_BACKOFF_DIVISOR: u32 = 16;
const MAX_TRACKED_SIGNATURES: usize = 100_000;

#[derive(PartialEq, Eq, Hash, Clone, Debug)]
struct SignatureId {
    key_id: Uuid,
    digest: Vec<u8>,
}

#[derive(Debug)]
struct PruneSchedule {
    next: Instant,
    next_capacity: Instant,
}

/// Process-wide anti-replay guard rejecting duplicate `(key_id, digest)` pairs within the replay
/// validity window.
///
/// Must be shared via `Arc<ReplayGuard>` in [`crate::state::AppState`]. Recording happens only
/// **after** HMAC verification so unauthenticated traffic cannot pollute the cache, and live
/// entries are never flushed on saturation (`clear()` is never called).
#[derive(Debug)]
pub struct ReplayGuard {
    seen: Mutex<HashMap<SignatureId, Instant>>,
    schedule: Mutex<PruneSchedule>,
    window: Duration,
    prune_interval: Duration,
    capacity_backoff: Duration,
    soft_ceiling: usize,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW_SECS, MAX_TRACKED_SIGNATURES)
    }
}

impl ReplayGuard {
    /// Creates a new [`ReplayGuard`] retaining verified signatures for `window_seconds` (clamped
    /// into `[1, 3600]`) and triggering early expired-entry sweeps past `soft_ceiling`.
    #[must_use]
    pub fn new(window_seconds: i64, soft_ceiling: usize) -> Self {
        let clamped_secs = u64::try_from(window_seconds.clamp(1, 3600)).unwrap_or(600);
        let window = Duration::from_secs(clamped_secs);
        let prune_interval = (window / PRUNE_INTERVAL_DIVISOR).max(Duration::from_millis(1));
        let capacity_backoff = (window / CAPACITY_BACKOFF_DIVISOR).max(Duration::from_millis(1));
        let now = Instant::now();
        Self {
            seen: Mutex::new(HashMap::new()),
            schedule: Mutex::new(PruneSchedule {
                next: now + prune_interval,
                next_capacity: now,
            }),
            window,
            prune_interval,
            capacity_backoff,
            soft_ceiling: soft_ceiling.max(1),
        }
    }

    /// Checks and records `(key_id, digest)`.
    ///
    /// Returns `true` on first use within the window and `false` if replayed (or if the internal
    /// lock was poisoned — failing closed).
    pub fn check_and_record(&self, key_id: Uuid, digest: &[u8]) -> bool {
        let now = Instant::now();
        self.prune_if_due(now);

        let Ok(mut seen) = self.seen.lock() else {
            tracing::error!(
                "ReplayGuard mutex poisoned; failing closed and rejecting request authentication"
            );
            return false;
        };

        let id = SignatureId {
            key_id,
            digest: digest.to_vec(),
        };
        match seen.get(&id) {
            Some(expires_at) if *expires_at > now => false,
            _ => {
                seen.insert(id, now + self.window);
                true
            }
        }
    }

    /// Removes a recorded `(key_id, digest)` so callers receiving a transient `5xx` (such as `503`
    /// SQLite busy/pool timeout) can safely retry the identical signed request.
    pub fn unrecord(&self, key_id: Uuid, digest: &[u8]) {
        if let Ok(mut seen) = self.seen.lock() {
            let id = SignatureId {
                key_id,
                digest: digest.to_vec(),
            };
            seen.remove(&id);
        }
    }

    fn prune_if_due(&self, now: Instant) {
        let over_capacity = self.seen.lock().is_ok_and(|s| s.len() >= self.soft_ceiling);

        {
            let Ok(mut schedule) = self.schedule.lock() else {
                return;
            };
            let routine_due = now >= schedule.next;
            let capacity_due = over_capacity && now >= schedule.next_capacity;
            if !routine_due && !capacity_due {
                return;
            }
            schedule.next = now + self.prune_interval;
            if capacity_due {
                schedule.next_capacity = now + self.capacity_backoff;
            }
        }

        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        seen.retain(|_, expires_at| *expires_at > now);

        if seen.len() >= self.soft_ceiling {
            tracing::warn!(
                tracked = seen.len(),
                ceiling = self.soft_ceiling,
                "ReplayGuard exceeded soft capacity with live signatures; retaining all active entries rather than flushing"
            );
        }
    }

    #[cfg(test)]
    fn tracked_count(&self) -> usize {
        self.seen.lock().map_or(0, |s| s.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    #[tokio::test]
    async fn replay_guard_retains_for_2x_window_and_unrecords() {
        tokio::time::pause();
        let guard = ReplayGuard::default();
        let id = Uuid::new_v4();
        let digest = sample_digest(0xAB);

        assert!(guard.check_and_record(id, &digest));
        assert!(!guard.check_and_record(id, &digest));

        // Still blocked past 300s (because default window is 600s = 2 * MAX_TIMESTAMP_SKEW_SECS)
        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(!guard.check_and_record(id, &digest));

        // Expires once past 600s
        tokio::time::advance(Duration::from_secs(300)).await;
        assert!(guard.check_and_record(id, &digest));

        // Unrecord restores retryability after 5xx
        guard.unrecord(id, &digest);
        assert!(guard.check_and_record(id, &digest));
    }

    #[tokio::test]
    async fn replay_guard_never_evicts_live_entries_on_saturation() {
        tokio::time::pause();
        let guard = ReplayGuard::new(600, 2);
        let id = Uuid::new_v4();
        assert!(guard.check_and_record(id, &sample_digest(1)));
        assert!(guard.check_and_record(id, &sample_digest(2)));
        assert!(guard.check_and_record(id, &sample_digest(3)));

        // Live entry 1 must NOT have been flushed even when soft_ceiling=2 was exceeded
        assert!(!guard.check_and_record(id, &sample_digest(1)));
        assert_eq!(guard.tracked_count(), 3);

        // Once expired, routine sweep reclaims them
        tokio::time::advance(Duration::from_secs(601)).await;
        assert!(guard.check_and_record(id, &sample_digest(1)));
        assert_eq!(guard.tracked_count(), 1);
    }
}
