//! Bounded in-memory per-IP rate limiter protecting `/public/*`, `/l/*`, and `/api/*` against
//! brute-force and traffic floods without unbounded memory growth under spoofed-IP storms.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

/// Maximum distinct source IP addresses retained in memory at once (`<= 10,000`).
pub const MAX_TRACKED_IPS: usize = 10_000;

/// Fixed-window rate limiter tracked per canonical [`IpAddr`].
///
/// Insertion-ordered FIFO eviction guarantees `order.len() <= max_tracked_ips` even when
/// millions of spoofed source IPs are generated, and poisoned locks fail closed cleanly.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    max_tracked_ips: usize,
    inner: Arc<Mutex<LimiterState>>,
}

#[derive(Debug)]
struct WindowBucket {
    count: u32,
    window_start: Instant,
}

#[derive(Debug)]
struct LimiterState {
    buckets: HashMap<IpAddr, WindowBucket>,
    order: VecDeque<IpAddr>,
}

impl RateLimiter {
    /// Creates a new rate limiter permitting `max_requests` per `window` per canonical source IP.
    #[must_use]
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self::with_capacity(max_requests, window, MAX_TRACKED_IPS)
    }

    /// Creates a rate limiter with an explicit tracked-IP ceiling (useful in tests).
    #[must_use]
    pub fn with_capacity(max_requests: u32, window: Duration, max_tracked_ips: usize) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window: window.max(Duration::from_secs(1)),
            max_tracked_ips: max_tracked_ips.max(1),
            inner: Arc::new(Mutex::new(LimiterState {
                buckets: HashMap::new(),
                order: VecDeque::new(),
            })),
        }
    }

    /// Evaluates and records a request from `client_ip`.
    ///
    /// Returns `Ok(())` when allowed.
    ///
    /// # Errors
    ///
    /// Returns `Err(retry_after)` with the remaining window duration when `client_ip` exceeds
    /// `max_requests` within the active window or if the internal lock is poisoned.
    pub fn check_and_record(&self, client_ip: IpAddr) -> Result<(), Duration> {
        let ip = client_ip.to_canonical();
        let now = Instant::now();
        let Ok(mut state) = self.inner.lock() else {
            return Err(self.window);
        };

        if let Some(bucket) = state.buckets.get_mut(&ip) {
            let elapsed = now.saturating_duration_since(bucket.window_start);
            if elapsed < self.window {
                if bucket.count >= self.max_requests {
                    return Err(self.window.saturating_sub(elapsed));
                }
                bucket.count += 1;
                return Ok(());
            }
            bucket.count = 1;
            bucket.window_start = now;
            return Ok(());
        }

        while state.buckets.len() >= self.max_tracked_ips {
            let Some(oldest) = state.order.pop_front() else {
                break;
            };
            state.buckets.remove(&oldest);
        }

        state.buckets.insert(
            ip,
            WindowBucket {
                count: 1,
                window_start: now,
            },
        );
        state.order.push_back(ip);
        Ok(())
    }

    #[cfg(test)]
    fn tracked_len(&self) -> usize {
        self.inner.lock().map_or(0, |s| s.buckets.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn enforces_limit_resets_window_and_canonicalizes_v4_mapped() {
        tokio::time::pause();
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let v4: IpAddr = "93.184.216.34".parse().expect("v4");
        let mapped: IpAddr = "::ffff:93.184.216.34".parse().expect("mapped");

        assert!(limiter.check_and_record(v4).is_ok());
        assert!(limiter.check_and_record(mapped).is_ok());
        assert!(limiter.check_and_record(v4).is_err());

        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(limiter.check_and_record(v4).is_ok());
    }

    #[tokio::test]
    async fn spoofed_ip_flood_stays_bounded_at_max_tracked_ips() {
        let limiter = RateLimiter::with_capacity(5, Duration::from_secs(60), 128);
        for i in 0u32..5_000 {
            let ip = IpAddr::V4(Ipv4Addr::from(i + 0x0100_0001));
            let _ = limiter.check_and_record(ip);
        }
        assert_eq!(limiter.tracked_len(), 128);
    }
}
