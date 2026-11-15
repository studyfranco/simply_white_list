//! Bounded in-memory DNS resolution cache used for dynamic hostname `bound_ips` entries.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

const DEFAULT_POSITIVE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(30);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ENTRIES: usize = 1024;

#[derive(Clone)]
struct CachedResolution {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Thread-safe, capacity-bounded async DNS resolution cache.
#[derive(Clone, Default)]
pub struct DnsCache {
    entries: Arc<RwLock<HashMap<String, CachedResolution>>>,
}

impl DnsCache {
    /// Creates an empty DNS cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves a hostname (case-insensitively) into canonical IP addresses, caching successes for
    /// 5 minutes and empty/failed lookups for 30 seconds.
    pub async fn resolve(&self, hostname: &str) -> Vec<IpAddr> {
        let key = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Vec::new();
        }

        let now = Instant::now();
        {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(&key)
                && entry.expires_at > now
            {
                return entry.ips.clone();
            }
        }

        let resolved = match tokio::time::timeout(
            LOOKUP_TIMEOUT,
            tokio::net::lookup_host((key.as_str(), 0)),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs
                .map(|sock| sock.ip().to_canonical())
                .collect::<Vec<_>>(),
            Ok(Err(err)) => {
                tracing::debug!(hostname = %key, error = %err, "DNS lookup failed for bound_ips hostname");
                Vec::new()
            }
            Err(_) => {
                tracing::warn!(hostname = %key, "DNS lookup timed out for bound_ips hostname");
                Vec::new()
            }
        };

        let ttl = if resolved.is_empty() {
            DEFAULT_NEGATIVE_TTL
        } else {
            DEFAULT_POSITIVE_TTL
        };

        let mut guard = self.entries.write().await;
        if guard.len() >= MAX_ENTRIES {
            let cutoff = Instant::now();
            guard.retain(|_, v| v.expires_at > cutoff);
            if guard.len() >= MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            key,
            CachedResolution {
                ips: resolved.clone(),
                expires_at: Instant::now() + ttl,
            },
        );

        resolved
    }
}
