//! Bounded async DNS resolution cache and shared hostname syntax validation (`bound_ips` &
//! `TRUSTED_PROXIES`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tokio::sync::RwLock;

/// TTL for successful DNS hostname lookups (`30s` matches `simply_ip_vault` / `simply_ip_exporter`).
pub const POSITIVE_TTL: Duration = Duration::from_secs(30);

/// TTL for failed/empty DNS lookups (`5s` bounds amplification during transient resolver outages).
pub const NEGATIVE_TTL: Duration = Duration::from_secs(5);

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ENTRIES: usize = 1024;

#[derive(Clone)]
struct CachedResolution {
    ips: Vec<IpAddr>,
    attempted_at: Instant,
    resolved: bool,
}

impl CachedResolution {
    fn is_fresh(&self, positive: Duration, negative: Duration) -> bool {
        let ttl = if self.resolved { positive } else { negative };
        self.attempted_at.elapsed() < ttl
    }
}

/// Thread-safe, capacity-bounded async DNS resolution cache with double-checked locking.
#[derive(Clone)]
pub struct DnsCache {
    positive_ttl: Duration,
    negative_ttl: Duration,
    entries: Arc<RwLock<HashMap<String, CachedResolution>>>,
}

impl std::fmt::Debug for DnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCache")
            .field("positive_ttl", &self.positive_ttl)
            .field("negative_ttl", &self.negative_ttl)
            .finish_non_exhaustive()
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self {
            positive_ttl: POSITIVE_TTL,
            negative_ttl: NEGATIVE_TTL,
            entries: Arc::default(),
        }
    }
}

impl DnsCache {
    /// Creates an empty DNS cache with the standard `30s` positive / `5s` negative TTLs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a DNS cache with custom positive/negative TTLs (used in tests).
    #[must_use]
    pub fn with_ttls(positive_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            positive_ttl,
            negative_ttl,
            entries: Arc::default(),
        }
    }

    /// Resolves `hostname` (case-insensitively) into canonical [`IpAddr`] values, using
    /// double-checked locking so concurrent requests share a single lookup after expiry.
    pub async fn resolve(&self, hostname: &str) -> Vec<IpAddr> {
        let key = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Vec::new();
        }

        {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(&key)
                && entry.is_fresh(self.positive_ttl, self.negative_ttl)
            {
                return entry.ips.clone();
            }
        }

        let mut guard = self.entries.write().await;
        if let Some(entry) = guard.get(&key)
            && entry.is_fresh(self.positive_ttl, self.negative_ttl)
        {
            return entry.ips.clone();
        }

        let resolved = lookup_host_ips(&key).await;
        prune_or_evict_if_full(&mut guard, self.positive_ttl, self.negative_ttl);
        guard.insert(
            key,
            CachedResolution {
                resolved: !resolved.is_empty(),
                ips: resolved.clone(),
                attempted_at: Instant::now(),
            },
        );
        resolved
    }

    /// Resolves `hostname` to canonical `/32` or `/128` [`IpNet`] host networks.
    pub async fn resolve_nets(&self, hostname: &str) -> Vec<IpNet> {
        self.resolve(hostname)
            .await
            .into_iter()
            .map(IpNet::from)
            .collect()
    }

    /// Forces an immediate fresh lookup ignoring any cached entry (used at startup priming).
    pub async fn force_resolve_nets(&self, hostname: &str) -> Vec<IpNet> {
        let key = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Vec::new();
        }

        let resolved = lookup_host_ips(&key).await;
        let mut guard = self.entries.write().await;
        prune_or_evict_if_full(&mut guard, self.positive_ttl, self.negative_ttl);
        guard.insert(
            key,
            CachedResolution {
                resolved: !resolved.is_empty(),
                ips: resolved.clone(),
                attempted_at: Instant::now(),
            },
        );
        resolved.into_iter().map(IpNet::from).collect()
    }
}

fn prune_or_evict_if_full(
    guard: &mut HashMap<String, CachedResolution>,
    positive_ttl: Duration,
    negative_ttl: Duration,
) {
    if guard.len() < MAX_ENTRIES {
        return;
    }
    guard.retain(|_, v| v.is_fresh(positive_ttl, negative_ttl));
    if guard.len() >= MAX_ENTRIES
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, v)| v.attempted_at)
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
}

async fn lookup_host_ips(hostname: &str) -> Vec<IpAddr> {
    match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((hostname, 0))).await {
        Ok(Ok(addrs)) => {
            let ips: Vec<IpAddr> = addrs.map(|sock| sock.ip().to_canonical()).collect();
            if ips.is_empty() {
                tracing::debug!(hostname, "DNS lookup returned no addresses");
            }
            ips
        }
        Ok(Err(err)) => {
            tracing::debug!(hostname, error = %err, "DNS lookup failed");
            Vec::new()
        }
        Err(_) => {
            tracing::warn!(hostname, "DNS lookup timed out");
            Vec::new()
        }
    }
}

/// Validates whether `entry` is shaped like a DNS hostname (including single-label Docker service
/// names and underscores like `traefik_proxy`), returning `Some(reason)` when malformed.
///
/// Explicitly rejects near-miss IP/CIDR typos (`/`, `:`, all digits+dots like `10.0.0.256`),
/// empty values, leading/trailing non-alphanumerics, and illegal characters.
#[must_use]
pub fn hostname_rejection(entry: &str) -> Option<&'static str> {
    if entry.is_empty() {
        return Some("empty");
    }
    if entry.len() > 253 {
        return Some("longer than the 253-character limit on a DNS name");
    }
    if entry.contains('/') || entry.contains(':') {
        return Some(
            "contains '/' or ':', which appear only in CIDR and IPv6 syntax, so this is a malformed address rather than a hostname",
        );
    }
    let bytes = entry.as_bytes();
    let edges_are_alphanumeric = bytes
        .first()
        .zip(bytes.last())
        .is_some_and(|(first, last)| first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric());
    if !edges_are_alphanumeric {
        return Some("a hostname must begin and end with a letter or a digit");
    }
    if entry.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Some("made only of digits and dots, so this is a malformed IPv4 literal");
    }
    if !entry
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Some("contains characters that cannot appear in a DNS name");
    }
    if entry
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Some("contains an empty or oversized (>63 char) DNS label");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_rejection_supports_docker_names_and_rejects_typos() {
        assert_eq!(hostname_rejection("traefik"), None);
        assert_eq!(hostname_rejection("traefik_proxy"), None);
        assert_eq!(hostname_rejection("proxy.internal"), None);

        assert!(hostname_rejection("").is_some());
        assert!(hostname_rejection("-leading").is_some());
        assert!(hostname_rejection("trailing-").is_some());
        assert!(hostname_rejection("10.0.0.256").is_some());
        assert!(hostname_rejection("10.0.0.0/99").is_some());
        assert!(hostname_rejection("bad..dot").is_some());
        assert!(hostname_rejection("bad host").is_some());
    }

    #[tokio::test]
    async fn resolves_localhost_and_negative_caches_invalid_domain() {
        let cache = DnsCache::with_ttls(Duration::from_millis(300), Duration::from_millis(20));
        assert_ne!(cache.resolve("localhost").await, [] as [IpAddr; 0]);
        assert_eq!(
            cache.resolve("nonexistent.invalid").await,
            [] as [IpAddr; 0]
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            cache.force_resolve_nets("nonexistent.invalid").await,
            [] as [IpNet; 0]
        );
    }
}
