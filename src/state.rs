//! Shared Axum application state (`AppState`), probe-challenge store, and subsystems.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::time::Instant;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{SecretCipher, generate_challenge_token};
use crate::dns_cache::DnsCache;
use crate::ip_detect::IpFamily;
use crate::master::MasterPin;
use crate::ratelimit::RateLimiter;
use crate::replay::ReplayGuard;
use crate::vault_client::VaultClient;

const MAX_PENDING_CHALLENGES: usize = 16_384;

#[derive(Clone, Debug)]
struct ChallengeEntry {
    link_id: Uuid,
    expires_at: Instant,
    v4_probed: bool,
    v6_probed: bool,
}

/// Thread-safe bounded store issuing single-use probe challenges per public link view so probe
/// proof tokens are strictly bound to one `GET /public/links/{token}` session and consumed upon
/// submission (preventing proof-token replay and cross-link/cross-session splicing).
#[derive(Clone, Default, Debug)]
pub struct ProbeChallengeStore {
    inner: Arc<Mutex<HashMap<String, ChallengeEntry>>>,
}

impl ProbeChallengeStore {
    /// Creates an empty [`ProbeChallengeStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mints an ephemeral challenge tied to `link_id` valid for `ttl`.
    #[must_use]
    pub fn mint(&self, link_id: Uuid, ttl: Duration) -> String {
        let now = Instant::now();
        let expires_at = now + ttl.max(Duration::from_secs(30));
        let token = generate_challenge_token();

        if let Ok(mut map) = self.inner.lock() {
            if map.len() >= MAX_PENDING_CHALLENGES {
                map.retain(|_, e| e.expires_at > now);
                while map.len() >= MAX_PENDING_CHALLENGES {
                    let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, e)| e.expires_at)
                        .map(|(k, _)| k.clone())
                    else {
                        break;
                    };
                    map.remove(&oldest);
                }
            }
            map.insert(
                token.clone(),
                ChallengeEntry {
                    link_id,
                    expires_at,
                    v4_probed: false,
                    v6_probed: false,
                },
            );
        }
        token
    }

    /// Atomically claims the `family` probe slot for an active challenge, returning its bound
    /// `link_id` on success or `None` if unknown, expired, poisoned, or already probed for `family`.
    #[must_use]
    pub fn claim_probe_slot(&self, challenge_id: &str, family: IpFamily) -> Option<Uuid> {
        let now = Instant::now();
        let Ok(mut map) = self.inner.lock() else {
            return None;
        };
        let entry = map.get_mut(challenge_id)?;
        if entry.expires_at <= now {
            map.remove(challenge_id);
            return None;
        }
        let slot = match family {
            IpFamily::V4 => &mut entry.v4_probed,
            IpFamily::V6 => &mut entry.v6_probed,
        };
        if *slot {
            return None;
        }
        *slot = true;
        Some(entry.link_id)
    }

    /// Atomically consumes a challenge on public link submission, returning `true` iff it exists,
    /// has not expired, and belongs to `expected_link_id`.
    #[must_use]
    pub fn consume_for_submit(&self, challenge_id: &str, expected_link_id: Uuid) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.inner.lock() else {
            return false;
        };
        let Some(entry) = map.remove(challenge_id) else {
            return false;
        };
        entry.expires_at > now && entry.link_id == expected_link_id
    }
}

/// Shared, cheaply cloneable state holding database, cryptography, configuration, rate limiters,
/// and caches.
#[derive(Clone)]
pub struct AppState {
    /// `SeaORM` SQL-agnostic database connection pool.
    pub db: DatabaseConnection,
    /// Validated runtime configuration.
    pub config: Config,
    /// At-rest secret encryption cipher (`WHITELIST_ENCRYPTION_KEY`).
    pub cipher: Arc<SecretCipher>,
    /// HMAC key used to sign/verify dual-stack probe proof tokens.
    pub probe_secret: [u8; 32],
    /// Anti-replay cache guarding signed `/api/*` requests.
    pub replay_guard: Arc<ReplayGuard>,
    /// Process-lifetime pinned Master key ID (`OnceLock`).
    pub master_pin: MasterPin,
    /// Bounded DNS cache shared between `TRUSTED_PROXIES` and `bound_ips`.
    pub dns_cache: DnsCache,
    /// Authenticated client for `simply_ip_vault`.
    pub vault_client: VaultClient,
    /// Single-use ephemeral challenge store binding `/public/probe` proofs to link views.
    pub probe_challenges: ProbeChallengeStore,
    /// In-memory per-IP rate limiter for `/public/*` and `/l/*`.
    pub public_rate_limiter: RateLimiter,
    /// In-memory per-IP rate limiter for `/api/*`.
    pub api_rate_limiter: RateLimiter,
}

impl AppState {
    /// Constructs [`AppState`] from pre-initialized subsystems.
    #[must_use]
    pub fn from_parts(
        db: DatabaseConnection,
        config: Config,
        cipher: Arc<SecretCipher>,
        master_pin: MasterPin,
        vault_client: VaultClient,
    ) -> Self {
        let probe_secret = cipher.derive_probe_secret(config.probe_signing_secret.as_deref());
        let dns_cache = config.trusted_proxies.dns_cache().clone();
        let public_rate_limiter =
            RateLimiter::new(config.public_rate_limit_per_minute, Duration::from_secs(60));
        let api_rate_limiter =
            RateLimiter::new(config.api_rate_limit_per_minute, Duration::from_secs(60));
        Self {
            db,
            config,
            cipher,
            probe_secret,
            replay_guard: Arc::new(ReplayGuard::default()),
            master_pin,
            dns_cache,
            vault_client,
            probe_challenges: ProbeChallengeStore::new(),
            public_rate_limiter,
            api_rate_limiter,
        }
    }
}
