//! Shared Axum application state (`AppState`) passed across routers and handlers.

use sea_orm::DatabaseConnection;

use crate::config::Config;
use crate::crypto::SecretCipher;
use crate::dns_cache::DnsCache;
use crate::master::MasterPin;
use crate::replay::ReplayGuard;
use crate::vault_client::VaultClient;

/// Shared, cheaply cloneable state holding database, cryptography, configuration, and caches.
#[derive(Clone)]
pub struct AppState {
    /// `SeaORM` SQL-agnostic database connection pool.
    pub db: DatabaseConnection,
    /// Validated runtime configuration.
    pub config: Config,
    /// At-rest secret encryption cipher (`WHITELIST_ENCRYPTION_KEY`).
    pub cipher: SecretCipher,
    /// HMAC key used to sign/verify dual-stack probe proof tokens.
    pub probe_secret: [u8; 32],
    /// Anti-replay cache guarding signed `/api/*` requests.
    pub replay_guard: ReplayGuard,
    /// Process-lifetime pinned Master key ID.
    pub master_pin: MasterPin,
    /// Bounded DNS cache for `bound_ips` hostnames.
    pub dns_cache: DnsCache,
    /// Authenticated client for `simply_ip_vault`.
    pub vault_client: VaultClient,
}

impl AppState {
    /// Constructs [`AppState`] from pre-initialized subsystems.
    #[must_use]
    pub fn from_parts(
        db: DatabaseConnection,
        config: Config,
        cipher: SecretCipher,
        master_pin: MasterPin,
        vault_client: VaultClient,
    ) -> Self {
        let probe_secret = cipher.derive_probe_secret(config.probe_signing_secret.as_deref());
        Self {
            db,
            config,
            cipher,
            probe_secret,
            replay_guard: ReplayGuard::default(),
            master_pin,
            dns_cache: DnsCache::new(),
            vault_client,
        }
    }
}
