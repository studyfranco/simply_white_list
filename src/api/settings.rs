//! `GET /api/settings`: Master-only inspection of non-secret operational configuration and entity
//! counts.

use axum::Extension;
use axum::Json;
use axum::extract::State;
use sea_orm::{EntityTrait, PaginatorTrait};
use serde::Serialize;

use crate::api::guards::require_master;
use crate::entities::{api_key, audit_log, link_usage, whitelist_grant, whitelist_link};
use crate::error::AppError;
use crate::middleware::AuthenticatedKey;
use crate::state::AppState;

/// Boolean operational flags flattened into [`SettingsResponse`].
#[derive(Serialize)]
pub struct SettingsFlags {
    /// Whether automated/manual grant revocation sends `hard=true` to Vault.
    pub vault_delete_hard: bool,
    /// Whether Master may override configured link & duration ceilings.
    pub master_bypass_link_limits: bool,
    /// Whether `XChaCha20-Poly1305` encryption-at-rest is enabled.
    pub encryption_at_rest: bool,
}

/// Non-secret operational configuration and telemetry summary returned by `GET /api/settings`.
#[derive(Serialize)]
pub struct SettingsResponse {
    /// Service name.
    pub service: &'static str,
    /// Configured Vault base URL (if set).
    pub vault_base_url: Option<String>,
    /// Whether Vault URL, API key, and signing secret are all configured.
    pub vault_configured: bool,
    /// Upstream HTTP timeout in seconds.
    pub vault_timeout_secs: u64,
    /// Configured IPv4 probe URL (optional).
    pub ipv4_probe_url: Option<String>,
    /// Configured IPv6 probe URL (optional).
    pub ipv6_probe_url: Option<String>,
    /// Explicitly configured CORS origin on `/public/probe`, if any (`None` = no CORS header).
    pub probe_allowed_origin: Option<String>,
    /// Probe token validity in seconds.
    pub probe_token_ttl_secs: u64,
    /// Default link TTL in hours.
    pub default_link_ttl_hours: i64,
    /// Max link TTL in hours.
    pub max_link_ttl_hours: i64,
    /// Default link max uses.
    pub default_link_max_uses: i32,
    /// Max link max uses (`0` = unlimited allowed).
    pub max_link_max_uses: i32,
    /// Default IP whitelist grant duration in days (`0` = infinite).
    pub default_whitelist_duration_days: i32,
    /// Max IP whitelist grant duration in days (`0` = infinite permitted).
    pub max_whitelist_duration_days: i32,
    /// Daily cleanup hour (local container time).
    pub whitelist_cleanup_hour: u32,
    /// Daily cleanup minute.
    pub whitelist_cleanup_minute: u32,
    /// Retention days for audit log entries (`0` = disabled).
    pub audit_log_retention_days: i64,
    /// Boolean flags serialized inline at top level.
    #[serde(flatten)]
    pub flags: SettingsFlags,
    /// Configured trusted proxy entries (IPs, CIDRs, or Docker hostnames).
    pub trusted_proxies: Vec<String>,
    /// Count of configured trusted proxy entries.
    pub trusted_proxies_count: usize,
    /// Configured max request body size in bytes.
    pub max_body_bytes: usize,
    /// Per-minute IP rate limit for `/public/*` and `/l/*`.
    pub public_rate_limit_per_minute: u32,
    /// Per-minute IP rate limit for `/api/*`.
    pub api_rate_limit_per_minute: u32,
    /// Total API keys stored in database.
    pub api_key_count: u64,
    /// Total whitelist links stored in database.
    pub link_count: u64,
    /// Total recorded whitelist link usages.
    pub link_usage_count: u64,
    /// Pending finite Vault grants awaiting cleanup.
    pub pending_grant_count: u64,
    /// Total persisted audit log entries.
    pub audit_log_count: u64,
}

/// Returns non-secret operational configuration and database entity counters for Master
/// administrators.
///
/// # Errors
///
/// Returns `403 Forbidden` if called by a Daughter key or `500`/`503` on database errors.
pub async fn get_settings(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
) -> Result<Json<SettingsResponse>, AppError> {
    require_master(&caller)?;

    let (api_key_count, link_count, link_usage_count, pending_grant_count, audit_log_count) = tokio::try_join!(
        api_key::Entity::find().count(&state.db),
        whitelist_link::Entity::find().count(&state.db),
        link_usage::Entity::find().count(&state.db),
        whitelist_grant::Entity::find().count(&state.db),
        audit_log::Entity::find().count(&state.db),
    )?;

    let cfg = &state.config;
    let trusted_proxies = cfg.trusted_proxies.display_entries();
    let trusted_proxies_count = trusted_proxies.len();

    Ok(Json(SettingsResponse {
        service: "simply_white_list",
        vault_base_url: cfg.vault_base_url.clone(),
        vault_configured: cfg.is_vault_configured(),
        vault_timeout_secs: cfg.vault_timeout_secs,
        ipv4_probe_url: cfg.ipv4_probe_url.clone(),
        ipv6_probe_url: cfg.ipv6_probe_url.clone(),
        probe_allowed_origin: cfg.probe_allowed_origin.clone(),
        probe_token_ttl_secs: cfg.probe_token_ttl_secs,
        default_link_ttl_hours: cfg.default_link_ttl_hours,
        max_link_ttl_hours: cfg.max_link_ttl_hours,
        default_link_max_uses: cfg.default_link_max_uses,
        max_link_max_uses: cfg.max_link_max_uses,
        default_whitelist_duration_days: cfg.default_whitelist_duration_days,
        max_whitelist_duration_days: cfg.max_whitelist_duration_days,
        whitelist_cleanup_hour: cfg.whitelist_cleanup_hour,
        whitelist_cleanup_minute: cfg.whitelist_cleanup_minute,
        audit_log_retention_days: cfg.audit_log_retention_days,
        flags: SettingsFlags {
            vault_delete_hard: cfg.vault_delete_hard,
            master_bypass_link_limits: cfg.master_bypass_link_limits,
            encryption_at_rest: state.cipher.is_encrypted(),
        },
        trusted_proxies,
        trusted_proxies_count,
        max_body_bytes: cfg.max_body_bytes,
        public_rate_limit_per_minute: cfg.public_rate_limit_per_minute,
        api_rate_limit_per_minute: cfg.api_rate_limit_per_minute,
        api_key_count,
        link_count,
        link_usage_count,
        pending_grant_count,
        audit_log_count,
    }))
}
