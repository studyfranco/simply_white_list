//! `GET /api/settings`: Master-only inspection of non-secret operational configuration.

use axum::Extension;
use axum::Json;
use axum::extract::State;
use serde::Serialize;

use crate::api::guards::require_master;
use crate::error::AppError;
use crate::middleware::AuthenticatedKey;
use crate::state::AppState;

/// Non-secret operational configuration summary returned by `GET /api/settings`.
#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsResponse {
    /// Service name.
    pub service: &'static str,
    /// Configured Vault base URL (if set).
    pub vault_base_url: Option<String>,
    /// Whether Vault URL, API key, and signing secret are all configured.
    pub vault_configured: bool,
    /// Upstream HTTP timeout in seconds.
    pub vault_timeout_secs: u64,
    /// Whether automated/manual grant revocation sends `hard=true` to Vault.
    pub vault_delete_hard: bool,
    /// Configured IPv4 probe URL (optional).
    pub ipv4_probe_url: Option<String>,
    /// Configured IPv6 probe URL (optional).
    pub ipv6_probe_url: Option<String>,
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
    /// Whether Master may override configured link & duration ceilings.
    pub master_bypass_link_limits: bool,
    /// Whether `XChaCha20-Poly1305` encryption-at-rest is enabled.
    pub encryption_at_rest: bool,
    /// Count of configured trusted proxy CIDRs.
    pub trusted_proxies_count: usize,
    /// Configured max request body size in bytes.
    pub max_body_bytes: usize,
}

/// Returns non-secret operational configuration for Master administrators.
///
/// # Errors
///
/// Returns `403 Forbidden` if called by a Daughter key.
pub async fn get_settings(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
) -> Result<Json<SettingsResponse>, AppError> {
    require_master(&caller)?;
    let cfg = &state.config;
    Ok(Json(SettingsResponse {
        service: "simply_white_list",
        vault_base_url: cfg.vault_base_url.clone(),
        vault_configured: cfg.is_vault_configured(),
        vault_timeout_secs: cfg.vault_timeout_secs,
        vault_delete_hard: cfg.vault_delete_hard,
        ipv4_probe_url: cfg.ipv4_probe_url.clone(),
        ipv6_probe_url: cfg.ipv6_probe_url.clone(),
        probe_token_ttl_secs: cfg.probe_token_ttl_secs,
        default_link_ttl_hours: cfg.default_link_ttl_hours,
        max_link_ttl_hours: cfg.max_link_ttl_hours,
        default_link_max_uses: cfg.default_link_max_uses,
        max_link_max_uses: cfg.max_link_max_uses,
        default_whitelist_duration_days: cfg.default_whitelist_duration_days,
        max_whitelist_duration_days: cfg.max_whitelist_duration_days,
        whitelist_cleanup_hour: cfg.whitelist_cleanup_hour,
        whitelist_cleanup_minute: cfg.whitelist_cleanup_minute,
        master_bypass_link_limits: cfg.master_bypass_link_limits,
        encryption_at_rest: state.cipher.is_encrypted(),
        trusted_proxies_count: cfg.trusted_proxies.len(),
        max_body_bytes: cfg.max_body_bytes,
    }))
}
