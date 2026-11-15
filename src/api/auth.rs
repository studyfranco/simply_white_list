//! `GET /api/auth/me`: returns the authenticated key's profile, permitted Vault whitelist
//! groups, and active link-limit / cleanup policy.

use axum::Extension;
use axum::Json;
use axum::extract::State;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;
use uuid::Uuid;

use crate::entities::vault_group_permission;
use crate::error::AppError;
use crate::middleware::AuthenticatedKey;
use crate::state::AppState;

/// Effective link-creation limit settings exposed to authenticated clients and the `WebUI`.
#[derive(Serialize)]
pub struct LinkLimitsView {
    /// Default link validity TTL in hours.
    pub default_ttl_hours: i64,
    /// Maximum allowed link validity TTL in hours.
    pub max_ttl_hours: i64,
    /// Default usage ceiling per link (`0` = unlimited).
    pub default_max_uses: i32,
    /// Maximum allowed usage ceiling per link (`0` = unlimited permitted).
    pub max_max_uses: i32,
    /// Default IP whitelist retention in days (`0` = infinite; `N >= 1` = N days + until cleanup).
    pub default_whitelist_duration_days: i32,
    /// Maximum IP whitelist retention in days (`0` = infinite permitted).
    pub max_whitelist_duration_days: i32,
    /// Daily cleanup wall-clock hour (0..=23).
    pub whitelist_cleanup_hour: u32,
    /// Daily cleanup wall-clock minute (0..=59).
    pub whitelist_cleanup_minute: u32,
    /// Whether Master callers can exceed configured ceilings.
    pub master_bypass_link_limits: bool,
}

/// Response returned by `GET /api/auth/me`.
#[derive(Serialize)]
pub struct MeResponse {
    /// Authenticated key UUID.
    pub id: Uuid,
    /// Key display name.
    pub name: String,
    /// Key identification prefix.
    pub prefix: String,
    /// True if this is the sole Master key.
    pub is_master: bool,
    /// Optional CIDR/IP/hostname caller restrictions.
    pub bound_ips: Option<String>,
    /// Vault whitelist group names explicitly granted to this key.
    pub granted_vault_groups: Vec<String>,
    /// Link & whitelist grant policies.
    pub link_limits: LinkLimitsView,
}

/// Returns the caller's identity, permissions summary, and link creation limits.
///
/// # Errors
///
/// Returns `AppError::Database` if querying `vault_group_permissions` fails.
pub async fn me(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
) -> Result<Json<MeResponse>, AppError> {
    let perms = vault_group_permission::Entity::find()
        .filter(vault_group_permission::Column::ApiKeyId.eq(caller.id))
        .order_by_asc(vault_group_permission::Column::VaultGroupName)
        .all(&state.db)
        .await?;

    Ok(Json(MeResponse {
        id: caller.id,
        name: caller.name,
        prefix: caller.prefix,
        is_master: caller.is_master,
        bound_ips: caller.bound_ips,
        granted_vault_groups: perms.into_iter().map(|p| p.vault_group_name).collect(),
        link_limits: LinkLimitsView {
            default_ttl_hours: state.config.default_link_ttl_hours,
            max_ttl_hours: state.config.max_link_ttl_hours,
            default_max_uses: state.config.default_link_max_uses,
            max_max_uses: state.config.max_link_max_uses,
            default_whitelist_duration_days: state.config.default_whitelist_duration_days,
            max_whitelist_duration_days: state.config.max_whitelist_duration_days,
            whitelist_cleanup_hour: state.config.whitelist_cleanup_hour,
            whitelist_cleanup_minute: state.config.whitelist_cleanup_minute,
            master_bypass_link_limits: state.config.master_bypass_link_limits,
        },
    }))
}
