//! Master-only inspection, manual revocation, and immediate cleanup sweep endpoints for pending
//! scheduled Vault whitelist expirations (`(target_address, vault_group_id, vault_group_name,
//! expires_at)`).

use axum::extract::State;
use axum::{Extension, Json};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::api::guards::require_master;
use crate::cleanup::{CleanupReport, run_cleanup_sweep};
use crate::entities::whitelist_grant;
use crate::error::AppError;
use crate::extract::{StrictPath, StrictQuery};
use crate::middleware::{AuthenticatedKey, ClientIp};
use crate::state::AppState;

/// Optional query parameters for `GET /api/grants`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListGrantsQuery {
    /// Filter by Vault group name.
    pub group_name: Option<String>,
    /// Filter by schedule status (`upcoming` or `due` / `pending_cleanup`).
    pub status: Option<String>,
    /// Maximum rows to return (1..=500, default 100).
    pub limit: Option<u64>,
    /// Pagination offset (default 0).
    pub offset: Option<u64>,
}

/// Public representation of a pending Vault expiration entry.
#[derive(Serialize)]
pub struct WhitelistGrantView {
    /// Entry UUID.
    pub id: Uuid,
    /// Normalized CIDR pushed to Vault (`x.x.x.x/32` or `xxxx::/64`).
    pub target_address: String,
    /// Target Vault `whitelist` group UUID, when recorded.
    pub vault_group_id: Option<Uuid>,
    /// Target Vault `whitelist` group name.
    pub vault_group_name: String,
    /// Scheduled UTC cleanup timestamp (`05:00` UTC by default).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Paginated pending expiration listing response.
#[derive(Serialize)]
pub struct ListGrantsResponse {
    /// Pending expiration rows ordered earliest-expiration-first.
    pub grants: Vec<WhitelistGrantView>,
    /// Total matching rows across pages.
    pub total: u64,
}

/// Lists pending scheduled Vault expirations (Master-only).
///
/// Only finite entries waiting for scheduled deletion from Vault are persisted in
/// `whitelist_grants`. Infinite whitelists and already-cleaned/revoked entries are not stored.
///
/// # Errors
///
/// Returns `400 BadRequest` for unknown status filters or `403 Forbidden` for Daughter keys.
pub async fn list_grants(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    StrictQuery(query): StrictQuery<ListGrantsQuery>,
) -> Result<Json<ListGrantsResponse>, AppError> {
    require_master(&caller)?;

    let mut select = whitelist_grant::Entity::find();
    if let Some(group_name) = query
        .group_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(whitelist_grant::Column::VaultGroupName.eq(group_name));
    }

    let now = OffsetDateTime::now_utc();
    if let Some(status) = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = match status.to_ascii_lowercase().as_str() {
            "upcoming" | "active" | "scheduled" => {
                select.filter(whitelist_grant::Column::ExpiresAt.gt(now))
            }
            "due" | "pending_cleanup" => select.filter(whitelist_grant::Column::ExpiresAt.lte(now)),
            other => {
                return Err(AppError::BadRequest(format!(
                    "Invalid status filter '{other}' (expected upcoming or due)"
                )));
            }
        };
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);
    let total = select.clone().count(&state.db).await?;
    let rows = select
        .order_by_asc(whitelist_grant::Column::ExpiresAt)
        .limit(limit)
        .offset(offset)
        .all(&state.db)
        .await?;

    Ok(Json(ListGrantsResponse {
        grants: rows.into_iter().map(to_grant_view).collect(),
        total,
    }))
}

/// Immediately removes a pending expiration target from `simply_ip_vault` and deletes its tracking
/// row from `whitelist_grants` (Master-only).
///
/// # Errors
///
/// Returns `403 Forbidden` for Daughter keys, `404 NotFound` if the row does not exist, or
/// `502`/`503` if Vault deletion fails.
pub async fn revoke_grant(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(grant_id): StrictPath<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_master(&caller)?;

    let grant = whitelist_grant::Entity::find_by_id(grant_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("Scheduled expiration entry not found".to_owned()))?;

    state
        .vault_client
        .delete_whitelist_ip(
            &grant.target_address,
            grant.vault_group_id,
            &grant.vault_group_name,
            state.config.vault_delete_hard,
        )
        .await?;

    whitelist_grant::Entity::delete_by_id(grant.id)
        .exec(&state.db)
        .await?;

    create_audit_log(
        &state.db,
        AuditActor::from_key(&caller),
        client_ip,
        "GRANT_MANUAL_REVOKE",
        Some(format!("whitelist_grant:{grant_id}")),
        Some(format!(
            "{} in {}",
            grant.target_address, grant.vault_group_name
        )),
    )
    .await?;

    Ok(Json(json!({
        "status": "revoked",
        "id": grant_id,
        "target_address": grant.target_address,
        "vault_group_name": grant.vault_group_name
    })))
}

/// Runs an immediate cleanup sweep of due expired whitelist entries against `simply_ip_vault` and
/// records an audit log entry (Master-only).
///
/// # Errors
///
/// Returns `403 Forbidden` for Daughter keys or `AppError::Database` on query errors.
pub async fn trigger_cleanup(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
) -> Result<Json<CleanupReport>, AppError> {
    require_master(&caller)?;
    let report = run_cleanup_sweep(&state, OffsetDateTime::now_utc()).await?;

    create_audit_log(
        &state.db,
        AuditActor::from_key(&caller),
        client_ip,
        "MAINTENANCE_CLEANUP",
        Some("whitelist_grants".to_owned()),
        Some(format!(
            "checked={}, removed={}, failed={}, purged_audit_logs={}",
            report.checked, report.removed_from_vault, report.failed, report.purged_audit_logs
        )),
    )
    .await?;

    Ok(Json(report))
}

fn to_grant_view(g: whitelist_grant::Model) -> WhitelistGrantView {
    WhitelistGrantView {
        id: g.id,
        target_address: g.target_address,
        vault_group_id: g.vault_group_id,
        vault_group_name: g.vault_group_name,
        expires_at: g.expires_at,
    }
}
