//! Audit trail writer and Master-only `GET /api/audit-logs` query endpoint.

use std::net::IpAddr;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::guards::require_master;
use crate::entities::{api_key, audit_log};
use crate::error::AppError;
use crate::extract::StrictQuery;
use crate::middleware::AuthenticatedKey;
use crate::state::AppState;

/// Denormalized actor identity stamped onto every audit log row.
#[derive(Clone, Debug)]
pub struct AuditActor {
    /// Acting API key ID (`None` for anonymous visitor submissions).
    pub api_key_id: Option<Uuid>,
    /// Acting key display name (or `"public-visitor"`).
    pub api_key_name: String,
    /// Acting key prefix (or link token prefix).
    pub api_key_prefix: String,
}

impl AuditActor {
    /// Builds an actor snapshot from an authenticated API key.
    #[must_use]
    pub fn from_key(key: &api_key::Model) -> Self {
        Self {
            api_key_id: Some(key.id),
            api_key_name: key.name.clone(),
            api_key_prefix: key.prefix.clone(),
        }
    }

    /// Builds an actor snapshot for a public visitor consuming a whitelist link.
    #[must_use]
    pub fn public_visitor(link_prefix: &str) -> Self {
        Self {
            api_key_id: None,
            api_key_name: "public-visitor".to_owned(),
            api_key_prefix: link_prefix.to_owned(),
        }
    }
}

/// Inserts a single audit trail row using the supplied connection or transaction.
///
/// # Errors
///
/// Propagates database insertion errors.
pub async fn create_audit_log<C: ConnectionTrait>(
    db: &C,
    actor: AuditActor,
    client_ip: IpAddr,
    action: &str,
    target_resource: Option<String>,
    details: Option<String>,
) -> Result<(), DbErr> {
    let entry = audit_log::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(actor.api_key_id),
        api_key_name: Set(actor.api_key_name),
        api_key_prefix: Set(actor.api_key_prefix),
        client_ip: Set(client_ip.to_canonical().to_string()),
        action: Set(action.to_owned()),
        target_resource: Set(target_resource),
        details: Set(details),
        timestamp: Set(Utc::now()),
    };
    entry.insert(db).await?;
    Ok(())
}

/// Query filters accepted by `GET /api/audit-logs`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogsQuery {
    /// Maximum number of entries to return (1..=500, default 100).
    pub limit: Option<u64>,
    /// Pagination offset (default 0).
    pub offset: Option<u64>,
    /// Exact action filter (e.g. `KEY_CREATE`, `LINK_USED`).
    pub action: Option<String>,
    /// Filter by acting API key UUID.
    pub api_key_id: Option<Uuid>,
}

/// Serialized audit log entry.
#[derive(Serialize)]
pub struct AuditLogItem {
    /// Audit entry ID.
    pub id: Uuid,
    /// Acting API key ID, if applicable and not later deleted.
    pub api_key_id: Option<Uuid>,
    /// Key name or visitor label snapshot.
    pub api_key_name: String,
    /// Key or token prefix snapshot.
    pub api_key_prefix: String,
    /// Client IP resolved at request time.
    pub client_ip: String,
    /// Action name.
    pub action: String,
    /// Targeted resource identifier.
    pub target_resource: Option<String>,
    /// Human-readable operation details.
    pub details: Option<String>,
    /// UTC timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Paginated audit log listing response.
#[derive(Serialize)]
pub struct AuditLogsResponse {
    /// Matching audit log rows ordered newest-first.
    pub logs: Vec<AuditLogItem>,
    /// Total matching rows across all pages.
    pub total: u64,
}

/// Lists audit log entries (Master-only).
///
/// # Errors
///
/// Returns `403 Forbidden` for Daughter keys or `400 BadRequest` for invalid filters.
pub async fn list_audit_logs(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    StrictQuery(query): StrictQuery<AuditLogsQuery>,
) -> Result<Json<AuditLogsResponse>, AppError> {
    require_master(&caller)?;

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);

    let mut select = audit_log::Entity::find();
    if let Some(action) = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = select.filter(audit_log::Column::Action.eq(action));
    }
    if let Some(key_id) = query.api_key_id {
        select = select.filter(audit_log::Column::ApiKeyId.eq(key_id));
    }

    let total = select.clone().count(&state.db).await?;
    let rows = select
        .order_by_desc(audit_log::Column::Timestamp)
        .limit(limit)
        .offset(offset)
        .all(&state.db)
        .await?;

    let logs = rows
        .into_iter()
        .map(|row| AuditLogItem {
            id: row.id,
            api_key_id: row.api_key_id,
            api_key_name: row.api_key_name,
            api_key_prefix: row.api_key_prefix,
            client_ip: row.client_ip,
            action: row.action,
            target_resource: row.target_resource,
            details: row.details,
            timestamp: row.timestamp,
        })
        .collect();

    Ok(Json(AuditLogsResponse { logs, total }))
}
