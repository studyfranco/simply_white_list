//! Audit trail writer and Master-only `GET /api/audit-logs` query endpoint.

use std::net::IpAddr;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, Condition, ConnectionTrait, DbErr,
    EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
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
        timestamp: Set(OffsetDateTime::now_utc()),
    };
    entry.insert(db).await?;
    Ok(())
}

/// Query filters accepted by `GET /api/audit-logs`.
///
/// Mirrors the standardized ecosystem filter set (`action`, `client_ip`, `api_key`, `since`,
/// `until`) plus a general `search` substring filter and optional legacy `api_key_id`.
#[derive(Debug, Default, Deserialize)]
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
    /// Filter by acting key name, key/token prefix substring, or UUID.
    pub api_key: Option<String>,
    /// Filter by client IP substring.
    pub client_ip: Option<String>,
    /// Filter by start timestamp (inclusive, RFC 3339).
    pub since: Option<String>,
    /// Filter by end timestamp (inclusive, RFC 3339).
    pub until: Option<String>,
    /// Free-text substring search across action, actor, client IP, target resource, and details.
    pub search: Option<String>,
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn parse_rfc3339_utc(param: &str, raw: &str) -> Result<OffsetDateTime, AppError> {
    OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .map(|dt| dt.to_offset(time::UtcOffset::UTC))
        .map_err(|_| AppError::BadRequest(format!("Malformed '{param}' RFC 3339 timestamp")))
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
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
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
    if let Some(action) = non_empty_trimmed(query.action.as_deref()) {
        select = select.filter(audit_log::Column::Action.eq(action));
    }
    if let Some(key_id) = query.api_key_id {
        select = select.filter(audit_log::Column::ApiKeyId.eq(key_id));
    }
    if let Some(client_ip) = non_empty_trimmed(query.client_ip.as_deref()) {
        select = select.filter(audit_log::Column::ClientIp.contains(client_ip));
    }
    if let Some(key_filter) = non_empty_trimmed(query.api_key.as_deref()) {
        let mut cond = Condition::any()
            .add(audit_log::Column::ApiKeyName.contains(key_filter))
            .add(audit_log::Column::ApiKeyPrefix.contains(key_filter));
        if let Ok(uuid) = Uuid::parse_str(key_filter) {
            cond = cond.add(audit_log::Column::ApiKeyId.eq(uuid));
        }
        select = select.filter(cond);
    }
    if let Some(since_raw) = non_empty_trimmed(query.since.as_deref()) {
        let since_dt = parse_rfc3339_utc("since", since_raw)?;
        select = select.filter(audit_log::Column::Timestamp.gte(since_dt));
    }
    if let Some(until_raw) = non_empty_trimmed(query.until.as_deref()) {
        let until_dt = parse_rfc3339_utc("until", until_raw)?;
        select = select.filter(audit_log::Column::Timestamp.lte(until_dt));
    }
    if let Some(search) = non_empty_trimmed(query.search.as_deref()) {
        let cond = Condition::any()
            .add(audit_log::Column::Action.contains(search))
            .add(audit_log::Column::ApiKeyName.contains(search))
            .add(audit_log::Column::ApiKeyPrefix.contains(search))
            .add(audit_log::Column::ClientIp.contains(search))
            .add(audit_log::Column::TargetResource.contains(search))
            .add(audit_log::Column::Details.contains(search));
        select = select.filter(cond);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_empty_trimmed_ignores_whitespace_only() {
        assert_eq!(non_empty_trimmed(None), None);
        assert_eq!(non_empty_trimmed(Some("")), None);
        assert_eq!(non_empty_trimmed(Some("   \t\n ")), None);
        assert_eq!(
            non_empty_trimmed(Some("  KEY_CREATE  ")),
            Some("KEY_CREATE")
        );
    }

    #[test]
    fn parse_rfc3339_utc_accepts_valid_and_rejects_malformed() {
        let parsed = parse_rfc3339_utc("since", "2026-11-15T12:30:00Z").expect("valid RFC 3339");
        assert_eq!(parsed, time::macros::datetime!(2026-11-15 12:30 UTC));

        let with_offset =
            parse_rfc3339_utc("until", "2026-11-15T14:30:00+02:00").expect("valid offset");
        assert_eq!(with_offset, parsed);

        assert!(parse_rfc3339_utc("since", "not-a-timestamp").is_err());
    }
}
