//! Creation, inspection, revocation, and deletion of whitelist invitation links.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, Condition, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::api::guards::{ensure_can_target_group, sanitize_multiline, sanitize_single_line};
use crate::crypto::{generate_link_token, safe_prefix, sha256_hex};
use crate::entities::{api_key, link_usage, whitelist_link};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath, StrictQuery};
use crate::middleware::{AuthenticatedKey, ClientIp};
use crate::state::AppState;

/// Request payload for `POST /api/links`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateLinkPayload {
    /// Target `whitelist` group name in `simply_ip_vault`.
    pub group_name: String,
    /// Optional creator cause/reason embedded into the Vault IP entry `cause`.
    pub cause_note: Option<String>,
    /// Welcome message revealed to visitors once their IP registration succeeds.
    pub welcome_message: String,
    /// Whether private/local IPs (`RFC1918`, `CGNAT`, `ULA`) are allowed for visitors using this
    /// link (defaults to `false`). Loopback and link-local addresses are always ignored.
    pub allow_private_ips: Option<bool>,
    /// Retention days for whitelisted IPs registered via this link (`0` = infinite; `N >= 1` =
    /// `N` days + remaining window until the daily cleanup run).
    pub whitelist_duration_days: Option<i32>,
    /// Link validity duration in hours (mutually exclusive with `ttl_seconds`).
    pub ttl_hours: Option<i64>,
    /// Link validity duration in seconds (mutually exclusive with `ttl_hours`).
    pub ttl_seconds: Option<i64>,
    /// Maximum allowed usages (`0` = unlimited when permitted by global ceiling).
    pub max_uses: Option<i32>,
}

/// Optional query filters for `GET /api/links`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLinksQuery {
    /// Filter by owner key ID (Master-only; rejected for Daughter keys targeting other IDs).
    pub owner_key_id: Option<Uuid>,
    /// Filter by computed status (`active`, `expired`, `exhausted`, `revoked`).
    pub status: Option<String>,
    /// Maximum results to return (1..=500, default 100).
    pub limit: Option<u64>,
    /// Pagination offset (default 0).
    pub offset: Option<u64>,
}

/// Public representation of a whitelist link returned to its owner or Master.
#[derive(Serialize)]
pub struct LinkSummary {
    /// Link UUID.
    pub id: Uuid,
    /// Owning API key ID, if still present.
    pub owner_key_id: Option<Uuid>,
    /// Owning key name stamped on creation/reassignment.
    pub owner_key_name: String,
    /// Safe leading 8 chars of the link token.
    pub token_prefix: String,
    /// Unsealed public URL token so authorized owners can re-copy the invitation URL.
    pub token: String,
    /// Relative shareable path (`/l/<token>`).
    pub share_path: String,
    /// Optional resolved Vault group UUID.
    pub vault_group_id: Option<Uuid>,
    /// Target Vault whitelist group name.
    pub vault_group_name: String,
    /// Cause note configured by the creating key.
    pub cause_note: String,
    /// Welcome message shown to visitors post-registration.
    pub welcome_message: String,
    /// Whether private/local IPs are accepted when consuming this link.
    pub allow_private_ips: bool,
    /// Whitelist retention in days (`0` = infinite; `N >= 1` = N days + until daily cleanup).
    pub whitelist_duration_days: i32,
    /// Usage limit (`0` = unlimited).
    pub max_uses: i32,
    /// Consumed usage count so far.
    pub used_count: i32,
    /// Derived lifecycle status (`active`, `expired`, `exhausted`, or `revoked`).
    pub status: &'static str,
    /// UTC expiration timestamp of the invitation link itself.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Administrative revocation flag.
    pub is_revoked: bool,
    /// Creation timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last modification timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A recorded visitor submission under `GET /api/links/{id}`.
#[derive(Serialize)]
pub struct LinkUsageView {
    /// Usage event UUID.
    pub id: Uuid,
    /// Visitor's submitted name.
    pub visitor_name: String,
    /// Detected and registered IPv4 `/32` CIDR, if any.
    pub detected_ipv4: Option<String>,
    /// Detected and registered IPv6 `/64` CIDR, if any.
    pub detected_ipv6_cidr: Option<String>,
    /// Full composed `cause` string sent to `simply_ip_vault`.
    pub applied_cause: String,
    /// Submitter's HTTP request IP.
    pub client_ip: String,
    /// Submission timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Detailed view returned by `GET /api/links/{id}`.
#[derive(Serialize)]
pub struct LinkDetailsResponse {
    /// Link summary metadata.
    pub link: LinkSummary,
    /// History of visitor submissions ordered newest-first.
    pub usages: Vec<LinkUsageView>,
}

/// Paginated response returned by `GET /api/links`.
#[derive(Serialize)]
pub struct ListLinksResponse {
    /// Matching links ordered newest-first.
    pub links: Vec<LinkSummary>,
    /// Total matching rows across pages.
    pub total: u64,
}

/// Computes the canonical lifecycle status label for a [`whitelist_link::Model`].
#[must_use]
pub fn compute_link_status(link: &whitelist_link::Model, now: OffsetDateTime) -> &'static str {
    if link.is_revoked {
        "revoked"
    } else if link.expires_at <= now {
        "expired"
    } else if link.max_uses > 0 && link.used_count >= link.max_uses {
        "exhausted"
    } else {
        "active"
    }
}

/// Lists whitelist links visible to the caller (Master sees all; Daughter sees own links only).
///
/// # Errors
///
/// Returns `400 BadRequest` for invalid status filters or `403 Forbidden` if a Daughter key tries
/// to filter another key's `owner_key_id`.
pub async fn list_links(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    StrictQuery(query): StrictQuery<ListLinksQuery>,
) -> Result<Json<ListLinksResponse>, AppError> {
    let mut select = whitelist_link::Entity::find();
    if caller.is_master {
        if let Some(owner_id) = query.owner_key_id {
            select = select.filter(whitelist_link::Column::OwnerKeyId.eq(owner_id));
        }
    } else {
        if let Some(requested_owner) = query.owner_key_id
            && requested_owner != caller.id
        {
            return Err(AppError::Forbidden(
                "Daughter keys may only view their own whitelist links".to_owned(),
            ));
        }
        select = select.filter(whitelist_link::Column::OwnerKeyId.eq(caller.id));
    }

    let now = OffsetDateTime::now_utc();
    if let Some(status_raw) = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        select = apply_status_filter(select, status_raw, now)?;
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);

    let total = select.clone().count(&state.db).await?;
    let rows = select
        .order_by_desc(whitelist_link::Column::CreatedAt)
        .limit(limit)
        .offset(offset)
        .all(&state.db)
        .await?;

    let mut links = Vec::with_capacity(rows.len());
    for row in rows {
        links.push(to_link_summary(&state, row, now)?);
    }

    Ok(Json(ListLinksResponse { links, total }))
}

/// Creates a new whitelist invitation link targeting an authorized Vault `whitelist` group.
///
/// # Errors
///
/// Returns `400` if TTL/max-use/duration ceilings or text validation fails, `403` if a Daughter
/// key lacks permission for the requested Vault group, or `502`/`503` on Vault errors.
pub async fn create_link(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateLinkPayload>,
) -> Result<impl IntoResponse, AppError> {
    let group_name = sanitize_single_line(&payload.group_name, "group_name", 120, false)?;
    let cause_note = match payload.cause_note.as_deref() {
        Some(raw) => sanitize_single_line(raw, "cause_note", 200, true)?,
        None => String::new(),
    };
    let welcome_message = sanitize_multiline(&payload.welcome_message, "welcome_message", 2000)?;
    let allow_private_ips = payload.allow_private_ips.unwrap_or(false);

    let ttl_secs = resolve_ttl_seconds(&state, &caller, payload.ttl_hours, payload.ttl_seconds)?;
    let max_uses = resolve_max_uses(&state, &caller, payload.max_uses)?;
    let duration_days = resolve_duration_days(&state, &caller, payload.whitelist_duration_days)?;

    let vault_group =
        ensure_can_target_group(&state.db, &state.vault_client, &caller, &group_name).await?;

    let raw_token = generate_link_token();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let token_prefix = safe_prefix(&raw_token);
    let token_ciphertext = state.cipher.seal(&raw_token)?;

    let now = OffsetDateTime::now_utc();
    let expires_at = now + Duration::seconds(ttl_secs);
    let link_id = Uuid::new_v4();

    let txn = state.db.begin().await?;
    let inserted = whitelist_link::ActiveModel {
        id: Set(link_id),
        owner_key_id: Set(Some(caller.id)),
        owner_key_name: Set(caller.name.clone()),
        token_hash: Set(token_hash),
        token_prefix: Set(token_prefix.clone()),
        token_ciphertext: Set(token_ciphertext),
        vault_group_id: Set(Some(vault_group.id)),
        vault_group_name: Set(vault_group.name.clone()),
        cause_note: Set(cause_note),
        welcome_message: Set(welcome_message),
        allow_private_ips: Set(allow_private_ips),
        whitelist_duration_days: Set(duration_days),
        max_uses: Set(max_uses),
        used_count: Set(0),
        expires_at: Set(expires_at),
        is_revoked: Set(false),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "LINK_CREATE",
        Some(format!("whitelist_link:{} ({token_prefix})", inserted.id)),
        Some(format!(
            "group={}, ttl_secs={ttl_secs}, max_uses={max_uses}, duration_days={duration_days}, allow_private={allow_private_ips}",
            vault_group.name
        )),
    )
    .await?;
    txn.commit().await?;

    let summary = to_link_summary(&state, inserted, now)?;
    Ok((StatusCode::CREATED, Json(summary)))
}

/// Returns link details and recorded visitor usages for `link_id`. Enforces ownership scope.
///
/// # Errors
///
/// Returns `404 NotFound` if the link does not exist or belongs to another key.
pub async fn get_link(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    StrictPath(link_id): StrictPath<Uuid>,
) -> Result<Json<LinkDetailsResponse>, AppError> {
    let link = load_scoped_link(&state, &caller, link_id).await?;
    let usages = link_usage::Entity::find()
        .filter(link_usage::Column::LinkId.eq(link.id))
        .order_by_desc(link_usage::Column::CreatedAt)
        .all(&state.db)
        .await?;

    let summary = to_link_summary(&state, link, OffsetDateTime::now_utc())?;
    let usage_views = usages
        .into_iter()
        .map(|u| LinkUsageView {
            id: u.id,
            visitor_name: u.visitor_name,
            detected_ipv4: u.detected_ipv4,
            detected_ipv6_cidr: u.detected_ipv6_cidr,
            applied_cause: u.applied_cause,
            client_ip: u.client_ip,
            created_at: u.created_at,
        })
        .collect();

    Ok(Json(LinkDetailsResponse {
        link: summary,
        usages: usage_views,
    }))
}

/// Soft-revokes a whitelist link (`is_revoked = true`), preserving its usage history.
///
/// # Errors
///
/// Returns `404 NotFound` if missing or outside the caller's ownership scope.
pub async fn revoke_link(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(link_id): StrictPath<Uuid>,
) -> Result<Json<LinkSummary>, AppError> {
    let link = load_scoped_link(&state, &caller, link_id).await?;
    let now = OffsetDateTime::now_utc();

    let mut active: whitelist_link::ActiveModel = link.clone().into();
    active.is_revoked = Set(true);
    active.updated_at = Set(now);

    let txn = state.db.begin().await?;
    let updated = active.update(&txn).await?;
    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "LINK_REVOKE",
        Some(format!(
            "whitelist_link:{} ({})",
            updated.id, updated.token_prefix
        )),
        Some(format!("group={}", updated.vault_group_name)),
    )
    .await?;
    txn.commit().await?;

    to_link_summary(&state, updated, now).map(Json)
}

/// Permanently deletes a whitelist link (cascading `link_usages`; any pending finite
/// `whitelist_grants` cleanup entries remain in place until Vault expiration).
///
/// # Errors
///
/// Returns `404 NotFound` if missing or outside the caller's ownership scope.
pub async fn delete_link(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(link_id): StrictPath<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let link = load_scoped_link(&state, &caller, link_id).await?;

    let txn = state.db.begin().await?;
    whitelist_link::Entity::delete_by_id(link.id)
        .exec(&txn)
        .await?;
    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "LINK_DELETE",
        Some(format!(
            "whitelist_link:{} ({})",
            link.id, link.token_prefix
        )),
        Some(format!("group={}", link.vault_group_name)),
    )
    .await?;
    txn.commit().await?;

    Ok(Json(json!({
        "status": "deleted",
        "id": link_id
    })))
}

async fn load_scoped_link(
    state: &AppState,
    caller: &api_key::Model,
    link_id: Uuid,
) -> Result<whitelist_link::Model, AppError> {
    let link = whitelist_link::Entity::find_by_id(link_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("Whitelist link not found".to_owned()))?;

    if !caller.is_master && link.owner_key_id != Some(caller.id) {
        return Err(AppError::NotFound("Whitelist link not found".to_owned()));
    }
    Ok(link)
}

fn to_link_summary(
    state: &AppState,
    row: whitelist_link::Model,
    now: OffsetDateTime,
) -> Result<LinkSummary, AppError> {
    let token = state.cipher.unseal(&row.token_ciphertext).map_err(|err| {
        tracing::error!(link_id = %row.id, error = %err, "Failed to unseal link token");
        AppError::Internal("Stored link token could not be decrypted".to_owned())
    })?;
    let status = compute_link_status(&row, now);
    Ok(LinkSummary {
        id: row.id,
        owner_key_id: row.owner_key_id,
        owner_key_name: row.owner_key_name,
        token_prefix: row.token_prefix,
        share_path: format!("/l/{token}"),
        token,
        vault_group_id: row.vault_group_id,
        vault_group_name: row.vault_group_name,
        cause_note: row.cause_note,
        welcome_message: row.welcome_message,
        allow_private_ips: row.allow_private_ips,
        whitelist_duration_days: row.whitelist_duration_days,
        max_uses: row.max_uses,
        used_count: row.used_count,
        status,
        expires_at: row.expires_at,
        is_revoked: row.is_revoked,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn resolve_ttl_seconds(
    state: &AppState,
    caller: &api_key::Model,
    ttl_hours: Option<i64>,
    ttl_seconds: Option<i64>,
) -> Result<i64, AppError> {
    let ttl_secs = match (ttl_hours, ttl_seconds) {
        (Some(hours), None) => {
            if hours < 1 {
                return Err(AppError::BadRequest("ttl_hours must be >= 1".to_owned()));
            }
            hours
                .checked_mul(3600)
                .ok_or_else(|| AppError::BadRequest("ttl_hours overflows bounds".to_owned()))?
        }
        (None, Some(secs)) => {
            if secs < 1 {
                return Err(AppError::BadRequest("ttl_seconds must be >= 1".to_owned()));
            }
            secs
        }
        (None, None) => {
            if state.config.default_link_ttl_hours < 1 {
                return Err(AppError::Internal(
                    "Configured default_link_ttl_hours must be >= 1".to_owned(),
                ));
            }
            state
                .config
                .default_link_ttl_hours
                .checked_mul(3600)
                .ok_or_else(|| {
                    AppError::Internal(
                        "Configured default_link_ttl_hours overflows bounds".to_owned(),
                    )
                })?
        }
        (Some(_), Some(_)) => {
            return Err(AppError::BadRequest(
                "Provide either ttl_hours or ttl_seconds, not both".to_owned(),
            ));
        }
    };

    let bypass = caller.is_master && state.config.master_bypass_link_limits;
    if !bypass {
        let max_secs = state
            .config
            .max_link_ttl_hours
            .checked_mul(3600)
            .ok_or_else(|| {
                AppError::Internal("Configured max_link_ttl_hours overflows bounds".to_owned())
            })?;
        if ttl_secs > max_secs {
            return Err(AppError::BadRequest(format!(
                "Requested link TTL exceeds configured maximum of {} hour(s) ({max_secs}s)",
                state.config.max_link_ttl_hours
            )));
        }
    }
    if ttl_secs > 315_360_000 {
        return Err(AppError::BadRequest(
            "Link TTL exceeds absolute upper bound of 10 years".to_owned(),
        ));
    }

    Ok(ttl_secs)
}

fn resolve_max_uses(
    state: &AppState,
    caller: &api_key::Model,
    requested: Option<i32>,
) -> Result<i32, AppError> {
    let max_uses = requested.unwrap_or(state.config.default_link_max_uses);
    if max_uses < 0 {
        return Err(AppError::BadRequest(
            "max_uses must be >= 0 (0 = unlimited)".to_owned(),
        ));
    }

    let bypass = caller.is_master && state.config.master_bypass_link_limits;
    if !bypass {
        let cap = state.config.max_link_max_uses;
        if cap > 0 && (max_uses == 0 || max_uses > cap) {
            return Err(AppError::BadRequest(format!(
                "Requested max_uses ({max_uses}) exceeds configured maximum of {cap}"
            )));
        }
    }
    Ok(max_uses)
}

fn resolve_duration_days(
    state: &AppState,
    caller: &api_key::Model,
    requested: Option<i32>,
) -> Result<i32, AppError> {
    let days = requested.unwrap_or(state.config.default_whitelist_duration_days);
    if !(0..=3650).contains(&days) {
        return Err(AppError::BadRequest(
            "whitelist_duration_days must be between 0 (infinite) and 3650".to_owned(),
        ));
    }

    let bypass = caller.is_master && state.config.master_bypass_link_limits;
    if !bypass {
        let cap = state.config.max_whitelist_duration_days;
        if cap > 0 && (days == 0 || days > cap) {
            return Err(AppError::BadRequest(format!(
                "Requested whitelist_duration_days ({days}) exceeds configured maximum of {cap} day(s)"
            )));
        }
    }
    Ok(days)
}

fn apply_status_filter(
    select: sea_orm::Select<whitelist_link::Entity>,
    status: &str,
    now: OffsetDateTime,
) -> Result<sea_orm::Select<whitelist_link::Entity>, AppError> {
    match status.to_ascii_lowercase().as_str() {
        "revoked" => Ok(select.filter(whitelist_link::Column::IsRevoked.eq(true))),
        "expired" => Ok(select
            .filter(whitelist_link::Column::IsRevoked.eq(false))
            .filter(whitelist_link::Column::ExpiresAt.lte(now))),
        "exhausted" => Ok(select
            .filter(whitelist_link::Column::IsRevoked.eq(false))
            .filter(whitelist_link::Column::ExpiresAt.gt(now))
            .filter(whitelist_link::Column::MaxUses.gt(0))
            .filter(
                Expr::col(whitelist_link::Column::UsedCount)
                    .gte(Expr::col(whitelist_link::Column::MaxUses)),
            )),
        "active" => Ok(select
            .filter(whitelist_link::Column::IsRevoked.eq(false))
            .filter(whitelist_link::Column::ExpiresAt.gt(now))
            .filter(
                Condition::any()
                    .add(whitelist_link::Column::MaxUses.eq(0))
                    .add(
                        Expr::col(whitelist_link::Column::UsedCount)
                            .lt(Expr::col(whitelist_link::Column::MaxUses)),
                    ),
            )),
        other => Err(AppError::BadRequest(format!(
            "Invalid status filter '{other}' (expected active, expired, exhausted, or revoked)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::config::{Config, TrustedProxies};
    use crate::crypto::SecretCipher;
    use crate::db;
    use crate::master::MasterPin;
    use crate::vault_client::VaultClient;

    fn dummy_config(default_ttl_hours: i64, max_ttl_hours: i64) -> Config {
        Config {
            host: "127.0.0.1".to_owned(),
            port: 3004,
            database_url: "sqlite::memory:".to_owned(),
            max_body_bytes: 1024 * 1024,
            encryption_key_raw: None,
            vault_base_url: None,
            vault_api_key: None,
            vault_signing_secret: None,
            vault_timeout_secs: 5,
            vault_delete_hard: false,
            ipv4_probe_url: None,
            ipv6_probe_url: None,
            probe_allowed_origin: None,
            probe_token_ttl_secs: 120,
            probe_signing_secret: None,
            default_link_ttl_hours: default_ttl_hours,
            max_link_ttl_hours: max_ttl_hours,
            default_link_max_uses: 1,
            max_link_max_uses: 5,
            default_whitelist_duration_days: 1,
            max_whitelist_duration_days: 0,
            whitelist_cleanup_hour: 5,
            whitelist_cleanup_minute: 0,
            audit_log_retention_days: 365,
            master_bypass_link_limits: false,
            trusted_proxies: TrustedProxies::default(),
            bootstrap_subnet: None,
            initial_master_key: None,
            initial_master_signing_secret: None,
            public_rate_limit_per_minute: 180,
            api_rate_limit_per_minute: 300,
            static_dir: PathBuf::from("static"),
        }
    }

    fn dummy_caller() -> api_key::Model {
        let now = OffsetDateTime::now_utc();
        api_key::Model {
            id: Uuid::new_v4(),
            name: "test-master".to_owned(),
            key_hash: "0".repeat(64),
            signing_secret: None,
            prefix: "swl_test".to_owned(),
            is_master: true,
            parent_key_id: None,
            bound_ips: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn resolve_ttl_seconds_rejects_overflowing_hours_and_config_bounds() {
        let conn = db::connect_and_migrate("sqlite::memory:")
            .await
            .expect("sqlite memory");
        let cipher = Arc::new(SecretCipher::from_raw(None).expect("plain cipher"));
        let caller = dummy_caller();
        let overflow_hours = 2_562_047_788_015_216_i64;

        let normal_cfg = dummy_config(24, 72);
        let normal_vault = VaultClient::from_config(&normal_cfg).expect("vault client");
        let normal_state = AppState::from_parts(
            conn.clone(),
            normal_cfg,
            Arc::clone(&cipher),
            MasterPin::pinned(caller.id),
            normal_vault,
        );
        let user_err = resolve_ttl_seconds(&normal_state, &caller, Some(overflow_hours), None)
            .expect_err("overflowing ttl_hours must fail");
        assert!(matches!(user_err, AppError::BadRequest(_)));

        let bad_default_cfg = dummy_config(overflow_hours, overflow_hours);
        let bad_default_vault = VaultClient::from_config(&bad_default_cfg).expect("vault client");
        let bad_default_state = AppState::from_parts(
            conn.clone(),
            bad_default_cfg,
            Arc::clone(&cipher),
            MasterPin::pinned(caller.id),
            bad_default_vault,
        );
        let default_err = resolve_ttl_seconds(&bad_default_state, &caller, None, None)
            .expect_err("overflowing default_link_ttl_hours must fail");
        assert!(matches!(default_err, AppError::Internal(_)));

        let bad_max_cfg = dummy_config(24, overflow_hours);
        let bad_max_vault = VaultClient::from_config(&bad_max_cfg).expect("vault client");
        let bad_max_state = AppState::from_parts(
            conn,
            bad_max_cfg,
            cipher,
            MasterPin::pinned(caller.id),
            bad_max_vault,
        );
        let max_err = resolve_ttl_seconds(&bad_max_state, &caller, Some(1), None)
            .expect_err("overflowing max_link_ttl_hours must fail");
        assert!(matches!(max_err, AppError::Internal(_)));
    }
}
