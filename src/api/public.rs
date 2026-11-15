//! Unauthenticated public endpoints for whitelist link landing pages, dual-stack IP probing,
//! and visitor IP submission.

use std::net::IpAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    CACHE_CONTROL, CONTENT_TYPE,
};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, Condition, EntityTrait, QueryFilter,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::api::guards::sanitize_single_line;
use crate::api::links::compute_link_status;
use crate::cleanup::{compute_whitelist_expiry, sync_grant_expiration};
use crate::crypto::sha256_hex;
use crate::entities::{api_key, link_usage, whitelist_link};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::ip_detect::{
    IpFamily, ProbeTokenError, normalize_for_probe, normalize_for_whitelist, sign_probe_token,
    verify_probe_token,
};
use crate::middleware::{extract_peer_ip, resolve_client_ip};
use crate::state::AppState;

/// Non-sensitive status payload returned by `GET /public/links/{token}` before consumption.
/// Deliberately omits `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name`.
#[derive(Serialize)]
pub struct PublicLinkStatusResponse {
    /// Lifecycle status (`active`, `expired`, `exhausted`, or `revoked`).
    pub status: &'static str,
    /// Convenience boolean (`true` iff `status == "active"`).
    pub active: bool,
    /// Expiration timestamp of the link itself (UTC).
    pub expires_at: DateTime<Utc>,
    /// Remaining usage slots (`None` when unlimited `max_uses == 0`).
    pub remaining_uses: Option<i32>,
    /// Optional IPv4-only probe URL configured by the operator.
    pub ipv4_probe_url: Option<String>,
    /// Optional IPv6-only probe URL configured by the operator.
    pub ipv6_probe_url: Option<String>,
}

/// Request payload for `POST /public/links/{token}/submit`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPublicLinkPayload {
    /// Visitor's display name ("What is your name?").
    pub visitor_name: String,
    /// Optional signed IPv4 probe proof token obtained from `IPV4_PROBE_URL`.
    pub v4_proof_token: Option<String>,
    /// Optional signed IPv6 `/64` probe proof token obtained from `IPV6_PROBE_URL`.
    pub v6_proof_token: Option<String>,
}

/// Response returned after successful IP detection and Vault registration.
#[derive(Serialize)]
pub struct SubmitPublicLinkResponse {
    /// Result status (`"whitelisted"`).
    pub status: &'static str,
    /// Sanitized visitor name.
    pub visitor_name: String,
    /// Registered IPv4 `/32` CIDR, if detected and pushed.
    pub detected_ipv4: Option<String>,
    /// Registered IPv6 `/64` CIDR, if detected and pushed.
    pub detected_ipv6: Option<String>,
    /// Configured whitelist duration in days (`0` = infinite).
    pub whitelist_duration_days: i32,
    /// Scheduled UTC expiration instant when the 05:00 cron removes this grant (`None` = infinite).
    pub whitelist_expires_at: Option<DateTime<Utc>>,
    /// Composed cause attached to the Vault record.
    pub applied_cause: String,
    /// Link's configured welcome message revealed now that submission succeeded.
    pub welcome_message: String,
    /// Non-fatal partial-stack push warnings, if one stack failed while the other succeeded.
    pub warnings: Vec<String>,
}

/// Serves the neutral public landing page `static/link.html` for `/l/{token}`.
///
/// # Errors
///
/// Returns `400` if `token` is syntactically invalid or `500` if `link.html` cannot be read.
pub async fn serve_link_page(
    State(state): State<AppState>,
    StrictPath(token): StrictPath<String>,
) -> Result<Response, AppError> {
    if !is_plausible_token(&token) {
        return Err(AppError::BadRequest(
            "Invalid whitelist link token".to_owned(),
        ));
    }
    let path = state.config.static_dir.join("link.html");
    let html = tokio::fs::read(path).await.map_err(|err| {
        tracing::error!(error = %err, "Failed to read static/link.html");
        AppError::Internal("Public landing page asset missing".to_owned())
    })?;

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(html))
        .map_err(|err| AppError::Internal(format!("Failed to build HTML response: {err}")))
}

/// Handles CORS preflight for `GET /public/probe`.
pub async fn probe_options(State(state): State<AppState>) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_probe_cors(&mut resp, &state.config.probe_allowed_origin);
    resp
}

/// Public dual-stack IP probe endpoint returning the caller's normalized IPv4 `/32` or IPv6
/// `/64` along with a short-lived HMAC-signed proof token.
pub async fn probe_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    let peer_ip = extract_peer_ip(&extensions);
    let client_ip = resolve_client_ip(&headers, peer_ip, &state.config.trusted_proxies);

    let result = build_probe_payload(&state, client_ip);
    let mut resp = match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(app_err) => app_err.into_response(),
    };
    attach_probe_cors(&mut resp, &state.config.probe_allowed_origin);
    resp
}

fn build_probe_payload(state: &AppState, client_ip: IpAddr) -> Result<serde_json::Value, AppError> {
    let normalized = normalize_for_probe(client_ip)
        .map_err(|reason| AppError::BadRequest(reason.message().to_owned()))?;

    let proof_token = sign_probe_token(
        &state.probe_secret,
        normalized.family,
        &normalized.vault_target,
        state.config.probe_token_ttl_secs,
    )
    .map_err(|msg| AppError::Internal(msg.to_owned()))?;

    Ok(serde_json::json!({
        "family": normalized.family,
        "observed_ip": normalized.raw_ip,
        "normalized_ip": normalized.vault_target,
        "is_private": normalized.is_private,
        "proof_token": proof_token,
        "expires_in_seconds": state.config.probe_token_ttl_secs,
    }))
}

/// Returns public non-sensitive status information for a whitelist link token.
///
/// # Errors
///
/// Returns `400` for implausible tokens or `404` when the link does not exist.
pub async fn get_public_link_status(
    State(state): State<AppState>,
    StrictPath(token): StrictPath<String>,
) -> Result<Json<PublicLinkStatusResponse>, AppError> {
    let link = find_link_by_token(&state, &token).await?;
    let now = Utc::now();
    let status = compute_link_status(&link, now);
    let remaining_uses = if link.max_uses <= 0 {
        None
    } else {
        Some(std::cmp::Ord::max(link.max_uses - link.used_count, 0))
    };

    Ok(Json(PublicLinkStatusResponse {
        status,
        active: status == "active",
        expires_at: link.expires_at,
        remaining_uses,
        ipv4_probe_url: state.config.ipv4_probe_url.clone(),
        ipv6_probe_url: state.config.ipv6_probe_url.clone(),
    }))
}

/// Validates the visitor's name and detected IPv4 `/32` & IPv6 `/64` proof(s), consumes one
/// usage atomically, pushes the IP(s) into `simply_ip_vault`, records the usage and scheduled
/// Vault expiration grant(s), and reveals the link's `welcome_message`.
///
/// # Errors
///
/// Returns `400` for invalid names/forged proofs or unusable/disallowed client IPs, `404` if
/// unknown token, `410` if revoked/expired/exhausted, or `502`/`503` if `simply_ip_vault` fails
/// before any IP succeeds.
pub async fn submit_public_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    StrictPath(token): StrictPath<String>,
    StrictJson(payload): StrictJson<SubmitPublicLinkPayload>,
) -> Result<Json<SubmitPublicLinkResponse>, AppError> {
    let visitor_name = sanitize_single_line(&payload.visitor_name, "visitor_name", 100, false)?;
    let link = find_link_by_token(&state, &token).await?;

    let now = Utc::now();
    let status = compute_link_status(&link, now);
    if status != "active" {
        return Err(AppError::Gone(format!(
            "This whitelist link is no longer active (status: {status})"
        )));
    }

    let peer_ip = extract_peer_ip(&extensions);
    let direct_ip = resolve_client_ip(&headers, peer_ip, &state.config.trusted_proxies);

    let (detected_v4, detected_v6) =
        resolve_submission_ips(&state, link.allow_private_ips, direct_ip, &payload)?;
    let group_id = link.vault_group_id.ok_or_else(|| {
        AppError::BadGateway(format!(
            "Whitelist link targets '{}' without a resolved Vault group ID",
            link.vault_group_name
        ))
    })?;
    let owner_key_name = resolve_owner_key_name(&state, &link).await?;
    let applied_cause = build_applied_cause(&visitor_name, &link.cause_note, &owner_key_name);

    // Atomically reserve one usage slot before calling Vault so concurrent submissions cannot
    // oversubscribe a single-use link.
    let claimed = claim_usage_slot(&state, link.id, now).await?;
    if !claimed {
        return Err(AppError::Gone(
            "This whitelist link has already been consumed or has expired".to_owned(),
        ));
    }

    let (pushed_v4, pushed_v6, warnings, first_err) =
        push_detected_ips(&state, group_id, &applied_cause, detected_v4, detected_v6).await;

    if pushed_v4.is_none() && pushed_v6.is_none() {
        release_usage_slot(&state, link.id).await;
        return Err(first_err.unwrap_or_else(|| {
            AppError::BadGateway("Failed to register IP address in simply_ip_vault".to_owned())
        }));
    }

    let whitelist_expires_at = compute_whitelist_expiry(
        now,
        link.whitelist_duration_days,
        state.config.whitelist_cleanup_hour,
        state.config.whitelist_cleanup_minute,
    );

    record_usage_grants_and_audit(
        &state,
        &link,
        &SubmissionRecord {
            visitor_name: &visitor_name,
            pushed_v4: pushed_v4.as_deref(),
            pushed_v6: pushed_v6.as_deref(),
            applied_cause: &applied_cause,
            direct_ip,
            expires_at: whitelist_expires_at,
            now,
        },
    )
    .await;

    Ok(Json(SubmitPublicLinkResponse {
        status: "whitelisted",
        visitor_name,
        detected_ipv4: pushed_v4,
        detected_ipv6: pushed_v6,
        whitelist_duration_days: link.whitelist_duration_days,
        whitelist_expires_at,
        applied_cause,
        welcome_message: link.welcome_message,
        warnings,
    }))
}

struct SubmissionRecord<'a> {
    visitor_name: &'a str,
    pushed_v4: Option<&'a str>,
    pushed_v6: Option<&'a str>,
    applied_cause: &'a str,
    direct_ip: IpAddr,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
}

async fn record_usage_grants_and_audit(
    state: &AppState,
    link: &whitelist_link::Model,
    rec: &SubmissionRecord<'_>,
) {
    let usage_id = Uuid::new_v4();
    let usage_row = link_usage::ActiveModel {
        id: Set(usage_id),
        link_id: Set(link.id),
        visitor_name: Set(rec.visitor_name.to_owned()),
        detected_ipv4: Set(rec.pushed_v4.map(str::to_owned)),
        detected_ipv6_cidr: Set(rec.pushed_v6.map(str::to_owned)),
        applied_cause: Set(rec.applied_cause.to_owned()),
        client_ip: Set(rec.direct_ip.to_canonical().to_string()),
        created_at: Set(rec.now),
    };
    if let Err(err) = usage_row.insert(&state.db).await {
        tracing::error!(link_id = %link.id, error = %err, "Failed to persist link_usages row");
    }

    sync_scheduled_expirations(
        state,
        &link.vault_group_name,
        rec.pushed_v4,
        rec.pushed_v6,
        rec.expires_at,
    )
    .await;

    let summary = format!(
        "visitor='{}', v4={}, v6={}, group={}, duration_days={}",
        rec.visitor_name,
        rec.pushed_v4.unwrap_or("-"),
        rec.pushed_v6.unwrap_or("-"),
        link.vault_group_name,
        link.whitelist_duration_days
    );
    if let Err(err) = create_audit_log(
        &state.db,
        AuditActor::public_visitor(&link.token_prefix),
        rec.direct_ip,
        "LINK_USED",
        Some(format!(
            "whitelist_link:{} ({})",
            link.id, link.token_prefix
        )),
        Some(summary),
    )
    .await
    {
        tracing::error!(link_id = %link.id, error = %err, "Failed to persist LINK_USED audit log");
    }
}

async fn sync_scheduled_expirations(
    state: &AppState,
    vault_group_name: &str,
    pushed_v4: Option<&str>,
    pushed_v6: Option<&str>,
    expires_at: Option<DateTime<Utc>>,
) {
    for addr in [pushed_v4, pushed_v6].into_iter().flatten() {
        if let Err(err) = sync_grant_expiration(&state.db, addr, vault_group_name, expires_at).await
        {
            tracing::error!(
                target = %addr,
                group = %vault_group_name,
                error = %err,
                "Failed to synchronize scheduled whitelist expiration"
            );
        }
    }
}

fn resolve_submission_ips(
    state: &AppState,
    allow_private_ips: bool,
    direct_ip: IpAddr,
    payload: &SubmitPublicLinkPayload,
) -> Result<(Option<String>, Option<String>), AppError> {
    let mut v4_target: Option<String> = None;
    let mut v6_target: Option<String> = None;
    let mut last_policy_rejection: Option<&'static str> = None;

    if let Some(tok) = payload
        .v4_proof_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match verify_probe_token(
            &state.probe_secret,
            tok,
            IpFamily::V4,
            state.config.probe_token_ttl_secs,
            allow_private_ips,
        ) {
            Ok(target) => v4_target = Some(target),
            Err(ProbeTokenError::MalformedOrForged(msg)) => {
                return Err(AppError::BadRequest(format!(
                    "Invalid IPv4 probe proof: {msg}"
                )));
            }
            Err(ProbeTokenError::RejectedPolicy(reason)) => {
                last_policy_rejection = Some(reason.message());
            }
        }
    }

    if let Some(tok) = payload
        .v6_proof_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match verify_probe_token(
            &state.probe_secret,
            tok,
            IpFamily::V6,
            state.config.probe_token_ttl_secs,
            allow_private_ips,
        ) {
            Ok(target) => v6_target = Some(target),
            Err(ProbeTokenError::MalformedOrForged(msg)) => {
                return Err(AppError::BadRequest(format!(
                    "Invalid IPv6 probe proof: {msg}"
                )));
            }
            Err(ProbeTokenError::RejectedPolicy(reason)) => {
                last_policy_rejection = Some(reason.message());
            }
        }
    }

    match normalize_for_whitelist(direct_ip, allow_private_ips) {
        Ok(norm) => match norm.family {
            IpFamily::V4 if v4_target.is_none() => v4_target = Some(norm.vault_target),
            IpFamily::V6 if v6_target.is_none() => v6_target = Some(norm.vault_target),
            _ => {}
        },
        Err(reason) => {
            if last_policy_rejection.is_none() {
                last_policy_rejection = Some(reason.message());
            }
        }
    }

    if v4_target.is_none() && v6_target.is_none() {
        let msg = last_policy_rejection
            .unwrap_or("Unable to detect a valid IPv4 or IPv6 address for whitelisting");
        return Err(AppError::BadRequest(msg.to_owned()));
    }

    Ok((v4_target, v6_target))
}

async fn resolve_owner_key_name(
    state: &AppState,
    link: &whitelist_link::Model,
) -> Result<String, AppError> {
    if let Some(owner_id) = link.owner_key_id
        && let Some(key) = api_key::Entity::find_by_id(owner_id).one(&state.db).await?
    {
        return Ok(key.name);
    }
    Ok(link.owner_key_name.clone())
}

fn build_applied_cause(visitor_name: &str, cause_note: &str, owner_key_name: &str) -> String {
    let trimmed_note = cause_note.trim();
    if trimmed_note.is_empty() {
        format!("{visitor_name} | key: {owner_key_name}")
    } else {
        format!("{visitor_name} | {trimmed_note} | key: {owner_key_name}")
    }
}

async fn claim_usage_slot(
    state: &AppState,
    link_id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, AppError> {
    let res = whitelist_link::Entity::update_many()
        .col_expr(
            whitelist_link::Column::UsedCount,
            Expr::col(whitelist_link::Column::UsedCount).add(1),
        )
        .col_expr(whitelist_link::Column::UpdatedAt, Expr::value(now))
        .filter(whitelist_link::Column::Id.eq(link_id))
        .filter(whitelist_link::Column::IsRevoked.eq(false))
        .filter(whitelist_link::Column::ExpiresAt.gt(now))
        .filter(
            Condition::any()
                .add(whitelist_link::Column::MaxUses.eq(0))
                .add(
                    Expr::col(whitelist_link::Column::UsedCount)
                        .lt(Expr::col(whitelist_link::Column::MaxUses)),
                ),
        )
        .exec(&state.db)
        .await?;
    Ok(res.rows_affected > 0)
}

async fn release_usage_slot(state: &AppState, link_id: Uuid) {
    let res = whitelist_link::Entity::update_many()
        .col_expr(
            whitelist_link::Column::UsedCount,
            Expr::col(whitelist_link::Column::UsedCount).sub(1),
        )
        .filter(whitelist_link::Column::Id.eq(link_id))
        .filter(whitelist_link::Column::UsedCount.gt(0))
        .exec(&state.db)
        .await;
    if let Err(err) = res {
        tracing::error!(link_id = %link_id, error = %err, "Failed to compensate usage slot after Vault failure");
    }
}

async fn push_detected_ips(
    state: &AppState,
    group_id: Uuid,
    applied_cause: &str,
    v4_target: Option<String>,
    v6_target: Option<String>,
) -> (
    Option<String>,
    Option<String>,
    Vec<String>,
    Option<AppError>,
) {
    let mut pushed_v4 = None;
    let mut pushed_v6 = None;
    let mut warnings = Vec::new();
    let mut first_err: Option<AppError> = None;

    if let Some(v4) = v4_target {
        match state
            .vault_client
            .add_whitelist_ip(&v4, group_id, Some(applied_cause))
            .await
        {
            Ok(_) => pushed_v4 = Some(v4),
            Err(err) => {
                warnings.push(format!("IPv4 registration failed: {err}"));
                first_err = Some(err);
            }
        }
    }

    if let Some(v6) = v6_target {
        match state
            .vault_client
            .add_whitelist_ip(&v6, group_id, Some(applied_cause))
            .await
        {
            Ok(_) => pushed_v6 = Some(v6),
            Err(err) => {
                warnings.push(format!("IPv6 registration failed: {err}"));
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if pushed_v4.is_none() && pushed_v6.is_none() {
        warnings.clear();
    }

    (pushed_v4, pushed_v6, warnings, first_err)
}

async fn find_link_by_token(
    state: &AppState,
    token: &str,
) -> Result<whitelist_link::Model, AppError> {
    if !is_plausible_token(token) {
        return Err(AppError::BadRequest(
            "Invalid whitelist link token".to_owned(),
        ));
    }
    let token_hash = sha256_hex(token.as_bytes());
    whitelist_link::Entity::find()
        .filter(whitelist_link::Column::TokenHash.eq(token_hash))
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("Whitelist link not found".to_owned()))
}

fn is_plausible_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn attach_probe_cors(resp: &mut Response, allowed_origin: &str) {
    let headers = resp.headers_mut();
    if let Ok(origin) = HeaderValue::from_str(allowed_origin) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
