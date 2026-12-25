//! Unauthenticated public endpoints for whitelist link landing pages, challenge-bound
//! dual-stack IP probing, and visitor IP submission.

use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, VARY,
};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, Condition, EntityTrait, QueryFilter,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::api::guards::sanitize_single_line;
use crate::api::links::compute_link_status;
use crate::cleanup::{compute_whitelist_expiry, sync_grant_expiration_with_conn};
use crate::config::extract_http_origin;
use crate::crypto::sha256_hex;
use crate::entities::{api_key, link_usage, vault_group_permission, whitelist_link};
use crate::error::{
    AppError, DEFAULT_LOCK_RETRY_ATTEMPTS, begin_immediate_tx, retry_on_transient_lock,
};
use crate::extract::{StrictJson, StrictPath, StrictQuery};
use crate::ip_detect::{
    IpFamily, ProbeTokenError, normalize_for_probe, normalize_for_whitelist, sign_probe_token,
    verify_probe_token,
};
use crate::middleware::{extract_peer_ip, resolve_client_ip};
use crate::state::AppState;

/// Optional query parameters for `GET /public/probe`.
#[derive(Debug, Deserialize)]
pub struct ProbeQuery {
    /// Ephemeral single-use challenge emitted by `GET /public/links/{token}`.
    pub challenge: Option<String>,
}

/// Non-sensitive status payload returned by `GET /public/links/{token}` before consumption.
/// Deliberately omits `welcome_message`, `cause_note`, `vault_group_name`, and `owner_key_name`.
#[derive(Serialize)]
pub struct PublicLinkStatusResponse {
    /// Lifecycle status (`active`, `expired`, `exhausted`, or `revoked`).
    pub status: &'static str,
    /// Convenience boolean (`true` iff `status == "active"`).
    pub active: bool,
    /// Expiration timestamp of the link itself (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Remaining usage slots (`None` when unlimited `max_uses == 0`).
    pub remaining_uses: Option<i32>,
    /// Whether this link accepts private/local network ranges (`RFC1918`, `CGNAT`, `ULA`).
    pub allow_private_ips: bool,
    /// Single-use session challenge minted for this link view (`None` when inactive).
    pub probe_challenge: Option<String>,
    /// Optional IPv4-only probe URL with `?challenge=...` appended when active.
    pub ipv4_probe_url: Option<String>,
    /// Optional IPv6-only probe URL with `?challenge=...` appended when active.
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
    /// Scheduled UTC expiration instant when the cleanup cron removes this grant (`None` = infinite).
    #[serde(with = "time::serde::rfc3339::option")]
    pub whitelist_expires_at: Option<OffsetDateTime>,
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

    let csp = build_link_csp(
        state.config.ipv4_probe_url.as_deref(),
        state.config.ipv6_probe_url.as_deref(),
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_SECURITY_POLICY, csp)
        .body(Body::from(html))
        .map_err(|err| AppError::Internal(format!("Failed to build HTML response: {err}")))
}

fn build_link_csp(ipv4_probe_url: Option<&str>, ipv6_probe_url: Option<&str>) -> String {
    let mut extra_origins = Vec::new();
    for raw in [ipv4_probe_url, ipv6_probe_url].into_iter().flatten() {
        if let Ok(origin) = extract_http_origin(raw)
            && !extra_origins.contains(&origin)
        {
            extra_origins.push(origin);
        }
    }
    crate::build_csp_with_connect_src(&extra_origins)
}

/// Handles CORS preflight for `GET /public/probe`.
pub async fn probe_options(State(state): State<AppState>) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_probe_cors(&mut resp, state.config.probe_allowed_origin.as_deref());
    resp
}

/// Public dual-stack IP probe endpoint returning the caller's normalized IPv4 `/32` or IPv6
/// `/64` along with a short-lived, challenge-bound, link-bound HMAC-signed proof token.
pub async fn probe_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    StrictQuery(query): StrictQuery<ProbeQuery>,
) -> Response {
    let result = execute_probe(&state, &headers, &extensions, query).await;
    let mut resp = match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(app_err) => app_err.into_response(),
    };
    attach_probe_cors(&mut resp, state.config.probe_allowed_origin.as_deref());
    resp
}

async fn execute_probe(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
    query: ProbeQuery,
) -> Result<serde_json::Value, AppError> {
    let challenge_id = query
        .challenge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest("Missing required probe challenge query parameter".to_owned())
        })?;

    let peer_ip = extract_peer_ip(extensions)?;
    let trusted = state.config.trusted_proxies.resolved_networks().await;
    let client_ip = resolve_client_ip(headers, peer_ip, &trusted);

    let normalized = normalize_for_probe(client_ip)
        .map_err(|reason| AppError::BadRequest(reason.message().to_owned()))?;

    let link_id = state
        .probe_challenges
        .claim_probe_slot(challenge_id, normalized.family)
        .ok_or_else(|| {
            AppError::BadRequest(
                "Invalid, expired, or already-used probe challenge; please reload the link page"
                    .to_owned(),
            )
        })?;

    let proof_token = sign_probe_token(
        &state.probe_secret,
        normalized.family,
        &normalized.vault_target,
        link_id,
        challenge_id,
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

fn append_probe_challenge(base_url: &str, challenge: &str) -> String {
    if base_url.contains('?') {
        format!("{base_url}&challenge={challenge}")
    } else {
        format!("{base_url}?challenge={challenge}")
    }
}

/// Returns public non-sensitive status information for a whitelist link token and mints an
/// ephemeral single-use probe challenge when active.
///
/// # Errors
///
/// Returns `400` for implausible tokens or `404` when the link does not exist.
pub async fn get_public_link_status(
    State(state): State<AppState>,
    StrictPath(token): StrictPath<String>,
) -> Result<Json<PublicLinkStatusResponse>, AppError> {
    let link = find_link_by_token(&state, &token).await?;
    let now = OffsetDateTime::now_utc();
    let status = compute_link_status(&link, now);
    let remaining_uses = if link.max_uses <= 0 {
        None
    } else {
        Some(std::cmp::Ord::max(link.max_uses - link.used_count, 0))
    };

    let active = status == "active";
    let (probe_challenge, ipv4_probe_url, ipv6_probe_url) = if active {
        let ttl = Duration::from_secs(std::cmp::Ord::max(state.config.probe_token_ttl_secs, 120));
        let challenge = state.probe_challenges.mint(link.id, ttl);
        let v4 = state
            .config
            .ipv4_probe_url
            .as_deref()
            .map(|u| append_probe_challenge(u, &challenge));
        let v6 = state
            .config
            .ipv6_probe_url
            .as_deref()
            .map(|u| append_probe_challenge(u, &challenge));
        (Some(challenge), v4, v6)
    } else {
        (None, None, None)
    };

    Ok(Json(PublicLinkStatusResponse {
        status,
        active,
        expires_at: link.expires_at,
        remaining_uses,
        allow_private_ips: link.allow_private_ips,
        probe_challenge,
        ipv4_probe_url,
        ipv6_probe_url,
    }))
}

/// Validates visitor name, verifies live owner `vault_group_permissions`, verifies challenge-bound
/// dual-stack proof token(s), atomically consumes the probe challenge & link usage slot, pushes
/// detected IPs into `simply_ip_vault`, and records usage + scheduled grant expiration + audit log.
///
/// # Errors
///
/// Returns `400` for invalid inputs, forged/replayed/spliced probe proofs, or disallowed IPs;
/// `403` if the link's issuing API key no longer permits the target Vault group; `404` if unknown
/// token; `410` if inactive/exhausted; or `502`/`503` on Vault or DB lock errors.
pub async fn submit_public_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    StrictPath(token): StrictPath<String>,
    StrictJson(payload): StrictJson<SubmitPublicLinkPayload>,
) -> Result<Json<SubmitPublicLinkResponse>, AppError> {
    let visitor_name = sanitize_single_line(&payload.visitor_name, "visitor_name", 100, false)?;
    let link = find_link_by_token(&state, &token).await?;

    let now = OffsetDateTime::now_utc();
    let status = compute_link_status(&link, now);
    if status != "active" {
        return Err(AppError::Gone(format!(
            "This whitelist link is no longer active (status: {status})"
        )));
    }

    let owner_key_name = ensure_link_owner_still_authorized(&state, &link).await?;

    let peer_ip = extract_peer_ip(&extensions)?;
    let trusted = state.config.trusted_proxies.resolved_networks().await;
    let direct_ip = resolve_client_ip(&headers, peer_ip, &trusted);

    let ResolvedSubmissionIps {
        v4: detected_v4,
        v6: detected_v6,
        challenge_id: bound_challenge,
    } = resolve_submission_ips(&state, &link, direct_ip, &payload)?;

    let group_id = link.vault_group_id.ok_or_else(|| {
        AppError::BadGateway(format!(
            "Whitelist link targets '{}' without a resolved Vault group ID",
            link.vault_group_name
        ))
    })?;

    if let Some(ref ch_id) = bound_challenge
        && !state.probe_challenges.consume_for_submit(ch_id, link.id)
    {
        return Err(AppError::BadRequest(
            "Probe proof token has already been used or expired; please reload the page".to_owned(),
        ));
    }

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
    .await?;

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
    expires_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
}

async fn record_usage_grants_and_audit(
    state: &AppState,
    link: &whitelist_link::Model,
    rec: &SubmissionRecord<'_>,
) -> Result<(), AppError> {
    retry_on_transient_lock(DEFAULT_LOCK_RETRY_ATTEMPTS, || async {
        let txn = begin_immediate_tx(&state.db).await?;

        link_usage::ActiveModel {
            id: Set(Uuid::new_v4()),
            link_id: Set(link.id),
            visitor_name: Set(rec.visitor_name.to_owned()),
            detected_ipv4: Set(rec.pushed_v4.map(str::to_owned)),
            detected_ipv6_cidr: Set(rec.pushed_v6.map(str::to_owned)),
            applied_cause: Set(rec.applied_cause.to_owned()),
            client_ip: Set(rec.direct_ip.to_canonical().to_string()),
            created_at: Set(rec.now),
        }
        .insert(&txn)
        .await?;

        for addr in [rec.pushed_v4, rec.pushed_v6].into_iter().flatten() {
            sync_grant_expiration_with_conn(
                &txn,
                addr,
                link.vault_group_id,
                &link.vault_group_name,
                rec.expires_at,
            )
            .await?;
        }

        let summary = format!(
            "visitor='{}', v4={}, v6={}, group={}, duration_days={}",
            rec.visitor_name,
            rec.pushed_v4.unwrap_or("-"),
            rec.pushed_v6.unwrap_or("-"),
            link.vault_group_name,
            link.whitelist_duration_days
        );
        create_audit_log(
            &txn,
            AuditActor::public_visitor(&link.token_prefix),
            rec.direct_ip,
            "LINK_USED",
            Some(format!(
                "whitelist_link:{} ({})",
                link.id, link.token_prefix
            )),
            Some(summary),
        )
        .await?;

        txn.commit().await
    })
    .await
    .map_err(|err| {
        tracing::error!(
            link_id = %link.id,
            error = %err,
            "Failed persisting whitelist submission grants/usage after Vault push"
        );
        AppError::Database(err)
    })
}

struct ResolvedSubmissionIps {
    v4: Option<String>,
    v6: Option<String>,
    challenge_id: Option<String>,
}

fn resolve_submission_ips(
    state: &AppState,
    link: &whitelist_link::Model,
    direct_ip: IpAddr,
    payload: &SubmitPublicLinkPayload,
) -> Result<ResolvedSubmissionIps, AppError> {
    let mut v4_target: Option<String> = None;
    let mut v6_target: Option<String> = None;
    let mut v4_challenge: Option<String> = None;
    let mut v6_challenge: Option<String> = None;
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
            link.id,
            state.config.probe_token_ttl_secs,
            link.allow_private_ips,
        ) {
            Ok(verified) => {
                v4_target = Some(verified.target);
                v4_challenge = Some(verified.challenge_id);
            }
            Err(ProbeTokenError::MalformedOrForged(msg)) => {
                return Err(AppError::BadRequest(format!(
                    "Invalid IPv4 probe proof: {msg}"
                )));
            }
            Err(ProbeTokenError::RejectedPolicy {
                challenge_id,
                reason,
            }) => {
                v4_challenge = Some(challenge_id);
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
            link.id,
            state.config.probe_token_ttl_secs,
            link.allow_private_ips,
        ) {
            Ok(verified) => {
                v6_target = Some(verified.target);
                v6_challenge = Some(verified.challenge_id);
            }
            Err(ProbeTokenError::MalformedOrForged(msg)) => {
                return Err(AppError::BadRequest(format!(
                    "Invalid IPv6 probe proof: {msg}"
                )));
            }
            Err(ProbeTokenError::RejectedPolicy {
                challenge_id,
                reason,
            }) => {
                v6_challenge = Some(challenge_id);
                last_policy_rejection = Some(reason.message());
            }
        }
    }

    let bound_challenge = match (v4_challenge, v6_challenge) {
        (Some(c4), Some(c6)) if c4 != c6 => {
            return Err(AppError::BadRequest(
                "IPv4 and IPv6 probe proofs belong to different probe sessions".to_owned(),
            ));
        }
        (Some(c), _) | (_, Some(c)) => Some(c),
        (None, None) => None,
    };

    match normalize_for_whitelist(direct_ip, link.allow_private_ips) {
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

    Ok(ResolvedSubmissionIps {
        v4: v4_target,
        v6: v6_target,
        challenge_id: bound_challenge,
    })
}

async fn ensure_link_owner_still_authorized(
    state: &AppState,
    link: &whitelist_link::Model,
) -> Result<String, AppError> {
    let Some(owner_id) = link.owner_key_id else {
        return Ok(link.owner_key_name.clone());
    };
    let owner = api_key::Entity::find_by_id(owner_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            AppError::Forbidden("This whitelist link's owning API key no longer exists".to_owned())
        })?;

    let effective_is_master = state.master_pin.is_master(owner.id) && owner.is_master;
    if !effective_is_master {
        let mut cond = Condition::any()
            .add(vault_group_permission::Column::VaultGroupName.eq(&link.vault_group_name));
        if let Some(gid) = link.vault_group_id {
            cond = cond.add(vault_group_permission::Column::VaultGroupId.eq(gid));
        }
        let has_perm = vault_group_permission::Entity::find()
            .filter(vault_group_permission::Column::ApiKeyId.eq(owner.id))
            .filter(cond)
            .one(&state.db)
            .await?
            .is_some();
        if !has_perm {
            return Err(AppError::Forbidden(
                "This whitelist link's issuing API key no longer has permission for the target Vault group"
                    .to_owned(),
            ));
        }
    }

    Ok(owner.name)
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
    now: OffsetDateTime,
) -> Result<bool, AppError> {
    let txn = begin_immediate_tx(&state.db).await?;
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
        .exec(&txn)
        .await?;
    txn.commit().await?;
    Ok(res.rows_affected > 0)
}

async fn release_usage_slot(state: &AppState, link_id: Uuid) {
    let txn = match begin_immediate_tx(&state.db).await {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(link_id = %link_id, error = %err, "Failed starting tx to release usage slot");
            return;
        }
    };
    let res = whitelist_link::Entity::update_many()
        .col_expr(
            whitelist_link::Column::UsedCount,
            Expr::col(whitelist_link::Column::UsedCount).sub(1),
        )
        .filter(whitelist_link::Column::Id.eq(link_id))
        .filter(whitelist_link::Column::UsedCount.gt(0))
        .exec(&txn)
        .await;
    match res {
        Ok(_) => {
            if let Err(err) = txn.commit().await {
                tracing::error!(link_id = %link_id, error = %err, "Failed committing usage slot release");
            }
        }
        Err(err) => {
            tracing::error!(link_id = %link_id, error = %err, "Failed compensating usage slot after Vault failure");
        }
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

fn attach_probe_cors(resp: &mut Response, allowed_origin: Option<&str>) {
    let headers = resp.headers_mut();
    if let Some(origin_str) = allowed_origin
        && let Ok(origin) = HeaderValue::from_str(origin_str)
    {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, OPTIONS"),
        );
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type"),
        );
        headers.insert(VARY, HeaderValue::from_static("Origin"));
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_csp_includes_deduplicated_probe_origins() {
        assert_eq!(
            build_link_csp(None, None),
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        );
        assert_eq!(
            build_link_csp(
                Some("https://probe4.example.com:8443/public/probe?foo=1"),
                Some("http://[2001:db8::1]:3004/public/probe"),
            ),
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self' https://probe4.example.com:8443 http://[2001:db8::1]:3004; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        );
        assert_eq!(
            build_link_csp(
                Some("https://PROBE.example.com/public/probe"),
                Some("https://probe.example.com:443/other"),
            ),
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self' https://probe.example.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        );
    }
}
