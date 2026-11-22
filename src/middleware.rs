//! Proxy-aware client IP extraction, bounded rate-limit enforcement, `CANONICAL_V1` authentication
//! middleware, replay protection, and `MasterPin` integrity enforcement.

use std::net::{IpAddr, SocketAddr};

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, OriginalUri, Request, State};
use axum::http::HeaderMap;
use axum::http::header::CONTENT_LENGTH;
use axum::middleware::Next;
use axum::response::Response;
use ipnet::IpNet;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use time::OffsetDateTime;

use crate::bound_ips::matches_bound_ips;
use crate::crypto::{MAX_TIMESTAMP_SKEW_SECS, SIGNATURE_PREFIX, sha256_hex, verify_canonical_v1};
use crate::entities::api_key;
use crate::error::AppError;
use crate::state::AppState;

/// Request extension holding the resolved real caller IP address.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

/// Request extension holding the verified caller `api_keys` row.
#[derive(Clone, Debug)]
pub struct AuthenticatedKey(pub api_key::Model);

/// Extracts the caller's TCP peer IP from Axum [`ConnectInfo<SocketAddr>`], failing closed if absent.
///
/// # Errors
///
/// Returns [`AppError::Internal`] if peer socket information is missing (no silent `127.0.0.1`
/// fallback).
pub fn extract_peer_ip(extensions: &axum::http::Extensions) -> Result<IpAddr, AppError> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip().to_canonical())
        .ok_or_else(|| AppError::Internal("Peer socket address unavailable".to_owned()))
}

/// Resolves the true client IP by validating forwarding headers across **all** `X-Forwarded-For`
/// header values (walking right-to-left skipping trusted hops), falling back to `X-Real-IP` and
/// then `peer_ip` ONLY when `peer_ip` falls inside `trusted_proxies`.
///
/// Never trusts unauthenticated header values when `peer_ip` is untrusted, and never trusts
/// spoofed leftmost `candidates.first()` entries when `X-Forwarded-For` contains only trusted
/// proxy hops.
#[must_use]
pub fn resolve_client_ip(
    headers: &HeaderMap,
    peer_ip: IpAddr,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let canonical_peer = peer_ip.to_canonical();
    let peer_is_trusted = trusted_proxies
        .iter()
        .any(|net| net.contains(&canonical_peer));
    if !peer_is_trusted {
        return canonical_peer;
    }

    let mut xff_candidates = Vec::new();
    for header_val in headers.get_all("x-forwarded-for") {
        if let Ok(text) = header_val.to_str() {
            for token in text.split(',') {
                if let Ok(ip) = token.trim().parse::<IpAddr>() {
                    xff_candidates.push(ip.to_canonical());
                }
            }
        }
    }

    if let Some(&client) = xff_candidates
        .iter()
        .rev()
        .find(|&&candidate| !trusted_proxies.iter().any(|net| net.contains(&candidate)))
    {
        return client;
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return real_ip.to_canonical();
    }

    canonical_peer
}

/// Middleware enforcing per-IP rate limiting on `/l/*` and `/public/*` endpoints while injecting
/// [`ClientIp`] into request extensions.
///
/// # Errors
///
/// Returns `429 Too Many Requests` when a client IP exceeds `PUBLIC_RATE_LIMIT_PER_MINUTE`, or
/// `500` if peer socket metadata is absent.
pub async fn public_rate_limit_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let peer_ip = extract_peer_ip(req.extensions())?;
    let trusted = state.config.trusted_proxies.resolved_networks().await;
    let client_ip = resolve_client_ip(req.headers(), peer_ip, &trusted);

    if state
        .public_rate_limiter
        .check_and_record(client_ip)
        .is_err()
    {
        return Err(AppError::TooManyRequests(
            "Rate limit exceeded; please try again shortly".to_owned(),
        ));
    }

    req.extensions_mut().insert(ClientIp(client_ip));
    Ok(next.run(req).await)
}

/// Axum middleware enforcing per-IP rate limits, `Content-Length` bounds, `CANONICAL_V1` HMAC
/// verification, anti-replay (`2 * max_age` window, raw digest deduplication, `5xx` `unrecord`),
/// post-HMAC `bound_ips` network ACL, and silent `MasterPin` demotion on `/api/*`.
///
/// # Errors
///
/// Returns `401 Unauthorized`, `403 Forbidden`, `413 PayloadTooLarge`, `429 TooManyRequests`, or
/// `500`/`503` mapped through [`AppError`].
pub async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let (mut parts, body) = req.into_parts();
    let peer_ip = extract_peer_ip(&parts.extensions)?;
    let trusted = state.config.trusted_proxies.resolved_networks().await;
    let client_ip = resolve_client_ip(&parts.headers, peer_ip, &trusted);
    parts.extensions.insert(ClientIp(client_ip));

    if state.api_rate_limiter.check_and_record(client_ip).is_err() {
        return Err(AppError::TooManyRequests(
            "API rate limit exceeded; please slow down".to_owned(),
        ));
    }

    let CanonicalAuthHeaders {
        raw_key,
        timestamp_raw,
        signature,
    } = parse_canonical_headers(&parts.headers, state.config.max_body_bytes)?;

    // Lookup API key BEFORE buffering body so unknown callers cannot allocate body memory.
    let key_hash = sha256_hex(raw_key.as_bytes());
    let mut key = api_key::Entity::find()
        .filter(api_key::Column::KeyHash.eq(key_hash))
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid API key or signature".to_owned()))?;

    let body_bytes = to_bytes(body, state.config.max_body_bytes)
        .await
        .map_err(|_| {
            AppError::PayloadTooLarge("Request body exceeds maximum allowed size".to_owned())
        })?;

    let sealed_secret = key.signing_secret.as_deref().ok_or_else(|| {
        AppError::Unauthorized("API key has no signing secret configured".to_owned())
    })?;
    let signing_secret = state.cipher.unseal(sealed_secret).map_err(|err| {
        tracing::error!(key_id = %key.id, error = %err, "Failed to decrypt key signing secret");
        AppError::Internal("Signing secret unavailable".to_owned())
    })?;

    let request_uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(&parts.uri, |OriginalUri(uri)| uri);
    let path_and_query = request_uri
        .path_and_query()
        .map_or_else(|| request_uri.path(), axum::http::uri::PathAndQuery::as_str);

    // Authenticate HMAC (raw timestamp string) BEFORE replay check, bound_ips, and MasterPin
    // so unauthenticated callers never observe 403/401 pre-auth oracles.
    let Some(digest) = verify_canonical_v1(
        &signing_secret,
        &signature,
        parts.method.as_str(),
        path_and_query,
        &timestamp_raw,
        &body_bytes,
    ) else {
        return Err(AppError::Unauthorized(
            "Invalid API key or signature".to_owned(),
        ));
    };

    if !state.replay_guard.check_and_record(key.id, &digest) {
        return Err(AppError::Unauthorized(
            "Replayed request signature rejected".to_owned(),
        ));
    }

    if !matches_bound_ips(key.bound_ips.as_deref(), client_ip, &state.dns_cache).await {
        return Err(AppError::Forbidden(
            "Client IP address is not permitted by this API key's bound_ips policy".to_owned(),
        ));
    }

    // Silent demotion if DB row holds is_master=true outside pinned Master identity.
    state.master_pin.authenticate(&mut key);

    let key_id = key.id;
    parts.extensions.insert(AuthenticatedKey(key));
    let rebuilt_req = Request::from_parts(parts, Body::from(body_bytes));
    let res = next.run(rebuilt_req).await;
    if res.status().is_server_error() {
        state.replay_guard.unrecord(key_id, &digest);
    }

    Ok(res)
}

struct CanonicalAuthHeaders {
    raw_key: String,
    timestamp_raw: String,
    signature: String,
}

fn parse_canonical_headers(
    headers: &HeaderMap,
    max_body_bytes: usize,
) -> Result<CanonicalAuthHeaders, AppError> {
    if let Some(cl_header) = headers.get(CONTENT_LENGTH)
        && let Ok(cl_str) = cl_header.to_str()
        && let Ok(declared_len) = cl_str.trim().parse::<usize>()
        && declared_len > max_body_bytes
    {
        return Err(AppError::PayloadTooLarge(
            "Request body exceeds maximum allowed size".to_owned(),
        ));
    }

    let raw_key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-API-Key header".to_owned()))?
        .to_owned();

    let timestamp_raw = headers
        .get("x-timestamp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-Timestamp header".to_owned()))?
        .to_owned();
    let timestamp: i64 = timestamp_raw
        .parse()
        .map_err(|_| AppError::Unauthorized("Invalid X-Timestamp header".to_owned()))?;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    if now.saturating_sub(timestamp).abs() > MAX_TIMESTAMP_SKEW_SECS {
        return Err(AppError::Unauthorized(
            "X-Timestamp is outside the allowed ±300s clock skew window".to_owned(),
        ));
    }

    let signature = headers
        .get("x-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-Signature-256 header".to_owned()))?
        .to_owned();

    if !signature.starts_with(SIGNATURE_PREFIX) {
        return Err(AppError::Unauthorized(
            "X-Signature-256 must be formatted as sha256=<hex>".to_owned(),
        ));
    }

    Ok(CanonicalAuthHeaders {
        raw_key,
        timestamp_raw,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_cannot_spoof_xff() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("198.51.100.77"),
        );
        let peer: IpAddr = "93.184.216.5".parse().expect("valid");
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("valid")];
        assert_eq!(resolve_client_ip(&headers, peer, &trusted), peer);
    }

    #[test]
    fn trusted_proxy_peels_multiple_xff_headers_and_falls_back_to_real_ip() {
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("198.51.100.1"),
        );
        headers.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("93.184.216.99, 10.0.0.4"),
        );
        let peer: IpAddr = "10.0.0.2".parse().expect("valid");
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("valid")];
        let expected: IpAddr = "93.184.216.99".parse().expect("valid");
        assert_eq!(resolve_client_ip(&headers, peer, &trusted), expected);

        // When XFF contains only trusted proxies, fall through to X-Real-IP instead of
        // returning candidates.first() (which would return a trusted proxy).
        let mut proxy_only = HeaderMap::new();
        proxy_only.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("10.0.0.8, 10.0.0.9"),
        );
        proxy_only.insert(
            "x-real-ip",
            axum::http::HeaderValue::from_static("93.184.216.42"),
        );
        assert_eq!(
            resolve_client_ip(&proxy_only, peer, &trusted),
            "93.184.216.42".parse::<IpAddr>().expect("valid")
        );
    }

    #[test]
    fn missing_connect_info_fails_closed() {
        let exts = axum::http::Extensions::new();
        assert!(extract_peer_ip(&exts).is_err());
    }
}
