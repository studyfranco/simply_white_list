//! Proxy-aware client IP extraction and `CANONICAL_V1` authentication middleware for `/api/*`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, OriginalUri, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use chrono::Utc;
use ipnet::IpNet;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::bound_ips::matches_bound_ips;
use crate::crypto::{sha256_hex, verify_canonical_v1};
use crate::entities::api_key;
use crate::error::AppError;
use crate::state::AppState;

const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Request extension holding the resolved real caller IP address.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

/// Request extension holding the verified caller `api_keys` row.
#[derive(Clone, Debug)]
pub struct AuthenticatedKey(pub api_key::Model);

/// Extracts the caller's socket IP (falling back to `127.0.0.1` only when Axum `ConnectInfo`
/// is absent, e.g., inside `tower::ServiceExt::oneshot` integration tests).
#[must_use]
pub fn extract_peer_ip(extensions: &axum::http::Extensions) -> IpAddr {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ConnectInfo(addr)| {
            addr.ip().to_canonical()
        })
}

/// Resolves the true client IP by validating forwarding headers (`X-Forwarded-For` right-to-left
/// peel, then `X-Real-IP`) ONLY when `peer_ip` falls inside `trusted_proxies`.
///
/// Fails closed when `trusted_proxies` is empty: proxy headers from untrusted peers are ignored.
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

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let candidates: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|token| token.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .collect();

        // Walk right-to-left skipping intermediate trusted proxies; return first untrusted hop.
        for candidate in candidates.iter().rev() {
            if !trusted_proxies.iter().any(|net| net.contains(candidate)) {
                return *candidate;
            }
        }
        if let Some(leftmost) = candidates.first() {
            return *leftmost;
        }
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

/// Axum middleware enforcing `CANONICAL_V1` authentication, replay protection, `MasterPin`
/// integrity, and optional `bound_ips` network restriction on every `/api/*` route.
///
/// # Errors
///
/// Returns `401 Unauthorized`, `403 Forbidden`, or `413 PayloadTooLarge` mapped through [`AppError`].
pub async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let (mut parts, body) = req.into_parts();
    let peer_ip = extract_peer_ip(&parts.extensions);
    let client_ip = resolve_client_ip(&parts.headers, peer_ip, &state.config.trusted_proxies);
    parts.extensions.insert(ClientIp(client_ip));

    let raw_key = parts
        .headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-API-Key header".to_owned()))?
        .to_owned();

    let timestamp_str = parts
        .headers
        .get("x-timestamp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-Timestamp header".to_owned()))?;
    let timestamp: i64 = timestamp_str
        .parse()
        .map_err(|_| AppError::Unauthorized("Invalid X-Timestamp header".to_owned()))?;

    let now = Utc::now().timestamp();
    if (now - timestamp).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(AppError::Unauthorized(
            "X-Timestamp is outside the allowed ±300s clock skew window".to_owned(),
        ));
    }

    let signature = parts
        .headers
        .get("x-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Missing X-Signature-256 header".to_owned()))?
        .to_owned();

    let body_bytes = to_bytes(body, state.config.max_body_bytes)
        .await
        .map_err(|_| {
            AppError::PayloadTooLarge("Request body exceeds maximum allowed size".to_owned())
        })?;

    let key_hash = sha256_hex(raw_key.as_bytes());
    let key = api_key::Entity::find()
        .filter(api_key::Column::KeyHash.eq(key_hash))
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid API key or signature".to_owned()))?;

    if let Err(reason) = state.master_pin.verify_caller(&key).await {
        tracing::error!(key_id = %key.id, reason, "MasterPin rejected caller");
        return Err(AppError::Forbidden(
            "Caller master state failed integrity verification".to_owned(),
        ));
    }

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

    if !verify_canonical_v1(
        &signing_secret,
        &signature,
        parts.method.as_str(),
        path_and_query,
        timestamp,
        &body_bytes,
    ) {
        return Err(AppError::Unauthorized(
            "Invalid API key or signature".to_owned(),
        ));
    }

    if !matches_bound_ips(key.bound_ips.as_deref(), client_ip, &state.dns_cache).await {
        return Err(AppError::Forbidden(
            "Client IP address is not permitted by this API key's bound_ips policy".to_owned(),
        ));
    }

    if !state
        .replay_guard
        .check_and_record(key.id, &signature)
        .await
    {
        return Err(AppError::Unauthorized(
            "Replayed request signature rejected".to_owned(),
        ));
    }

    parts.extensions.insert(AuthenticatedKey(key));
    let rebuilt_req = Request::from_parts(parts, Body::from(body_bytes));
    Ok(next.run(rebuilt_req).await)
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
        let peer: IpAddr = "203.0.113.5".parse().expect("valid");
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("valid")];
        assert_eq!(resolve_client_ip(&headers, peer, &trusted), peer);
    }

    #[test]
    fn trusted_proxy_peels_right_to_left() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_static("198.51.100.1, 203.0.113.99, 10.0.0.4"),
        );
        let peer: IpAddr = "10.0.0.2".parse().expect("valid");
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("valid")];
        let expected: IpAddr = "203.0.113.99".parse().expect("valid");
        assert_eq!(resolve_client_ip(&headers, peer, &trusted), expected);
    }
}
