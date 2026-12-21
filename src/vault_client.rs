//! Signed `CANONICAL_V1` HTTP client for talking to the linked `simply_ip_vault` instance.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Method, StatusCode, redirect::Policy};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{append_sha256_hex, sign_canonical_v1};
use crate::error::AppError;

/// Upstream group descriptor returned by `simply_ip_vault` `GET /api/groups`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultGroup {
    /// Vault group UUID.
    pub id: Uuid,
    /// Human-readable group name.
    pub name: String,
    /// Group classification (`"whitelist"` or `"banlist"`).
    pub group_type: String,
    /// Optional description configured in the Vault.
    #[serde(default)]
    pub description: Option<String>,
}

/// Result returned when an IP entry is successfully pushed into `simply_ip_vault` via
/// `POST /api/white`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPushOutcome {
    /// Target address/CIDR pushed (`93.184.216.45/32` or `2606:4700:4700:12::/64`).
    pub target_address: String,
    /// Vault group UUID targeted.
    pub group_id: Uuid,
}

#[derive(Clone, Debug)]
struct VaultCredentials {
    base_url: String,
    api_key: String,
    signing_secret: String,
}

/// Async client managing authenticated `CANONICAL_V1` calls to `simply_ip_vault`.
#[derive(Clone)]
pub struct VaultClient {
    http: Client,
    creds: Option<VaultCredentials>,
    /// Tracks the last signed Unix timestamp per `(method, path, body_hash)` so bursts of
    /// identical calls within the same second never collide on Vault's anti-replay guard.
    last_signed_ts: Arc<Mutex<HashMap<String, i64>>>,
}

#[derive(Serialize)]
struct AddWhitePayload<'a> {
    target_address: &'a str,
    group_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<&'a str>,
}

#[derive(Serialize)]
struct DeleteIpPayload<'a> {
    target_address: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_name: Option<&'a str>,
    hard: bool,
}

#[derive(Deserialize)]
struct VaultErrorEnvelope {
    error: Option<String>,
}

impl VaultClient {
    /// Builds a `VaultClient` from [`Config`].
    ///
    /// Configures explicit connect timeout, full request timeout, and disables automatic HTTP
    /// redirects (`Policy::none()`) so signed `CANONICAL_V1` headers can never be forwarded to an
    /// untrusted redirect target.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying `reqwest::Client` fails to initialize.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(config.vault_timeout_secs.clamp(1, 5)))
            .timeout(Duration::from_secs(config.vault_timeout_secs.max(1)))
            .redirect(Policy::none())
            .build()
            .map_err(|err| format!("Failed to construct HTTP client for Vault: {err}"))?;

        let creds = match (
            &config.vault_base_url,
            &config.vault_api_key,
            &config.vault_signing_secret,
        ) {
            (Some(base_url), Some(api_key), Some(signing_secret)) => Some(VaultCredentials {
                base_url: base_url.clone(),
                api_key: api_key.clone(),
                signing_secret: signing_secret.clone(),
            }),
            _ => None,
        };

        Ok(Self {
            http,
            creds,
            last_signed_ts: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Returns `true` when Vault connection URL and signing credentials are present.
    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.creds.is_some()
    }

    /// Fetches all groups from the linked `simply_ip_vault` (`GET /api/groups`).
    ///
    /// # Errors
    ///
    /// Returns `ServiceUnavailable` if Vault credentials are not configured, or `BadGateway` on
    /// network, authentication, redirect, or response-decoding failures.
    pub async fn list_all_groups(&self) -> Result<Vec<VaultGroup>, AppError> {
        let creds = self.require_creds()?;
        let path = "/api/groups";
        let (status, body) = self.signed_request(creds, Method::GET, path, b"").await?;

        if !status.is_success() {
            return Err(map_vault_http_error("list Vault groups", status, &body));
        }

        serde_json::from_slice::<Vec<VaultGroup>>(&body).map_err(|err| {
            AppError::BadGateway(format!(
                "Invalid JSON response from Vault GET /api/groups: {err}"
            ))
        })
    }

    /// Fetches only groups whose `group_type` equals `"whitelist"` (case-insensitive).
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::list_all_groups`].
    pub async fn list_whitelist_groups(&self) -> Result<Vec<VaultGroup>, AppError> {
        let groups = self.list_all_groups().await?;
        Ok(groups
            .into_iter()
            .filter(|g| g.group_type.eq_ignore_ascii_case("whitelist"))
            .collect())
    }

    /// Pushes a normalized IP or CIDR (`target_address`) into existing Vault group `group_id` via
    /// `POST /api/white`. Sending `group_id` ensures deleted upstream groups return `404` instead
    /// of being auto-recreated by name.
    ///
    /// # Errors
    ///
    /// Returns `ServiceUnavailable` if unconfigured or `BadGateway` if Vault communication fails
    /// or Vault rejects the target/group.
    pub async fn add_whitelist_ip(
        &self,
        target_address: &str,
        group_id: Uuid,
        cause: Option<&str>,
    ) -> Result<VaultPushOutcome, AppError> {
        let creds = self.require_creds()?;
        let path = "/api/white";
        let payload = AddWhitePayload {
            target_address,
            group_id,
            cause,
        };
        let raw_body = serde_json::to_vec(&payload).map_err(|err| {
            AppError::Internal(format!("Failed to serialize Vault payload: {err}"))
        })?;

        let (status, body) = self
            .signed_request(creds, Method::POST, path, &raw_body)
            .await?;

        if !status.is_success() {
            return Err(map_vault_http_error(
                "register IP in Vault whitelist",
                status,
                &body,
            ));
        }

        Ok(VaultPushOutcome {
            target_address: target_address.to_owned(),
            group_id,
        })
    }

    /// Deletes a previously whitelisted IP/CIDR from `simply_ip_vault` via `DELETE /api/ips`.
    ///
    /// Sends `group_id` exclusively when available (matching Vault's mutual-exclusivity check so
    /// upstream group renames never orphan expiring grants), falling back to `group_name` only for
    /// legacy grants created without a stored group UUID.
    ///
    /// Returns `Ok(true)` if removed in Vault, or `Ok(false)` if Vault returned `404 Not Found`.
    ///
    /// # Errors
    ///
    /// Returns `ServiceUnavailable` if unconfigured or `BadGateway` if Vault returns a non-404
    /// error status (including unexpected `3xx` redirects) or fails over HTTP.
    pub async fn delete_whitelist_ip(
        &self,
        target_address: &str,
        group_id: Option<Uuid>,
        group_name: &str,
        hard: bool,
    ) -> Result<bool, AppError> {
        let creds = self.require_creds()?;
        let path = "/api/ips";
        let payload = if let Some(gid) = group_id {
            DeleteIpPayload {
                target_address,
                group_id: Some(gid),
                group_name: None,
                hard,
            }
        } else {
            DeleteIpPayload {
                target_address,
                group_id: None,
                group_name: Some(group_name),
                hard,
            }
        };
        let raw_body = serde_json::to_vec(&payload).map_err(|err| {
            AppError::Internal(format!("Failed to serialize Vault delete payload: {err}"))
        })?;

        let (status, body) = self
            .signed_request(creds, Method::DELETE, path, &raw_body)
            .await?;

        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(map_vault_http_error(
                "delete IP from Vault whitelist",
                status,
                &body,
            ));
        }

        Ok(true)
    }

    fn require_creds(&self) -> Result<&VaultCredentials, AppError> {
        self.creds.as_ref().ok_or_else(|| {
            AppError::ServiceUnavailable(
                "Vault connection is not configured (set VAULT_BASE_URL, VAULT_API_KEY, VAULT_SIGNING_SECRET)"
                    .to_owned(),
            )
        })
    }

    async fn allocate_unique_timestamp(
        &self,
        method: &Method,
        path_and_query: &str,
        raw_body: &[u8],
    ) -> i64 {
        let method_str = method.as_str();
        let mut key = String::with_capacity(method_str.len() + 1 + path_and_query.len() + 1 + 64);
        key.push_str(method_str);
        key.push(':');
        key.push_str(path_and_query);
        key.push(':');
        append_sha256_hex(raw_body, &mut key);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut guard = self.last_signed_ts.lock().await;
        let ts = match guard.get(&key).copied() {
            Some(prev) if prev >= now => prev.saturating_add(1),
            _ => now,
        };
        if guard.len() >= 2048 {
            guard.retain(|_, &mut prev| prev >= now.saturating_sub(15));
        }
        guard.insert(key, ts);
        ts
    }

    async fn signed_request(
        &self,
        creds: &VaultCredentials,
        method: Method,
        path_and_query: &str,
        raw_body: &[u8],
    ) -> Result<(StatusCode, Vec<u8>), AppError> {
        let timestamp = self
            .allocate_unique_timestamp(&method, path_and_query, raw_body)
            .await;
        let ts_str = timestamp.to_string();
        let signature = sign_canonical_v1(
            &creds.signing_secret,
            method.as_str(),
            path_and_query,
            &ts_str,
            raw_body,
        )?;

        let url = format!("{}{}", creds.base_url, path_and_query);
        let mut req = self
            .http
            .request(method, &url)
            .header("X-API-Key", &creds.api_key)
            .header("X-Timestamp", &ts_str)
            .header("X-Signature-256", signature);

        if !raw_body.is_empty() {
            req = req
                .header("Content-Type", "application/json")
                .body(raw_body.to_vec());
        }

        let resp = req.send().await.map_err(|err| {
            let sanitized = err.without_url();
            AppError::BadGateway(format!("Failed to reach simply_ip_vault: {sanitized}"))
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(AppError::BadGateway(format!(
                "Vault endpoint returned unexpected redirect HTTP {} (redirects disabled)",
                status.as_u16()
            )));
        }
        let bytes = resp.bytes().await.map_err(|err| {
            let sanitized = err.without_url();
            AppError::BadGateway(format!("Failed reading Vault response: {sanitized}"))
        })?;

        Ok((status, bytes.to_vec()))
    }
}

fn map_vault_http_error(action: &str, status: StatusCode, body: &[u8]) -> AppError {
    let vault_msg = serde_json::from_slice::<VaultErrorEnvelope>(body)
        .ok()
        .and_then(|env| env.error)
        .unwrap_or_else(|| {
            String::from_utf8_lossy(body)
                .chars()
                .take(200)
                .collect::<String>()
        });

    let msg = format!(
        "Vault rejected attempt to {action} (HTTP {}): {}",
        status.as_u16(),
        vault_msg.trim()
    );
    AppError::BadGateway(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::State as AxState;
    use axum::http::header::LOCATION;
    use axum::response::IntoResponse;
    use axum::routing::{delete, get};
    use serde_json::Value;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn delete_uses_exclusive_group_id_and_refuses_redirects() {
        let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_ref = Arc::clone(&seen_bodies);

        let app =
            Router::new()
                .route(
                    "/api/groups",
                    get(|| async {
                        (
                            StatusCode::FOUND,
                            [(LOCATION, "https://evil.example/steal")],
                        )
                    }),
                )
                .route(
                    "/api/ips",
                    delete(
                        |AxState(bodies): AxState<Arc<Mutex<Vec<Value>>>>,
                         body: axum::body::Bytes| async move {
                            let parsed: Value = serde_json::from_slice(&body).expect("json");
                            bodies.lock().await.push(parsed);
                            StatusCode::OK.into_response()
                        },
                    ),
                )
                .with_state(seen_ref);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = VaultClient {
            http: Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .expect("client"),
            creds: Some(VaultCredentials {
                base_url: format!("http://{addr}"),
                api_key: "k".to_owned(),
                signing_secret: "s".to_owned(),
            }),
            last_signed_ts: Arc::new(Mutex::new(HashMap::new())),
        };

        let redir_err = client.list_all_groups().await.unwrap_err();
        assert!(matches!(redir_err, AppError::BadGateway(_)));

        let gid = Uuid::new_v4();
        assert!(
            client
                .delete_whitelist_ip("93.184.216.1/32", Some(gid), "vpn_renamed", false)
                .await
                .expect("delete by group_id")
        );
        assert!(
            client
                .delete_whitelist_ip("93.184.216.2/32", None, "legacy_group", true)
                .await
                .expect("delete by group_name fallback")
        );

        let recorded = seen_bodies.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["group_id"], gid.to_string());
        assert!(recorded[0].get("group_name").is_none());
        assert_eq!(recorded[1]["group_name"], "legacy_group");
        assert!(recorded[1].get("group_id").is_none());
    }

    #[tokio::test]
    async fn transport_errors_omit_internal_vault_url_and_port() {
        use tokio::io::AsyncWriteExt;

        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);

        let dead_client = VaultClient {
            http: Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .expect("client"),
            creds: Some(VaultCredentials {
                base_url: format!("http://{closed_addr}"),
                api_key: "k".to_owned(),
                signing_secret: "s".to_owned(),
            }),
            last_signed_ts: Arc::new(Mutex::new(HashMap::new())),
        };

        let send_err = dead_client
            .list_all_groups()
            .await
            .expect_err("unreachable vault must error");
        assert!(matches!(send_err, AppError::BadGateway(_)));
        let send_msg = send_err.to_string();
        assert!(
            !send_msg.contains(&closed_addr.port().to_string()),
            "{send_msg}"
        );
        assert!(!send_msg.contains("127.0.0.1"), "{send_msg}");
        assert!(!send_msg.contains("http://"), "{send_msg}");

        let trunc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let trunc_addr = trunc_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = trunc_listener.accept().await {
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\n{\"partial\":")
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let trunc_client = VaultClient {
            http: Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .expect("client"),
            creds: Some(VaultCredentials {
                base_url: format!("http://{trunc_addr}"),
                api_key: "k".to_owned(),
                signing_secret: "s".to_owned(),
            }),
            last_signed_ts: Arc::new(Mutex::new(HashMap::new())),
        };

        let body_err = trunc_client
            .list_all_groups()
            .await
            .expect_err("truncated body must error");
        assert!(matches!(body_err, AppError::BadGateway(_)));
        let body_msg = body_err.to_string();
        assert!(
            !body_msg.contains(&trunc_addr.port().to_string()),
            "{body_msg}"
        );
        assert!(!body_msg.contains("127.0.0.1"), "{body_msg}");
        assert!(!body_msg.contains("http://"), "{body_msg}");
    }
}
