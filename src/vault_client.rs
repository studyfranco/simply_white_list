//! Signed `CANONICAL_V1` HTTP client for talking to the linked `simply_ip_vault` instance.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{sha256_hex, sign_canonical_v1};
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
    /// Target address/CIDR pushed (`203.0.113.45/32` or `2001:db8:abcd:12::/64`).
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
    group_name: &'a str,
    hard: bool,
}

#[derive(Deserialize)]
struct VaultErrorEnvelope {
    error: Option<String>,
}

impl VaultClient {
    /// Builds a `VaultClient` from [`Config`].
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying `reqwest::Client` fails to initialize.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let http = Client::builder()
            .timeout(Duration::from_secs(config.vault_timeout_secs))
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
    /// network, authentication, or response-decoding failures.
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

    /// Deletes a previously whitelisted IP/CIDR from `group_name` in `simply_ip_vault` via
    /// `DELETE /api/ips`.
    ///
    /// Returns `Ok(true)` if removed in Vault, or `Ok(false)` if Vault returned `404 Not Found`
    /// (idempotent — the address or group was already removed upstream).
    ///
    /// # Errors
    ///
    /// Returns `ServiceUnavailable` if unconfigured or `BadGateway` if Vault returns a non-404
    /// error status or fails over HTTP.
    pub async fn delete_whitelist_ip(
        &self,
        target_address: &str,
        group_name: &str,
        hard: bool,
    ) -> Result<bool, AppError> {
        let creds = self.require_creds()?;
        let path = "/api/ips";
        let payload = DeleteIpPayload {
            target_address,
            group_name,
            hard,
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
        let key = format!(
            "{}:{path_and_query}:{}",
            method.as_str(),
            sha256_hex(raw_body)
        );
        let now = Utc::now().timestamp();
        let mut guard = self.last_signed_ts.lock().await;
        let ts = match guard.get(&key).copied() {
            Some(prev) if prev >= now => prev.saturating_add(1),
            _ => now,
        };
        if guard.len() > 2048 {
            guard.clear();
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
        let signature = sign_canonical_v1(
            &creds.signing_secret,
            method.as_str(),
            path_and_query,
            timestamp,
            raw_body,
        )
        .map_err(AppError::Internal)?;

        let url = format!("{}{}", creds.base_url, path_and_query);
        let mut req = self
            .http
            .request(method, &url)
            .header("X-API-Key", &creds.api_key)
            .header("X-Timestamp", timestamp.to_string())
            .header("X-Signature-256", signature);

        if !raw_body.is_empty() {
            req = req
                .header("Content-Type", "application/json")
                .body(raw_body.to_vec());
        }

        let resp = req.send().await.map_err(|err| {
            AppError::BadGateway(format!("Failed to reach simply_ip_vault: {err}"))
        })?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| AppError::BadGateway(format!("Failed reading Vault response: {err}")))?;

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
