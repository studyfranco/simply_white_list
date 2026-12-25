//! End-to-end HTTP integration tests against a real ephemeral `simply_white_list` server and an
//! in-process mock `simply_ip_vault` Axum server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use reqwest::{Client, Method};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait, PaginatorTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

use simply_white_list::config::{Config, TrustedProxies};
use simply_white_list::crypto::sign_canonical_v1;
use simply_white_list::entities::{api_key, link_usage, whitelist_grant};
use simply_white_list::{create_app, setup_state};

#[derive(Clone, Debug, Deserialize, Serialize)]
struct RecordedWhitePush {
    target_address: String,
    group_id: Uuid,
    cause: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct RecordedVaultDelete {
    target_address: String,
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    group_name: Option<String>,
    hard: bool,
}

#[derive(Clone, Default)]
struct MockVaultState {
    groups: Arc<Mutex<Vec<Value>>>,
    pushes: Arc<Mutex<Vec<RecordedWhitePush>>>,
    deletes: Arc<Mutex<Vec<RecordedVaultDelete>>>,
    fail_white: Arc<Mutex<bool>>,
    fail_delete: Arc<Mutex<bool>>,
    unauthorized: Arc<Mutex<bool>>,
}

async fn mock_vault_groups(
    State(st): State<MockVaultState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !headers.contains_key("x-api-key") || !headers.contains_key("x-signature-256") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing auth" })),
        );
    }
    if *st.unauthorized.lock().await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "vault access key deleted or invalid" })),
        );
    }
    let groups = st.groups.lock().await.clone();
    (StatusCode::OK, Json(Value::Array(groups)))
}

async fn mock_vault_add_white(
    State(st): State<MockVaultState>,
    headers: HeaderMap,
    Json(payload): Json<RecordedWhitePush>,
) -> (StatusCode, Json<Value>) {
    if !headers.contains_key("x-api-key") || !headers.contains_key("x-signature-256") {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing auth" })),
        );
    }
    if *st.unauthorized.lock().await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "vault access key deleted or invalid" })),
        );
    }
    if *st.fail_white.lock().await {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "simulated vault failure" })),
        );
    }
    let target_group_id = payload.group_id.to_string();
    let groups = st.groups.lock().await;
    let found = groups.iter().find(|g| g["id"] == target_group_id);
    let group_name = match found {
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("Group '{}' not found", payload.group_id) })),
            );
        }
        Some(g) if g["group_type"] != "whitelist" => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Group is not a whitelist group" })),
            );
        }
        Some(g) => g["name"].as_str().unwrap_or_default().to_owned(),
    };
    drop(groups);

    st.pushes.lock().await.push(payload.clone());
    (
        StatusCode::CREATED,
        Json(json!({
            "id": Uuid::new_v4(),
            "target_address": payload.target_address,
            "group_name": group_name,
            "group_type": "whitelist",
            "cause": payload.cause,
        })),
    )
}

async fn mock_vault_delete_ip(
    State(st): State<MockVaultState>,
    Json(payload): Json<RecordedVaultDelete>,
) -> (StatusCode, Json<Value>) {
    if *st.unauthorized.lock().await {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "vault access key deleted or invalid" })),
        );
    }
    if *st.fail_delete.lock().await {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "simulated delete failure" })),
        );
    }
    if payload.group_id.is_some() && payload.group_name.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Provide either group_id or group_name, not both" })),
        );
    }
    let groups = st.groups.lock().await;
    let group_exists = if let Some(gid) = payload.group_id {
        let gid_str = gid.to_string();
        groups.iter().any(|g| g["id"] == gid_str)
    } else if let Some(ref gname) = payload.group_name {
        groups.iter().any(|g| g["name"] == *gname)
    } else {
        false
    };
    drop(groups);
    if !group_exists {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Group or membership not found" })),
        );
    }
    st.deletes.lock().await.push(payload);
    (StatusCode::OK, Json(json!({ "deleted": true })))
}

struct TestHarness {
    _tempdir: TempDir,
    base_url: String,
    http: Client,
    master_key: String,
    master_secret: String,
    state: simply_white_list::state::AppState,
    vault: MockVaultState,
    ts_counter: AtomicI64,
}

impl TestHarness {
    async fn spawn(with_probes: bool) -> Self {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let db_path = tempdir.path().join("test.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

        let vpn_id = Uuid::new_v4();
        let lab_id = Uuid::new_v4();
        let ban_id = Uuid::new_v4();
        let vault = MockVaultState {
            groups: Arc::new(Mutex::new(vec![
                json!({ "id": vpn_id, "name": "vpn_users", "group_type": "whitelist", "description": "VPN access" }),
                json!({ "id": lab_id, "name": "lab_access", "group_type": "whitelist", "description": "Lab servers" }),
                json!({ "id": ban_id, "name": "banned_bots", "group_type": "banlist", "description": "Banned" }),
            ])),
            ..Default::default()
        };

        let vault_router = Router::new()
            .route("/api/groups", get(mock_vault_groups))
            .route("/api/white", post(mock_vault_add_white))
            .route("/api/ips", delete(mock_vault_delete_ip))
            .with_state(vault.clone());
        let vault_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind vault");
        let vault_addr = vault_listener.local_addr().expect("vault addr");
        tokio::spawn(async move {
            let _ = axum::serve(vault_listener, vault_router).await;
        });

        let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
        let app_addr = app_listener.local_addr().expect("app addr");
        let base_url = format!("http://{app_addr}");

        let probe_url = with_probes.then(|| format!("{base_url}/public/probe"));
        let config = Config {
            host: "127.0.0.1".to_owned(),
            port: app_addr.port(),
            database_url: db_url,
            max_body_bytes: 1024 * 1024,
            encryption_key_raw: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            ),
            vault_base_url: Some(format!("http://{vault_addr}")),
            vault_api_key: Some("vault_key_123".to_owned()),
            vault_signing_secret: Some("vault_secret_abc".to_owned()),
            vault_timeout_secs: 5,
            vault_delete_hard: false,
            ipv4_probe_url: probe_url.clone(),
            ipv6_probe_url: probe_url,
            probe_allowed_origin: None,
            probe_token_ttl_secs: 120,
            probe_signing_secret: None,
            default_link_ttl_hours: 24,
            max_link_ttl_hours: 72,
            default_link_max_uses: 1,
            max_link_max_uses: 5,
            default_whitelist_duration_days: 1,
            max_whitelist_duration_days: 0,
            whitelist_cleanup_hour: 5,
            whitelist_cleanup_minute: 0,
            audit_log_retention_days: 365,
            master_bypass_link_limits: false,
            trusted_proxies: TrustedProxies::parse_list("127.0.0.0/8").expect("cidr"),
            bootstrap_subnet: None,
            initial_master_key: None,
            initial_master_signing_secret: None,
            public_rate_limit_per_minute: 500,
            api_rate_limit_per_minute: 500,
            static_dir: std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/static")),
        };

        let (state, bootstrapped) = Box::pin(setup_state(config)).await.expect("setup_state");
        let master = bootstrapped.expect("fresh db bootstraps master");
        let app = create_app(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(app_listener, app).await;
        });

        Self {
            _tempdir: tempdir,
            base_url,
            http: Client::new(),
            master_key: master.raw_key,
            master_secret: master.signing_secret,
            state,
            vault,
            ts_counter: AtomicI64::new(OffsetDateTime::now_utc().unix_timestamp()),
        }
    }

    async fn signed_json(
        &self,
        api_key: &str,
        secret: &str,
        method: Method,
        path_with_query: &str,
        body: Option<Value>,
        extra_xff: Option<&str>,
    ) -> (StatusCode, Value) {
        let sign_path = path_with_query;
        let raw_body = body
            .as_ref()
            .map_or_default(|v| serde_json::to_string(v).expect("serialize body"));
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let ts = loop {
            let cur = self.ts_counter.load(Ordering::Relaxed);
            let next = if cur < now { now } else { cur + 1 };
            if self
                .ts_counter
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break next;
            }
        };
        let sig = sign_canonical_v1(
            secret,
            method.as_str(),
            sign_path,
            &ts.to_string(),
            raw_body.as_bytes(),
        )
        .expect("sign");

        let mut req = self
            .http
            .request(method, format!("{}{path_with_query}", self.base_url))
            .header("X-API-Key", api_key)
            .header("X-Timestamp", ts.to_string())
            .header("X-Signature-256", sig);
        if let Some(xff) = extra_xff {
            req = req.header("X-Forwarded-For", xff);
        }
        if body.is_some() {
            req = req
                .header("Content-Type", "application/json")
                .body(raw_body);
        }

        let resp = req.send().await.expect("send signed request");
        let status = resp.status();
        let text = resp.text().await.expect("read body");
        let parsed = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        (status, parsed)
    }

    async fn create_daughter(&self, name: &str, allowed_groups: &[&str]) -> (Uuid, String, String) {
        let (st, val) = self
            .signed_json(
                &self.master_key,
                &self.master_secret,
                Method::POST,
                "/api/keys",
                Some(json!({
                    "name": name,
                    "allowed_groups": allowed_groups,
                })),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "create daughter failed: {val}");
        let id = Uuid::parse_str(val["key"]["id"].as_str().expect("id")).expect("uuid");
        let key = val["api_key"].as_str().expect("api_key").to_owned();
        let sec = val["signing_secret"].as_str().expect("secret").to_owned();
        (id, key, sec)
    }

    async fn create_link(&self, key: &str, secret: &str, body: Value) -> (String, String) {
        let (st, val) = self
            .signed_json(key, secret, Method::POST, "/api/links", Some(body), None)
            .await;
        assert_eq!(st, StatusCode::CREATED, "create link failed: {val}");
        let id = val["id"].as_str().expect("id").to_owned();
        let tok = val["token"].as_str().expect("token").to_owned();
        (id, tok)
    }

    async fn submit_public(
        &self,
        token: &str,
        xff: &str,
        visitor_name: &str,
        v6_proof: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut payload = json!({ "visitor_name": visitor_name });
        if let Some(tok) = v6_proof {
            payload["v6_proof_token"] = json!(tok);
        }
        let resp = self
            .http
            .post(format!("{}/public/links/{token}/submit", self.base_url))
            .header("X-Forwarded-For", xff)
            .json(&payload)
            .send()
            .await
            .expect("submit public");
        let st = resp.status();
        let val: Value = resp.json().await.expect("json");
        (st, val)
    }
}

#[tokio::test]
async fn auth_replay_clock_skew_bound_ips_and_master_pin() {
    let h = TestHarness::spawn(false).await;

    // Missing auth -> 401
    let resp = h
        .http
        .get(format!("{}/api/auth/me", h.base_url))
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Expired timestamp -> 401
    let stale_ts = OffsetDateTime::now_utc().unix_timestamp() - 400;
    let stale_sig = sign_canonical_v1(
        &h.master_secret,
        "GET",
        "/api/auth/me",
        &stale_ts.to_string(),
        b"",
    )
    .expect("sign");
    let resp = h
        .http
        .get(format!("{}/api/auth/me", h.base_url))
        .header("X-API-Key", &h.master_key)
        .header("X-Timestamp", stale_ts.to_string())
        .header("X-Signature-256", stale_sig)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Replay same (api_key, ts, sig) -> 200 then 401
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let sig = sign_canonical_v1(
        &h.master_secret,
        "GET",
        "/api/auth/me",
        &ts.to_string(),
        b"",
    )
    .expect("sign");
    for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        let r = h
            .http
            .get(format!("{}/api/auth/me", h.base_url))
            .header("X-API-Key", &h.master_key)
            .header("X-Timestamp", ts.to_string())
            .header("X-Signature-256", &sig)
            .send()
            .await
            .expect("send");
        assert_eq!(r.status(), expected);
    }

    // Daughter key with bound_ips rejects 127.0.0.1, then accepts after clearing via PATCH null
    let (d_id, d_key, d_sec) = h.create_daughter("BoundTest", &["vpn_users"]).await;
    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::PATCH,
            &format!("/api/keys/{d_id}"),
            Some(json!({ "bound_ips": "151.101.1.0/24" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .signed_json(&d_key, &d_sec, Method::GET, "/api/auth/me", None, None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::PATCH,
            &format!("/api/keys/{d_id}"),
            Some(json!({ "bound_ips": null })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .signed_json(&d_key, &d_sec, Method::GET, "/api/auth/me", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);

    // MasterPin invariant: inserting an extra is_master row fails closed on /api/*
    let now = OffsetDateTime::now_utc();
    let rogue = api_key::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set("RogueMaster".to_owned()),
        key_hash: Set("0".repeat(64)),
        prefix: Set("swl_rogu".to_owned()),
        signing_secret: Set(Some("v1.plain:00".to_owned())),
        is_master: Set(true),
        parent_key_id: Set(None),
        bound_ips: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let res = rogue.insert(&h.state.db).await;
    assert!(
        res.is_err(),
        "generated unique partial index master_marker must reject duplicate master rows at DB level"
    );
}

#[tokio::test]
async fn rbac_daughter_group_scoping_enforces_whitelist_only() {
    let h = TestHarness::spawn(false).await;
    let (_d_id, d_key, d_sec) = h.create_daughter("SupportPortal", &["vpn_users"]).await;

    for (method, path) in [
        (Method::GET, "/api/keys"),
        (Method::GET, "/api/settings"),
        (Method::GET, "/api/audit-logs"),
        (Method::POST, "/api/maintenance/cleanup"),
    ] {
        let (st, _) = h
            .signed_json(&d_key, &d_sec, method, path, None, None)
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path} should be Master-only");
    }

    let (st, groups) = h
        .signed_json(&d_key, &d_sec, Method::GET, "/api/vault-groups", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let arr = groups.as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "vpn_users");

    for target in ["lab_access", "banned_bots"] {
        let (st, _) = h
            .signed_json(
                &d_key,
                &d_sec,
                Method::POST,
                "/api/links",
                Some(json!({ "group_name": target, "welcome_message": "hi" })),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {target}");
    }

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            "/api/links",
            Some(json!({ "group_name": "banned_bots", "welcome_message": "nope" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn delete_key_requires_reassignment_when_owning_links() {
    let h = TestHarness::spawn(false).await;
    let (d_id, d_key, d_sec) = h.create_daughter("SupportPortal", &["vpn_users"]).await;
    let (link_id, _) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "cause_note": "Contractor",
                "welcome_message": "Connect to vpn.example.com"
            }),
        )
        .await;

    let (st, conflict) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{d_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["owned_link_count"], 1);

    let (st, me_val) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/auth/me",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let master_id = me_val["id"].as_str().expect("master id");

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{d_id}?reassign_to={master_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, transferred) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            &format!("/api/links/{link_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(transferred["link"]["owner_key_id"], master_id);
}

#[tokio::test]
async fn public_link_dual_stack_probe_welcome_timing_and_cause() {
    let h = TestHarness::spawn(true).await;
    let (_, d_key, d_sec) = h.create_daughter("Helpdesk", &["vpn_users"]).await;
    let (_, pub_token) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "cause_note": "Remote SSH",
                "welcome_message": "Welcome to SSH bastion!",
                "max_uses": 3,
                "whitelist_duration_days": 1
            }),
        )
        .await;

    let html_resp = h
        .http
        .get(format!("{}/l/{pub_token}", h.base_url))
        .send()
        .await
        .expect("html");
    assert_eq!(html_resp.status(), StatusCode::OK);

    let status_val: Value = h
        .http
        .get(format!("{}/public/links/{pub_token}", h.base_url))
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("json");
    assert_eq!(status_val["active"], true);
    assert_eq!(status_val["allow_private_ips"], false);
    assert!(status_val.get("welcome_message").is_none());
    let v6_probe_url = status_val["ipv6_probe_url"]
        .as_str()
        .expect("ipv6_probe_url with challenge")
        .to_owned();

    let (priv_st, _) = h
        .submit_public(&pub_token, "192.168.10.25", "LanVisitor", None)
        .await;
    assert_eq!(priv_st, StatusCode::BAD_REQUEST);

    let v6_probe_resp = h
        .http
        .get(&v6_probe_url)
        .header("X-Forwarded-For", "2606:4700:4700:12::cafe")
        .send()
        .await
        .expect("probe");
    assert_eq!(v6_probe_resp.status(), StatusCode::OK);
    // Unset PROBE_ALLOWED_ORIGIN must NOT emit Access-Control-Allow-Origin: *
    assert!(
        v6_probe_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    let v6_probe: Value = v6_probe_resp.json().await.expect("probe json");
    assert_eq!(v6_probe["normalized_ip"], "2606:4700:4700:12::/64");
    let v6_proof = v6_probe["proof_token"].as_str().expect("proof").to_owned();

    // Second /public/probe call reusing the same challenge for V6 must fail (single-use slot)
    let replay_probe_st = h
        .http
        .get(&v6_probe_url)
        .header("X-Forwarded-For", "2606:4700:4700:12::beef")
        .send()
        .await
        .expect("replay probe")
        .status();
    assert_eq!(replay_probe_st, StatusCode::BAD_REQUEST);

    let (tamper_st, _) = h
        .submit_public(
            &pub_token,
            "93.184.216.55",
            "Alice",
            Some(&format!("{v6_proof}tampered")),
        )
        .await;
    assert_eq!(tamper_st, StatusCode::BAD_REQUEST);

    let (ok_st, ok_resp) = h
        .submit_public(&pub_token, "93.184.216.55", "Alice Dupont", Some(&v6_proof))
        .await;
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_resp["detected_ipv4"], "93.184.216.55/32");
    assert_eq!(ok_resp["detected_ipv6"], "2606:4700:4700:12::/64");
    assert_eq!(
        ok_resp["applied_cause"],
        "Alice Dupont | Remote SSH | key: Helpdesk"
    );
    assert_eq!(ok_resp["welcome_message"], "Welcome to SSH bastion!");
    assert_eq!(ok_resp["whitelist_duration_days"], 1);
    assert!(ok_resp["whitelist_expires_at"].is_string());

    // Replaying the same v6_proof on a subsequent submission for this multi-use link must fail
    let (proof_replay_st, _) = h
        .submit_public(&pub_token, "93.184.216.56", "BobReplay", Some(&v6_proof))
        .await;
    assert_eq!(proof_replay_st, StatusCode::BAD_REQUEST);

    let pushes = h.vault.pushes.lock().await;
    assert_eq!(pushes.len(), 2);
    assert_eq!(pushes[0].target_address, "93.184.216.55/32");
    assert_eq!(pushes[1].target_address, "2606:4700:4700:12::/64");
}

#[tokio::test]
async fn private_ips_per_link_flag_and_always_reject_loopback() {
    let h = TestHarness::spawn(false).await;
    let (_, d_key, d_sec) = h.create_daughter("Helpdesk", &["vpn_users"]).await;
    let (_, priv_token) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "LAN ok",
                "allow_private_ips": true,
                "whitelist_duration_days": 0
            }),
        )
        .await;

    let (loop_st, _) = h
        .submit_public(&priv_token, "127.0.0.1", "Loopback", None)
        .await;
    assert_eq!(loop_st, StatusCode::BAD_REQUEST);

    let (lan_st, lan_json) = h
        .submit_public(&priv_token, "10.20.30.40", "OfficePC", None)
        .await;
    assert_eq!(lan_st, StatusCode::OK);
    assert_eq!(lan_json["detected_ipv4"], "10.20.30.40/32");
    assert!(lan_json["whitelist_expires_at"].is_null());
    assert_eq!(lan_json["applied_cause"], "OfficePC | key: Helpdesk");
}

#[tokio::test]
async fn atomic_single_use_race_and_vault_failure_rollback() {
    let h = TestHarness::spawn(false).await;
    let (st, link_val) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            "/api/links",
            Some(json!({
                "group_name": "vpn_users",
                "welcome_message": "One slot only",
                "max_uses": 1
            })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let token = link_val["token"].as_str().expect("token").to_owned();

    // First simulate Vault failure -> slot MUST roll back so visitor can retry
    *h.vault.fail_white.lock().await = true;
    let fail_resp = h
        .http
        .post(format!("{}/public/links/{token}/submit", h.base_url))
        .header("X-Forwarded-For", "151.101.1.77")
        .json(&json!({ "visitor_name": "RetryUser" }))
        .send()
        .await
        .expect("fail submit");
    assert_eq!(fail_resp.status(), StatusCode::BAD_GATEWAY);
    *h.vault.fail_white.lock().await = false;

    // Now launch 8 concurrent submissions on the single-use link; strictly 1 must win!
    let mut handles = Vec::new();
    for idx in 0..8 {
        let client = h.http.clone();
        let url = format!("{}/public/links/{token}/submit", h.base_url);
        handles.push(tokio::spawn(async move {
            client
                .post(url)
                .header("X-Forwarded-For", format!("151.101.1.{}", 10 + idx))
                .json(&json!({ "visitor_name": format!("Racer{idx}") }))
                .send()
                .await
                .expect("race send")
                .status()
        }));
    }

    let mut counts: HashMap<u16, usize> = HashMap::new();
    for handle in handles {
        let st = handle.await.expect("join");
        *counts.entry(st.as_u16()).or_insert(0) += 1;
    }
    assert_eq!(
        counts.get(&200).copied().unwrap_or(0),
        1,
        "counts: {counts:?}"
    );
    assert_eq!(
        counts.get(&410).copied().unwrap_or(0),
        7,
        "counts: {counts:?}"
    );
    assert_eq!(h.vault.pushes.lock().await.len(), 1);
}

#[tokio::test]
async fn cleanup_sweep_stores_only_finite_and_handles_infinite_upgrade() {
    let h = TestHarness::spawn(false).await;
    let (finite_id, finite_tok) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Finite",
                "whitelist_duration_days": 1,
                "max_uses": 3
            }),
        )
        .await;

    for (ip, name) in [("93.184.216.10", "UserA"), ("93.184.216.20", "UserB")] {
        let (st, _) = h.submit_public(&finite_tok, ip, name, None).await;
        assert_eq!(st, StatusCode::OK);
    }

    // Deleting the originating link must keep the scheduled (ip, group) deletions in DB.
    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/links/{finite_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_pending_grants(&h).await, 2);

    // Infinite submission on a fresh IP writes ZERO rows into whitelist_grants, and infinite
    // renewal on 93.184.216.20 REMOVES its pending deletion row cleanly.
    let (_, inf_tok) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Infinite",
                "whitelist_duration_days": 0,
                "max_uses": 2
            }),
        )
        .await;
    let (st, _) = h
        .submit_public(&inf_tok, "93.184.216.30", "UserCInfinite", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .submit_public(&inf_tok, "93.184.216.20", "UserBUpgraded", None)
        .await;
    assert_eq!(st, StatusCode::OK);

    assert_eq!(
        count_pending_grants(&h).await,
        1,
        "only 93.184.216.10/32 should remain scheduled for deletion"
    );
    assert_eq!(backdate_finite_grants(&h.state.db).await, 1);

    let (st, rep) = run_cleanup_api(&h).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["checked"], 1);
    assert_eq!(rep["removed_from_vault"], 1);
    assert_eq!(rep["failed"], 0);
    assert_eq!(count_pending_grants(&h).await, 0);
    assert_eq!(h.vault.deletes.lock().await.len(), 1);
    assert_eq!(
        h.vault.deletes.lock().await[0].target_address,
        "93.184.216.10/32"
    );
}

#[tokio::test]
async fn cleanup_sweep_retries_transient_failures_and_supports_manual_revoke() {
    let h = TestHarness::spawn(false).await;
    let (_, tok) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Finite retry",
                "whitelist_duration_days": 1,
                "max_uses": 2
            }),
        )
        .await;
    let (st, _) = h.submit_public(&tok, "93.184.216.10", "UserA", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(backdate_finite_grants(&h.state.db).await, 1);

    *h.vault.fail_delete.lock().await = true;
    let (st, rep) = run_cleanup_api(&h).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["checked"], 1);
    assert_eq!(rep["removed_from_vault"], 0);
    assert_eq!(rep["failed"], 1);
    assert_eq!(count_pending_grants(&h).await, 1);

    *h.vault.fail_delete.lock().await = false;
    let (st, rep) = run_cleanup_api(&h).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["removed_from_vault"], 1);
    assert_eq!(count_pending_grants(&h).await, 0);

    let (st, _) = h
        .submit_public(&tok, "93.184.216.40", "ManualUser", None)
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, grants_list) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/grants?status=upcoming",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(grants_list["grants"].as_array().unwrap().len(), 1);
    let grant_id = grants_list["grants"][0]["id"].as_str().expect("grant id");
    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/grants/{grant_id}/revoke"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(count_pending_grants(&h).await, 0);
    assert_eq!(h.vault.deletes.lock().await.len(), 2);
}

#[tokio::test]
async fn daughter_cannot_escalate_to_master_endpoints_or_inspect_grants() {
    let h = TestHarness::spawn(false).await;
    let (alpha_id, alpha_key, alpha_sec) = h.create_daughter("DaughterA", &["vpn_users"]).await;
    let (beta_id, _beta_key, _beta_sec) = h.create_daughter("DaughterB", &["lab_access"]).await;

    let (master_st, master_me) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/auth/me",
            None,
            None,
        )
        .await;
    assert_eq!(master_st, StatusCode::OK);
    let master_id = master_me["id"].as_str().expect("master id").to_owned();

    let (_lm_id, lm_tok) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Master link",
                "whitelist_duration_days": 1
            }),
        )
        .await;
    let (st, _) = h.submit_public(&lm_tok, "93.184.216.5", "Vic", None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, grants_resp) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/grants",
            None,
            None,
        )
        .await;
    let real_grant_id = grants_resp["grants"][0]["id"].as_str().unwrap().to_owned();

    let forbidden_endpoints =
        master_forbidden_endpoints(&alpha_id, &beta_id, &master_id, &real_grant_id);
    for (method, path, payload) in forbidden_endpoints {
        let (st, _) = h
            .signed_json(&alpha_key, &alpha_sec, method.clone(), &path, payload, None)
            .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "expected 403 for {method} {path}"
        );
    }
}

fn master_forbidden_endpoints(
    alpha_id: &Uuid,
    beta_id: &Uuid,
    master_id: &str,
    grant_id: &str,
) -> Vec<(Method, String, Option<Value>)> {
    vec![
        (Method::GET, "/api/keys".to_owned(), None),
        (
            Method::POST,
            "/api/keys".to_owned(),
            Some(json!({ "name": "RogueSubKey", "allowed_groups": ["vpn_users"] })),
        ),
        (
            Method::PATCH,
            format!("/api/keys/{alpha_id}"),
            Some(json!({ "name": "SelfRename" })),
        ),
        (
            Method::PATCH,
            format!("/api/keys/{beta_id}"),
            Some(json!({ "bound_ips": "127.0.0.1/32" })),
        ),
        (Method::DELETE, format!("/api/keys/{beta_id}"), None),
        (Method::DELETE, format!("/api/keys/{master_id}"), None),
        (Method::POST, format!("/api/keys/{alpha_id}/rotate"), None),
        (
            Method::POST,
            format!("/api/keys/{alpha_id}/rotate-secret"),
            None,
        ),
        (Method::GET, format!("/api/keys/{alpha_id}/groups"), None),
        (
            Method::POST,
            format!("/api/keys/{alpha_id}/groups"),
            Some(json!({ "group_name": "lab_access" })),
        ),
        (
            Method::DELETE,
            format!("/api/keys/{beta_id}/groups/{}", Uuid::new_v4()),
            None,
        ),
        (Method::GET, "/api/grants".to_owned(), None),
        (Method::POST, format!("/api/grants/{grant_id}/revoke"), None),
        (Method::POST, "/api/maintenance/cleanup".to_owned(), None),
        (Method::GET, "/api/audit-logs".to_owned(), None),
        (Method::GET, "/api/settings".to_owned(), None),
        (
            Method::GET,
            format!("/api/links?owner_key_id={beta_id}"),
            None,
        ),
        (
            Method::GET,
            format!("/api/links?owner_key_id={master_id}"),
            None,
        ),
    ]
}

#[tokio::test]
async fn cross_daughter_isolation_ceilings_and_dynamic_group_revocation() {
    let h = TestHarness::spawn(false).await;
    let (alpha_id, alpha_key, alpha_sec) = h.create_daughter("DaughterA", &["vpn_users"]).await;
    let (_beta_id, beta_key, beta_sec) = h.create_daughter("DaughterB", &["lab_access"]).await;
    let (lb_id, _) = h
        .create_link(
            &beta_key,
            &beta_sec,
            json!({ "group_name": "lab_access", "welcome_message": "B only" }),
        )
        .await;

    // Daughter A must get 404 (not 200 or 403 oracle) when accessing Daughter B's link
    for (method, path) in [
        (Method::GET, format!("/api/links/{lb_id}")),
        (Method::POST, format!("/api/links/{lb_id}/revoke")),
        (Method::DELETE, format!("/api/links/{lb_id}")),
    ] {
        let (st, _) = h
            .signed_json(&alpha_key, &alpha_sec, method.clone(), &path, None, None)
            .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "expected 404 for {method} {path}"
        );
    }

    let (st, lb_view) = h
        .signed_json(
            &beta_key,
            &beta_sec,
            Method::GET,
            &format!("/api/links/{lb_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lb_view["link"]["status"], "active");

    // Daughter link policy ceilings enforced (max_ttl_hours=72, max_max_uses=5)
    for bad_link in [
        json!({ "group_name": "vpn_users", "welcome_message": "hi", "ttl_hours": 73 }),
        json!({ "group_name": "vpn_users", "welcome_message": "hi", "max_uses": 0 }),
        json!({ "group_name": "vpn_users", "welcome_message": "hi", "max_uses": 6 }),
    ] {
        let (st, _) = h
            .signed_json(
                &alpha_key,
                &alpha_sec,
                Method::POST,
                "/api/links",
                Some(bad_link),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // Revoking group permission from Daughter A immediately stops new link creation
    let (st, perms) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            &format!("/api/keys/{alpha_id}/groups"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let perm_id = perms[0]["id"].as_str().unwrap();
    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{alpha_id}/groups/{perm_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .signed_json(
            &alpha_key,
            &alpha_sec,
            Method::POST,
            "/api/links",
            Some(json!({ "group_name": "vpn_users", "welcome_message": "denied" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn key_rotation_and_deleted_key_immediately_reject_old_credentials() {
    let h = TestHarness::spawn(false).await;
    let (d1_id, d1_key, d1_sec) = h.create_daughter("EphemeralKey", &["vpn_users"]).await;
    let (d2_id, d2_key, d2_sec) = h.create_daughter("SuccessorKey", &["vpn_users"]).await;

    let (_link_id, link_tok) = h
        .create_link(
            &d1_key,
            &d1_sec,
            json!({ "group_name": "vpn_users", "welcome_message": "Transfer ok" }),
        )
        .await;

    // Rotate bearer token -> old token immediately rejected (401), new token succeeds (200)
    let (st, rot) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/keys/{d1_id}/rotate"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let d1_key_v2 = rot["api_key"].as_str().unwrap().to_owned();

    let (st, _) = h
        .signed_json(&d1_key, &d1_sec, Method::GET, "/api/auth/me", None, None)
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = h
        .signed_json(&d1_key_v2, &d1_sec, Method::GET, "/api/auth/me", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);

    // Rotate signing secret -> old secret immediately rejected (401), new secret succeeds (200)
    let (st, rot_s) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/keys/{d1_id}/rotate-secret"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let d1_sec_v2 = rot_s["signing_secret"].as_str().unwrap().to_owned();

    let (st, _) = h
        .signed_json(&d1_key_v2, &d1_sec, Method::GET, "/api/auth/me", None, None)
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = h
        .signed_json(
            &d1_key_v2,
            &d1_sec_v2,
            Method::GET,
            "/api/auth/me",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Delete d1 reassigning links to d2 -> d1_v2 rejected, reassigned link still works with SuccessorKey
    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{d1_id}?reassign_to={d2_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = h
        .signed_json(
            &d1_key_v2,
            &d1_sec_v2,
            Method::GET,
            "/api/auth/me",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, sub_resp) = h
        .submit_public(&link_tok, "93.184.216.71", "Guest", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sub_resp["applied_cause"], "Guest | key: SuccessorKey");
    let (st, d2_links) = h
        .signed_json(&d2_key, &d2_sec, Method::GET, "/api/links", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(d2_links["links"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn resilience_when_vault_group_is_deleted_or_replaced_with_banlist() {
    let h = TestHarness::spawn(false).await;
    let (_, d_key, d_sec) = h.create_daughter("Portal", &["vpn_users"]).await;

    let (used_link_id, used_tok) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "ok",
                "whitelist_duration_days": 1
            }),
        )
        .await;
    let (unused_link_id, unused_tok) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "pending"
            }),
        )
        .await;

    let (st, _) = h
        .submit_public(&used_tok, "93.184.216.90", "EarlyUser", None)
        .await;
    assert_eq!(st, StatusCode::OK);

    // Upstream deletes 'vpn_users' in Vault!
    h.vault
        .groups
        .lock()
        .await
        .retain(|g| g["name"] != "vpn_users");

    let (st, vg) = h
        .signed_json(&d_key, &d_sec, Method::GET, "/api/vault-groups", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vg.as_array().unwrap().len(), 0);

    let (st, _) = h
        .signed_json(
            &d_key,
            &d_sec,
            Method::POST,
            "/api/links",
            Some(json!({ "group_name": "vpn_users", "welcome_message": "fail" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    assert_deleted_group_submit_and_cleanup(
        &h,
        &d_key,
        &d_sec,
        &used_link_id,
        &unused_link_id,
        &unused_tok,
    )
    .await;

    // Recreating 'vpn_users' as a banlist still blocks Daughter even with existing permission row
    h.vault.groups.lock().await.push(json!({
        "id": Uuid::new_v4(),
        "name": "vpn_users",
        "group_type": "banlist",
        "description": "Hijacked into banlist"
    }));
    let (st, _) = h
        .signed_json(
            &d_key,
            &d_sec,
            Method::POST,
            "/api/links",
            Some(json!({ "group_name": "vpn_users", "welcome_message": "blocked" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

async fn assert_deleted_group_submit_and_cleanup(
    h: &TestHarness,
    d_key: &str,
    d_sec: &str,
    used_link_id: &str,
    unused_link_id: &str,
    unused_tok: &str,
) {
    let (st, _) = h
        .submit_public(unused_tok, "93.184.216.91", "LateUser", None)
        .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    let (st, link_detail) = h
        .signed_json(
            d_key,
            d_sec,
            Method::GET,
            &format!("/api/links/{unused_link_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(link_detail["link"]["used_count"], 0);
    assert_eq!(link_detail["usages"].as_array().unwrap().len(), 0);

    let (st, _) = h
        .signed_json(
            d_key,
            d_sec,
            Method::DELETE,
            &format!("/api/links/{used_link_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    assert_eq!(backdate_finite_grants(&h.state.db).await, 1);
    let (st, rep) = run_cleanup_api(h).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["removed_from_vault"], 1);
    assert_eq!(rep["failed"], 0);
    assert_eq!(count_pending_grants(h).await, 0);
}

#[tokio::test]
async fn resilience_when_vault_access_key_is_revoked_and_later_restored() {
    let h = TestHarness::spawn(false).await;
    let (_, d_key, d_sec) = h.create_daughter("Portal", &["vpn_users"]).await;

    let (ok_id, ok_tok) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Access granted",
                "whitelist_duration_days": 1,
                "max_uses": 2
            }),
        )
        .await;

    // One visitor succeeds while Vault credentials work
    let (st, _) = h
        .submit_public(&ok_tok, "93.184.216.100", "FirstGuest", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(backdate_finite_grants(&h.state.db).await, 1);

    // Now simulate Vault access key deleted / revoked upstream (Vault returns 401)!
    *h.vault.unauthorized.lock().await = true;

    let (st, _) = h
        .signed_json(&d_key, &d_sec, Method::GET, "/api/vault-groups", None, None)
        .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    let (st, _) = h
        .signed_json(
            &d_key,
            &d_sec,
            Method::POST,
            "/api/links",
            Some(json!({ "group_name": "vpn_users", "welcome_message": "fails" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    // Visitor submission fails cleanly (502) and rolls back used_count back to 1
    let (st, _) = h
        .submit_public(&ok_tok, "93.184.216.101", "BlockedGuest", None)
        .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    let (st, detail) = h
        .signed_json(
            &d_key,
            &d_sec,
            Method::GET,
            &format!("/api/links/{ok_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail["link"]["used_count"], 1);
    assert_eq!(
        link_usage::Entity::find().count(&h.state.db).await.unwrap(),
        1
    );

    // Cleanup sweep handles Vault 401 without crashing and retains due row for retry
    let (st, rep) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            "/api/maintenance/cleanup",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["checked"], 1);
    assert_eq!(rep["failed"], 1);
    assert_eq!(
        whitelist_grant::Entity::find()
            .count(&h.state.db)
            .await
            .unwrap(),
        1
    );

    // Restore valid Vault credentials -> queued cleanup retries and second slot can still be claimed!
    *h.vault.unauthorized.lock().await = false;
    let (st, rep) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            "/api/maintenance/cleanup",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["removed_from_vault"], 1);
    assert_eq!(rep["failed"], 0);
    assert_eq!(
        whitelist_grant::Entity::find()
            .count(&h.state.db)
            .await
            .unwrap(),
        0
    );

    let (st, _) = h
        .submit_public(&ok_tok, "93.184.216.101", "RecoveredGuest", None)
        .await;
    assert_eq!(st, StatusCode::OK);
}

async fn count_pending_grants(h: &TestHarness) -> u64 {
    whitelist_grant::Entity::find()
        .count(&h.state.db)
        .await
        .expect("count grants")
}

async fn run_cleanup_api(h: &TestHarness) -> (StatusCode, Value) {
    h.signed_json(
        &h.master_key,
        &h.master_secret,
        Method::POST,
        "/api/maintenance/cleanup",
        None,
        None,
    )
    .await
}

async fn backdate_finite_grants(db: &sea_orm::DatabaseConnection) -> usize {
    let past = OffsetDateTime::now_utc() - Duration::minutes(5);
    let due_grants = whitelist_grant::Entity::find()
        .all(db)
        .await
        .expect("query grants");
    let count = due_grants.len();
    for g in due_grants {
        let mut am: whitelist_grant::ActiveModel = g.into();
        am.expires_at = Set(past);
        am.update(db).await.expect("update expiry");
    }
    count
}

async fn query_audit_master(h: &TestHarness, query: &str) -> (StatusCode, Value) {
    h.signed_json(
        &h.master_key,
        &h.master_secret,
        Method::GET,
        query,
        None,
        None,
    )
    .await
}

#[tokio::test]
async fn audit_logs_supports_ecosystem_filters_and_rejects_bad_params() {
    let h = TestHarness::spawn(false).await;
    let (d1_id, d1_key, d1_sec) = h.create_daughter("AuditActorAlpha", &["vpn_users"]).await;
    let (_d2_id, _d2_key, _d2_sec) = h.create_daughter("AuditActorBeta", &["vpn_users"]).await;

    let (_, link_tok) = h
        .create_link(
            &d1_key,
            &d1_sec,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "ok",
                "whitelist_duration_days": 1
            }),
        )
        .await;

    let (st, _) = h
        .submit_public(&link_tok, "93.184.216.55", "UniqueAuditVisitor77", None)
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, by_ip) = query_audit_master(&h, "/api/audit-logs?client_ip=93.184.216.55").await;
    assert_eq!(st, StatusCode::OK);
    let ip_logs = by_ip["logs"].as_array().unwrap();
    assert_eq!(ip_logs.len(), 1);
    assert_eq!(ip_logs[0]["action"], "LINK_USED");

    let (st, by_search) =
        query_audit_master(&h, "/api/audit-logs?search=UniqueAuditVisitor77").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(by_search["total"], 1);

    let d1_prefix = &d1_key[..8];
    for q in [
        "/api/audit-logs?api_key=AuditActorAlpha".to_owned(),
        format!("/api/audit-logs?api_key={d1_prefix}"),
        format!("/api/audit-logs?api_key={d1_id}"),
    ] {
        let (st, res) = query_audit_master(&h, &q).await;
        assert_eq!(st, StatusCode::OK);
        assert!(res["total"].as_u64().unwrap() >= 1);
    }

    let since = (OffsetDateTime::now_utc() - Duration::minutes(5))
        .replace_nanosecond(0)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
        .replace(':', "%3A");
    let until = (OffsetDateTime::now_utc() + Duration::minutes(5))
        .replace_nanosecond(0)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
        .replace(':', "%3A");
    let (st, ranged) = query_audit_master(
        &h,
        &format!("/api/audit-logs?action=KEY_CREATE&since={since}&until={until}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ranged["total"], 2);

    let (st, _) = query_audit_master(&h, "/api/audit-logs?since=not-a-timestamp").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = query_audit_master(&h, "/api/audit-logs?unknown_filter=1").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = h
        .signed_json(
            &d1_key,
            &d1_sec,
            Method::GET,
            "/api/audit-logs?search=UniqueAuditVisitor77",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn master_key_name_is_immutable_while_bound_ips_remains_editable() {
    let h = TestHarness::spawn(false).await;
    let (st, me) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/auth/me",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let master_id = me["id"].as_str().unwrap();

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::PATCH,
            &format!("/api/keys/{master_id}"),
            Some(json!({ "name": "RenamedMaster" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/keys/{master_id}/rotate"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/keys/{master_id}/rotate-secret"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{master_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, updated) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::PUT,
            &format!("/api/keys/{master_id}"),
            Some(json!({ "bound_ips": "127.0.0.0/8, 10.0.0.0/8" })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated["bound_ips"], "127.0.0.0/8, 10.0.0.0/8");

    let (st, cleared) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::PATCH,
            &format!("/api/keys/{master_id}"),
            Some(json!({ "bound_ips": null })),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cleared["bound_ips"].is_null());
}

#[tokio::test]
async fn readiness_hides_vault_state_and_requires_master_pin() {
    let h = TestHarness::spawn(false).await;
    let resp = h
        .http
        .get(format!("{}/ready", h.base_url))
        .send()
        .await
        .expect("ready");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["status"], "ready");
    assert!(
        body.get("vault_configured").is_none(),
        "/ready must not expose vault_configured topology"
    );

    let mut unpinned_state = h.state.clone();
    unpinned_state.master_pin = simply_white_list::master::MasterPin::empty();
    let app = create_app(unpinned_state).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let unready = h
        .http
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz");
    assert_eq!(unready.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn probe_splicing_and_explicit_cors() {
    let h = TestHarness::spawn(true).await;
    let (_d_id, d_key, d_sec) = h.create_daughter("ProbeSplice", &["vpn_users"]).await;

    let (_, link_a) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({ "group_name": "vpn_users", "welcome_message": "A", "max_uses": 2 }),
        )
        .await;
    let (_, link_b) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({ "group_name": "vpn_users", "welcome_message": "B", "max_uses": 2 }),
        )
        .await;

    let st_a: Value = h
        .http
        .get(format!("{}/public/links/{link_a}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st_b: Value = h
        .http
        .get(format!("{}/public/links/{link_b}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let p4_a: Value = h
        .http
        .get(st_a["ipv4_probe_url"].as_str().unwrap())
        .header("X-Forwarded-For", "93.184.216.10")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p6_b: Value = h
        .http
        .get(st_b["ipv6_probe_url"].as_str().unwrap())
        .header("X-Forwarded-For", "2606:4700:4700:12::10")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Cross-link splicing (using link B's v6_proof_token on link A) must fail with 400
    let splice_resp = h
        .http
        .post(format!("{}/public/links/{link_a}/submit", h.base_url))
        .header("X-Forwarded-For", "93.184.216.10")
        .json(&json!({
            "visitor_name": "Splicer",
            "v4_proof_token": p4_a["proof_token"],
            "v6_proof_token": p6_b["proof_token"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(splice_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn explicit_probe_allowed_origin_emits_cors() {
    let h = TestHarness::spawn(true).await;
    let (_, _, _) = h.create_daughter("CorsTester", &["vpn_users"]).await;
    let (_, link_a) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({ "group_name": "vpn_users", "welcome_message": "CORS", "max_uses": 1 }),
        )
        .await;
    let st_a: Value = h
        .http
        .get(format!("{}/public/links/{link_a}", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut cors_cfg = h.state.config.clone();
    cors_cfg.probe_allowed_origin = Some("https://portal.example.com".to_owned());
    let cors_state = simply_white_list::state::AppState::from_parts(
        h.state.db.clone(),
        cors_cfg,
        h.state.cipher.clone(),
        h.state.master_pin.clone(),
        h.state.vault_client.clone(),
    );
    let cors_app = create_app(cors_state).into_make_service_with_connect_info::<SocketAddr>();
    let cors_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cors_addr = cors_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(cors_listener, cors_app).await;
    });
    let cors_probe = h
        .http
        .get(format!(
            "http://{cors_addr}/public/probe?challenge={}",
            st_a["probe_challenge"].as_str().unwrap()
        ))
        .header("X-Forwarded-For", "93.184.216.11")
        .send()
        .await
        .unwrap();
    assert_eq!(
        cors_probe
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://portal.example.com")
    );
    assert_eq!(
        cors_probe
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );
}

#[tokio::test]
async fn live_daughter_permission_revocation_blocks_link_submit() {
    let h = TestHarness::spawn(false).await;
    let (d_id, d_key, d_sec) = h.create_daughter("RevokeTarget", &["vpn_users"]).await;
    let (_, link_a) = h
        .create_link(
            &d_key,
            &d_sec,
            json!({ "group_name": "vpn_users", "welcome_message": "A", "max_uses": 2 }),
        )
        .await;

    let (_, perms) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            &format!("/api/keys/{d_id}/groups"),
            None,
            None,
        )
        .await;
    let perm_id = perms[0]["id"].as_str().unwrap();
    let (rev_st, _) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{d_id}/groups/{perm_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(rev_st, StatusCode::OK);

    let (blocked_st, _) = h
        .submit_public(&link_a, "93.184.216.99", "AfterRevoke", None)
        .await;
    assert_eq!(blocked_st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn renamed_vault_group_cleans_up_by_group_id_and_settings_and_audit() {
    let h = TestHarness::spawn(false).await;
    let (_, link_tok) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Rename test",
                "whitelist_duration_days": 1
            }),
        )
        .await;
    let (st, _) = h
        .submit_public(&link_tok, "93.184.216.77", "RenameVisitor", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(backdate_finite_grants(&h.state.db).await, 1);

    // Rename upstream group in Vault from "vpn_users" to "vpn_users_v2" while keeping same UUID
    {
        let mut groups = h.vault.groups.lock().await;
        for g in groups.iter_mut() {
            if g["name"] == "vpn_users" {
                g["name"] = Value::String("vpn_users_v2".to_owned());
            }
        }
    }

    let (st, rep) = run_cleanup_api(&h).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["checked"], 1);
    assert_eq!(rep["removed_from_vault"], 1);
    assert_eq!(rep["failed"], 0);
    assert_eq!(count_pending_grants(&h).await, 0);

    let deletes = h.vault.deletes.lock().await;
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].group_id.is_some());
    assert!(deletes[0].group_name.is_none());

    // Maintenance cleanup writes an audit log and settings returns trusted_proxies + counts
    let (st, settings) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            "/api/settings",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(settings["trusted_proxies"].is_array());
    assert!(settings["api_key_count"].as_u64().unwrap() >= 1);
    assert!(settings["audit_log_count"].as_u64().unwrap() >= 1);

    let (st, logs) = query_audit_master(&h, "/api/audit-logs?action=MAINTENANCE_CLEANUP").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs["total"], 1);
}

#[tokio::test]
async fn rate_limiter_enforces_429_and_delete_key_returns_owned_links_details() {
    let h = TestHarness::spawn(false).await;
    let (d_id, d_key, d_sec) = h.create_daughter("RateLimitChild", &["vpn_users"]).await;
    let _ = h
        .create_link(
            &d_key,
            &d_sec,
            json!({ "group_name": "vpn_users", "welcome_message": "Owned" }),
        )
        .await;

    let (st, conflict) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::DELETE,
            &format!("/api/keys/{d_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["owned_link_count"], 1);
    assert_eq!(conflict["owned_links"].as_array().unwrap().len(), 1);

    // Build a low-limit router sharing the same state to assert 429 enforcement cleanly
    let mut strict_cfg = h.state.config.clone();
    strict_cfg.public_rate_limit_per_minute = 2;
    let strict_state = simply_white_list::state::AppState::from_parts(
        h.state.db.clone(),
        strict_cfg,
        h.state.cipher.clone(),
        h.state.master_pin.clone(),
        h.state.vault_client.clone(),
    );
    let strict_app = create_app(strict_state).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, strict_app).await;
    });

    for expected in [
        StatusCode::NOT_FOUND,
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let r = h
            .http
            .get(format!("http://{addr}/public/links/nonexistenttoken123"))
            .header("X-Forwarded-For", "93.184.216.200")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), expected);
    }
}

#[tokio::test]
async fn duplicate_and_concurrent_group_grants_return_409_with_single_audit_entry() {
    let h = Arc::new(TestHarness::spawn(false).await);
    let (d_id, _, _) = h.create_daughter("GroupRaceChild", &["vpn_users"]).await;

    let (dup_st, dup_body) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            &format!("/api/keys/{d_id}/groups"),
            Some(json!({ "group_name": "vpn_users" })),
            None,
        )
        .await;
    assert_eq!(dup_st, StatusCode::CONFLICT, "{dup_body}");
    assert!(dup_body["error"].as_str().is_some_and(|s| !s.is_empty()));

    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut handles = Vec::with_capacity(6);
    for _ in 0..6 {
        let h_ref = Arc::clone(&h);
        let b_ref = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b_ref.wait().await;
            h_ref
                .signed_json(
                    &h_ref.master_key,
                    &h_ref.master_secret,
                    Method::POST,
                    &format!("/api/keys/{d_id}/groups"),
                    Some(json!({ "group_name": "lab_access" })),
                    None,
                )
                .await
        }));
    }

    let mut created = 0usize;
    let mut conflicts = 0usize;
    for handle in handles {
        let (st, body) = handle.await.expect("join");
        match st {
            StatusCode::CREATED => created += 1,
            StatusCode::CONFLICT => conflicts += 1,
            other => panic!("Unexpected status {other}: {body}"),
        }
    }
    assert_eq!(created, 1);
    assert_eq!(conflicts, 5);

    let (perms_st, perms) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::GET,
            &format!("/api/keys/{d_id}/groups"),
            None,
            None,
        )
        .await;
    assert_eq!(perms_st, StatusCode::OK);
    let lab_count = perms
        .as_array()
        .expect("array")
        .iter()
        .filter(|p| p["vault_group_name"] == "lab_access")
        .count();
    assert_eq!(lab_count, 1);

    let (audit_st, logs) =
        query_audit_master(&h, "/api/audit-logs?action=GROUP_PERMISSION_GRANT").await;
    assert_eq!(audit_st, StatusCode::OK);
    let lab_audits = logs["logs"]
        .as_array()
        .expect("logs array")
        .iter()
        .filter(|entry| entry["details"] == "group=lab_access")
        .count();
    assert_eq!(lab_audits, 1);
}

#[tokio::test]
async fn ttl_overflow_returns_400_and_unreachable_vault_502_omits_url() {
    let h = TestHarness::spawn(false).await;

    let (ttl_st, ttl_body) = h
        .signed_json(
            &h.master_key,
            &h.master_secret,
            Method::POST,
            "/api/links",
            Some(json!({
                "group_name": "vpn_users",
                "welcome_message": "Overflow check",
                "ttl_hours": 2_562_047_788_015_216_i64
            })),
            None,
        )
        .await;
    assert_eq!(ttl_st, StatusCode::BAD_REQUEST, "{ttl_body}");
    assert!(ttl_body["error"].as_str().is_some_and(|s| !s.is_empty()));

    let (_, link_token) = h
        .create_link(
            &h.master_key,
            &h.master_secret,
            json!({
                "group_name": "vpn_users",
                "welcome_message": "Secret on dead vault",
                "allow_private_ips": true,
                "max_uses": 1
            }),
        )
        .await;

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);

    let mut dead_cfg = h.state.config.clone();
    dead_cfg.vault_base_url = Some(format!("http://{dead_addr}"));
    let dead_vault =
        simply_white_list::vault_client::VaultClient::from_config(&dead_cfg).expect("vault client");
    let dead_state = simply_white_list::state::AppState::from_parts(
        h.state.db.clone(),
        dead_cfg,
        h.state.cipher.clone(),
        h.state.master_pin.clone(),
        dead_vault,
    );
    let dead_app = create_app(dead_state).into_make_service_with_connect_info::<SocketAddr>();
    let app_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let app_addr = app_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(app_listener, dead_app).await;
    });

    let dead_port = dead_addr.port().to_string();
    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let sig = sign_canonical_v1(
        &h.master_secret,
        "GET",
        "/api/vault-groups",
        &ts.to_string(),
        b"",
    )
    .expect("sign");
    let groups_resp = h
        .http
        .get(format!("http://{app_addr}/api/vault-groups"))
        .header("X-API-Key", &h.master_key)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature-256", sig)
        .send()
        .await
        .expect("send");
    assert_eq!(groups_resp.status(), StatusCode::BAD_GATEWAY);
    let groups_text = groups_resp.text().await.expect("text");
    assert!(!groups_text.contains(&dead_port), "{groups_text}");
    assert!(!groups_text.contains("127.0.0.1"), "{groups_text}");
    assert!(!groups_text.contains("http://"), "{groups_text}");

    let sub_resp = h
        .http
        .post(format!(
            "http://{app_addr}/public/links/{link_token}/submit"
        ))
        .header("X-Forwarded-For", "10.44.55.66")
        .json(&json!({ "visitor_name": "VaultDown" }))
        .send()
        .await
        .expect("submit");
    assert_eq!(sub_resp.status(), StatusCode::BAD_GATEWAY);
    let sub_text = sub_resp.text().await.expect("text");
    assert!(!sub_text.contains(&dead_port), "{sub_text}");
    assert!(!sub_text.contains("127.0.0.1"), "{sub_text}");
    assert!(!sub_text.contains("http://"), "{sub_text}");
}

#[tokio::test]
async fn security_headers_apply_globally_and_link_page_allows_probe_origins() {
    let h = TestHarness::spawn(false).await;

    for path in ["/health", "/", "/api/auth/me"] {
        let resp = h
            .http
            .get(format!("{}{path}", h.base_url))
            .send()
            .await
            .expect("send");
        let headers = resp.headers();
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "{path}"
        );
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY"),
            "{path}"
        );
        assert_eq!(
            headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "{path}"
        );
        assert_eq!(
            headers
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some(simply_white_list::GLOBAL_CSP),
            "{path}"
        );
        if path.starts_with("/api/") {
            assert_eq!(
                headers.get("cache-control").and_then(|v| v.to_str().ok()),
                Some("no-store"),
                "{path}"
            );
        }
    }

    let mut probe_cfg = h.state.config.clone();
    probe_cfg.ipv4_probe_url = Some("https://probe4.example.com:8443/public/probe".to_owned());
    probe_cfg.ipv6_probe_url = Some("https://[2001:db8::42]/public/probe".to_owned());
    let probe_state = simply_white_list::state::AppState::from_parts(
        h.state.db.clone(),
        probe_cfg,
        h.state.cipher.clone(),
        h.state.master_pin.clone(),
        h.state.vault_client.clone(),
    );
    let probe_app = create_app(probe_state).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, probe_app).await;
    });

    let link_resp = h
        .http
        .get(format!("http://{addr}/l/valid_token_abc123"))
        .send()
        .await
        .expect("link page");
    assert_eq!(link_resp.status(), StatusCode::OK);
    let csp = link_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("csp header");
    assert_eq!(
        csp,
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self' https://probe4.example.com:8443 https://[2001:db8::42]; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    assert_eq!(
        link_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        link_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        link_resp
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}
