//! `simply_white_list` library root: configuration, router assembly, RBAC API, daily Vault
//! expiration cleanup, and public IP probe / whitelist link registration engine.

#![warn(missing_docs)]

pub mod api;
pub mod bound_ips;
pub mod cleanup;
pub mod config;
pub mod crypto;
pub mod db;
pub mod dns_cache;
pub mod entities;
pub mod error;
pub mod extract;
pub mod ip_detect;
pub mod master;
pub mod middleware;
pub mod migration;
pub mod ratelimit;
pub mod replay;
pub mod state;
pub mod vault_client;

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::HeaderValue;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::middleware::{self as axum_mw, Next};
use axum::response::Response;
use axum::routing::{delete, get, options, patch, post};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::crypto::{SecretCipher, check_key_canary};
use crate::entities::{api_key, whitelist_link};
use crate::master::{BootstrappedMaster, verify_and_bootstrap_master};
use crate::state::AppState;
use crate::vault_client::VaultClient;

/// Initializes database, cipher (with boot canary verification), Vault client, `MasterPin`
/// verification/bootstrap and shared [`AppState`].
///
/// # Errors
///
/// Fails loudly if encryption configuration, database migration, secret key canary check,
/// `MasterPin` invariants, or Vault client initialization fails.
pub async fn setup_state(config: Config) -> Result<(AppState, Option<BootstrappedMaster>), String> {
    let cipher = Arc::new(
        SecretCipher::from_raw(config.encryption_key_raw.as_deref())
            .map_err(|err| err.to_string())?,
    );
    if !cipher.is_encrypted() {
        tracing::warn!(
            "WHITELIST_ENCRYPTION_KEY is not set; stored secrets use v1.plain encoding (NOT recommended outside local dev)"
        );
    }

    let db = if db::is_in_memory_sqlite(&config.database_url) {
        db::connect_and_migrate(&config.database_url).await
    } else {
        db::run_migrations_isolated(&config.database_url)
            .await
            .map_err(|err| format!("Database migration failed: {err}"))?;
        db::connect(&config.database_url).await
    }
    .map_err(|err| format!("Database connection/migration failed: {err}"))?;

    // Verify configured WHITELIST_ENCRYPTION_KEY against existing sealed secrets before serving.
    let key_sample = api_key::Entity::find()
        .filter(api_key::Column::SigningSecret.is_not_null())
        .one(&db)
        .await
        .map_err(|err| format!("Key canary check query failed: {err}"))?
        .and_then(|row| row.signing_secret);
    let link_sample = whitelist_link::Entity::find()
        .one(&db)
        .await
        .map_err(|err| format!("Link canary check query failed: {err}"))?
        .map(|row| row.token_ciphertext);

    let mut canary_samples = Vec::new();
    if let Some(ref sample) = key_sample {
        canary_samples.push(sample.as_str());
    }
    if let Some(ref sample) = link_sample {
        canary_samples.push(sample.as_str());
    }
    check_key_canary(&cipher, &canary_samples).map_err(|err| format!("Startup aborted: {err}"))?;

    let (master_pin, bootstrapped) = verify_and_bootstrap_master(&db, &config, &cipher).await?;
    let vault_client = VaultClient::from_config(&config)?;

    let state = AppState::from_parts(db, config, cipher, master_pin, vault_client);

    Ok((state, bootstrapped))
}

/// Builds the complete Axum router for `simply_white_list` (public routes, static `WebUI` assets,
/// and authenticated `/api/*` endpoints).
pub fn create_app(state: AppState) -> Router {
    let api_router = Router::new()
        .route("/auth/me", get(api::auth::me))
        .route("/vault-groups", get(api::groups::list_vault_groups))
        .route(
            "/keys",
            get(api::keys::list_keys).post(api::keys::create_key),
        )
        .route(
            "/keys/{id}",
            patch(api::keys::update_key)
                .put(api::keys::update_key)
                .delete(api::keys::delete_key),
        )
        .route("/keys/{id}/rotate", post(api::keys::rotate_key_token))
        .route(
            "/keys/{id}/rotate-secret",
            post(api::keys::rotate_signing_secret),
        )
        .route(
            "/keys/{id}/groups",
            get(api::keys::list_key_groups).post(api::keys::grant_key_group),
        )
        .route(
            "/keys/{id}/groups/{permission_id}",
            delete(api::keys::revoke_key_group),
        )
        .route(
            "/links",
            get(api::links::list_links).post(api::links::create_link),
        )
        .route(
            "/links/{id}",
            get(api::links::get_link).delete(api::links::delete_link),
        )
        .route("/links/{id}/revoke", post(api::links::revoke_link))
        .route("/grants", get(api::grants::list_grants))
        .route("/grants/{id}/revoke", post(api::grants::revoke_grant))
        .route("/maintenance/cleanup", post(api::grants::trigger_cleanup))
        .route("/settings", get(api::settings::get_settings))
        .route("/audit-logs", get(api::audit::list_audit_logs))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::auth_middleware,
        ));

    let public_router = Router::new()
        .route("/l/{token}", get(api::public::serve_link_page))
        .route(
            "/public/probe",
            options(api::public::probe_options).get(api::public::probe_ip),
        )
        .route(
            "/public/links/{token}",
            get(api::public::get_public_link_status),
        )
        .route(
            "/public/links/{token}/submit",
            post(api::public::submit_public_link),
        )
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            middleware::public_rate_limit_middleware,
        ));

    let static_dir = state.config.static_dir.clone();
    let index_file = ServeFile::new(static_dir.join("index.html"));
    let static_service = ServeDir::new(&static_dir);

    Router::new()
        .route("/health", get(api::health::health))
        .route("/healthz", get(api::health::health))
        .route("/ready", get(api::health::ready))
        .route("/readyz", get(api::health::ready))
        .merge(public_router)
        .nest("/api", api_router)
        .route_service("/", index_file)
        .nest_service("/static", static_service)
        .layer(DefaultBodyLimit::max(state.config.max_body_bytes))
        .layer(axum_mw::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Default Content-Security-Policy applied to all responses unless a route (such as `/l/{token}`)
/// sets a route-specific policy (e.g. extending `connect-src` with configured dual-stack probe
/// origins).
pub const GLOBAL_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Builds a Content-Security-Policy matching [`GLOBAL_CSP`] while allowing the provided
/// `connect-src` origins (in addition to `'self'`).
#[must_use]
pub fn build_csp_with_connect_src(extra_origins: &[String]) -> String {
    if extra_origins.is_empty() {
        return GLOBAL_CSP.to_owned();
    }
    GLOBAL_CSP.replace(
        "connect-src 'self';",
        &format!("connect-src 'self' {};", extra_origins.join(" ")),
    )
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_api = req.uri().path() == "/api" || req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static(GLOBAL_CSP));
    headers
        .entry(X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    if is_api {
        headers
            .entry(CACHE_CONTROL)
            .or_insert_with(|| HeaderValue::from_static("no-store"));
    }
    resp
}
