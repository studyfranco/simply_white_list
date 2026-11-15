//! Unauthenticated liveness (`/health`, `/healthz`) and readiness (`/ready`, `/readyz`) probes.

use axum::Json;
use axum::extract::State;
use sea_orm::{EntityTrait, QuerySelect};
use serde_json::{Value, json};

use crate::entities::api_key;
use crate::error::AppError;
use crate::state::AppState;

/// Liveness probe confirming the HTTP server event loop is responsive.
pub async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "simply_white_list"
    }))
}

/// Readiness probe verifying SQLite/SQL database connectivity.
///
/// # Errors
///
/// Returns `500`/`503` if the database query fails.
pub async fn ready(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    api_key::Entity::find()
        .limit(1)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "Readiness database check failed");
            AppError::ServiceUnavailable("Database not ready".to_owned())
        })?;

    Ok(Json(json!({
        "status": "ready",
        "service": "simply_white_list",
        "vault_configured": state.vault_client.is_configured()
    })))
}
