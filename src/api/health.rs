//! Unauthenticated liveness (`/health`, `/healthz`) and readiness (`/ready`, `/readyz`) probes.

use axum::Json;
use axum::extract::State;
use sea_orm::{EntityTrait, QuerySelect};
use serde_json::{Value, json};
use uuid::Uuid;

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

/// Readiness probe verifying both runtime `MasterPin` integrity and database connectivity without
/// exposing configuration topology.
///
/// # Errors
///
/// Returns `503 Service Unavailable` if `MasterPin` is unpinned or the database cannot execute a
/// trivial query.
pub async fn ready(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    if state.master_pin.get().is_none() {
        return Err(AppError::ServiceUnavailable(
            "Master API key pin is not initialized".to_owned(),
        ));
    }

    api_key::Entity::find()
        .select_only()
        .column(api_key::Column::Id)
        .limit(1)
        .into_tuple::<Uuid>()
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "Readiness database check failed");
            AppError::ServiceUnavailable("Database not ready".to_owned())
        })?;

    Ok(Json(json!({
        "status": "ready",
        "service": "simply_white_list"
    })))
}
