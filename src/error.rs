//! Unified HTTP error envelope (`{"error": "..."}`) for `simply_white_list`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use thiserror::Error;

/// Canonical application error type mapped to JSON HTTP error responses.
#[derive(Debug, Error)]
pub enum AppError {
    /// Client request validation, malformed JSON, path, or query error (`400`).
    #[error("{0}")]
    BadRequest(String),
    /// Missing or invalid authentication credentials or replay rejection (`401`).
    #[error("{0}")]
    Unauthorized(String),
    /// Authenticated caller lacks permission or source IP restriction failed (`403`).
    #[error("{0}")]
    Forbidden(String),
    /// Requested resource does not exist or falls outside caller's tenant scope (`404`).
    #[error("{0}")]
    NotFound(String),
    /// Conflicting state such as duplicate resource or reassignment requirement (`409`).
    #[error("{0}")]
    Conflict(String),
    /// Conflict accompanied by structured fields so clients can resolve interactively (`409`).
    #[error("{message}")]
    ConflictWithDetails {
        /// Human-readable conflict summary.
        message: String,
        /// Additional structured JSON fields merged alongside `"error"`.
        details: Value,
    },
    /// Resource permanently unavailable due to expiration, exhaustion, or revocation (`410`).
    #[error("{0}")]
    Gone(String),
    /// Request payload exceeds configured `MAX_BODY_SIZE_MIB` (`413`).
    #[error("{0}")]
    PayloadTooLarge(String),
    /// Caller exceeded rate limits (`429`).
    #[error("{0}")]
    TooManyRequests(String),
    /// Unexpected internal invariant failure (`500`).
    #[error("{0}")]
    Internal(String),
    /// Database layer error (`500`).
    #[error("Database error: {0}")]
    Database(#[from] sea_orm::DbErr),
    /// Upstream `simply_ip_vault` communication or rejection error (`502`).
    #[error("{0}")]
    BadGateway(String),
    /// Required upstream configuration missing or service temporarily unavailable (`503`).
    #[error("{0}")]
    ServiceUnavailable(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::ConflictWithDetails { message, details } => {
                let mut map = serde_json::Map::new();
                map.insert("error".to_owned(), Value::String(message));
                if let Value::Object(extra) = details {
                    for (k, v) in extra {
                        map.insert(k, v);
                    }
                }
                (StatusCode::CONFLICT, Json(Value::Object(map))).into_response()
            }
            Self::Database(err) => {
                tracing::error!(error = %err, "Database operation failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Internal database error" })),
                )
                    .into_response()
            }
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "Internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Internal server error" })),
                )
                    .into_response()
            }
            other => {
                let status = match &other {
                    Self::BadRequest(_) => StatusCode::BAD_REQUEST,
                    Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
                    Self::Forbidden(_) => StatusCode::FORBIDDEN,
                    Self::NotFound(_) => StatusCode::NOT_FOUND,
                    Self::Conflict(_) | Self::ConflictWithDetails { .. } => StatusCode::CONFLICT,
                    Self::Gone(_) => StatusCode::GONE,
                    Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
                    Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
                    Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
                    Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
                    Self::Database(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
                };
                (status, Json(json!({ "error": other.to_string() }))).into_response()
            }
        }
    }
}
