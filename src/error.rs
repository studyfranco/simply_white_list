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
    /// Database layer error (`500` or `503` when caused by transient lock/pool contention).
    #[error("Database error: {0}")]
    Database(#[from] sea_orm::DbErr),
    /// Upstream `simply_ip_vault` communication or rejection error (`502`).
    #[error("{0}")]
    BadGateway(String),
    /// Required upstream configuration missing or service temporarily unavailable (`503`).
    #[error("{0}")]
    ServiceUnavailable(String),
}

fn as_sqlx_error(err: &sea_orm::DbErr) -> Option<&sea_orm::SqlxError> {
    let (sea_orm::DbErr::Conn(runtime_err)
    | sea_orm::DbErr::Exec(runtime_err)
    | sea_orm::DbErr::Query(runtime_err)) = err
    else {
        return None;
    };
    let sea_orm::RuntimeErr::SqlxError(sqlx_err) = runtime_err else {
        return None;
    };
    Some(sqlx_err.as_ref())
}

/// Returns `true` when `err` represents a unique-constraint violation reported by the underlying
/// `SQLx` driver.
#[must_use]
pub fn is_unique_constraint_violation(err: &sea_orm::DbErr) -> bool {
    matches!(
        as_sqlx_error(err),
        Some(sea_orm::SqlxError::Database(db_err)) if db_err.is_unique_violation()
    )
}

/// Default retry budget for transient `SQLite` lock contention (`SQLITE_BUSY`/`SQLITE_LOCKED`)
/// and pool timeouts around short write transactions.
pub const DEFAULT_LOCK_RETRY_ATTEMPTS: usize = 3;

/// Opens a database transaction, using `BEGIN IMMEDIATE` on `SQLite` to avoid write-upgrade
/// deadlocks (`SQLITE_BUSY`) while remaining backend-portable for `PostgreSQL` and `MySQL`.
///
/// # Errors
///
/// Returns [`sea_orm::DbErr`] if acquiring a connection or starting the transaction fails.
pub async fn begin_immediate_tx(
    db: &sea_orm::DatabaseConnection,
) -> Result<sea_orm::DatabaseTransaction, sea_orm::DbErr> {
    use sea_orm::{DbBackend, SqliteTransactionMode, TransactionOptions, TransactionTrait as _};
    db.begin_with_options(TransactionOptions {
        sqlite_transaction_mode: (db.get_database_backend() == DbBackend::Sqlite)
            .then_some(SqliteTransactionMode::Immediate),
        ..Default::default()
    })
    .await
}

/// Runs an async database operation up to `max_attempts` times, sleeping with linear backoff
/// (`50ms * attempt`) when [`is_transient_lock_error`] reports a transient lock.
///
/// # Errors
///
/// Returns the last [`sea_orm::DbErr`] when retries are exhausted or a non-transient error occurs.
pub async fn retry_on_transient_lock<T, F, Fut>(
    max_attempts: usize,
    mut op: F,
) -> Result<T, sea_orm::DbErr>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sea_orm::DbErr>>,
{
    let limit = max_attempts.max(1);
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) if is_transient_lock_error(&err) && attempt < limit => {
                tokio::time::sleep(std::time::Duration::from_millis(
                    50 * u64::try_from(attempt).unwrap_or(1),
                ))
                .await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Returns `true` when `err` represents a transient lock contention or connection pool timeout
/// (`SQLITE_BUSY`/`SQLITE_LOCKED` including extended codes, `PoolTimedOut`, `PoolClosed`,
/// `ConnectionAcquire`, `MySQL` contention codes `1205`/`1213`/`3572`, or `PostgreSQL`
/// lock/deadlock SQLSTATEs).
///
/// Such failures should yield `503 Service Unavailable` so clients (and `CANONICAL_V1` callers
/// after replay unrecord) know retrying is safe.
#[must_use]
pub fn is_transient_lock_error(err: &sea_orm::DbErr) -> bool {
    use sea_orm::{SqlxMySqlError, SqlxPostgresError, SqlxSqliteError};

    if matches!(err, sea_orm::DbErr::ConnectionAcquire(_)) {
        return true;
    }
    match as_sqlx_error(err) {
        Some(sea_orm::SqlxError::PoolTimedOut | sea_orm::SqlxError::PoolClosed) => true,
        Some(sea_orm::SqlxError::Database(db_err)) => {
            if let Some(mysql) = db_err.try_downcast_ref::<SqlxMySqlError>() {
                return is_mysql_contention(mysql.number());
            }
            if let Some(postgres) = db_err.try_downcast_ref::<SqlxPostgresError>() {
                return matches!(postgres.code(), "55P03" | "40001" | "40P01");
            }
            db_err.try_downcast_ref::<SqlxSqliteError>().is_some()
                && db_err.code().is_some_and(|code| {
                    code.parse::<u32>().is_ok_and(|n| matches!(n & 0xFF, 5 | 6))
                })
        }
        _ => false,
    }
}

fn is_mysql_contention(number: u16) -> bool {
    matches!(number, 1205 | 1213 | 3572) // Lock wait timeout, deadlock, NOWAIT conflict.
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::ConflictWithDetails { message, details } => {
                let mut map = serde_json::Map::new();
                map.insert("error".to_owned(), Value::String(message));
                if let Value::Object(extra) = details {
                    for (key, value) in extra {
                        if key != "error" {
                            map.insert(key, value);
                        }
                    }
                }
                (StatusCode::CONFLICT, Json(Value::Object(map))).into_response()
            }
            Self::Database(err) => {
                tracing::error!(error = %err, "Database operation failed");
                if is_transient_lock_error(&err) {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "error": "Database busy or query timeout, please retry" })),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "Internal database error" })),
                    )
                        .into_response()
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnAcquireErr, DbErr, RuntimeErr, SqlxError};

    #[test]
    fn transient_lock_errors_map_to_503() {
        let pool_timeout = DbErr::Conn(RuntimeErr::SqlxError(std::sync::Arc::new(
            SqlxError::PoolTimedOut,
        )));
        assert!(is_transient_lock_error(&pool_timeout));
        assert_eq!(
            AppError::Database(pool_timeout).into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let acquire = DbErr::ConnectionAcquire(ConnAcquireErr::Timeout);
        assert!(is_transient_lock_error(&acquire));
        assert_eq!(
            AppError::Database(acquire).into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let pool_closed = DbErr::Conn(RuntimeErr::SqlxError(std::sync::Arc::new(
            SqlxError::PoolClosed,
        )));
        assert!(is_transient_lock_error(&pool_closed));
        assert_eq!(
            AppError::Database(pool_closed).into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let syntax_err = DbErr::Custom("non-transient failure".to_owned());
        assert!(!is_transient_lock_error(&syntax_err));
        assert_eq!(
            AppError::Database(syntax_err).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mysql_uses_native_contention_numbers() {
        for code in [1205, 1213, 3572] {
            assert!(is_mysql_contention(code));
        }
        for code in [5, 261, 1062, 1452] {
            assert!(!is_mysql_contention(code));
        }
    }

    #[tokio::test]
    async fn conflict_with_details_preserves_error_message() {
        let resp = AppError::ConflictWithDetails {
            message: "canonical conflict".to_owned(),
            details: json!({ "error": "overridden", "field": "kept" }),
        }
        .into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024)
            .await
            .expect("body");
        let parsed: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(parsed["error"], "canonical conflict");
        assert_eq!(parsed["field"], "kept");
    }
}
