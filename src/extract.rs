//! Strict Axum request extractors translating framework rejections into [`AppError`] JSON
//! responses (`{"error": "..."}`) rather than Axum's default plain-text error messages.

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

use crate::error::AppError;

/// Strict JSON body extractor mapping parse and size rejections onto [`AppError`].
pub struct StrictJson<T>(pub T);

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|err| match err {
                BytesRejection::FailedToBufferBody(inner) => {
                    let text = inner.to_string();
                    if text.contains("length limit exceeded") {
                        AppError::PayloadTooLarge(
                            "Request body exceeds maximum allowed size".to_owned(),
                        )
                    } else {
                        AppError::BadRequest(format!("Failed to read request body: {text}"))
                    }
                }
                other => AppError::BadRequest(format!("Invalid request body: {other}")),
            })?;

        let value = serde_json::from_slice::<T>(&bytes)
            .map_err(|err| AppError::BadRequest(format!("Invalid JSON payload: {err}")))?;
        Ok(Self(value))
    }
}

/// Strict path extractor mapping malformed path segments (e.g. invalid UUIDs) to `400 Bad Request`.
pub struct StrictPath<T>(pub T);

impl<S, T> FromRequestParts<S> for StrictPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path(value) =
            Path::<T>::from_request_parts(parts, state)
                .await
                .map_err(|err: PathRejection| {
                    AppError::BadRequest(format!("Invalid path parameter: {err}"))
                })?;
        Ok(Self(value))
    }
}

/// Strict query parameter extractor mapping unknown or invalid query params to `400 Bad Request`.
pub struct StrictQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for StrictQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Query(value) =
            Query::<T>::from_request_parts(parts, state)
                .await
                .map_err(|err: QueryRejection| {
                    AppError::BadRequest(format!("Invalid query parameter: {err}"))
                })?;
        Ok(Self(value))
    }
}
