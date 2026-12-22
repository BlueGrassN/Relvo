use std::collections::HashMap;
use std::fmt;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

const INTERNAL_ERROR_MESSAGE: &str = "Internal server error";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Unauthorized,
    Forbidden,
    NotFound,
    BadRequest,
    Conflict,
    RateLimited,
    LoopDetected,
    QuotaExceeded,
    SsrfBlocked,
    ValidationFailed,
    InternalError,
}

impl ErrorCode {
    #[must_use]
    pub fn status_code(self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::BadRequest | Self::ValidationFailed => StatusCode::BAD_REQUEST,
            Self::Conflict | Self::LoopDetected => StatusCode::CONFLICT,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::QuotaExceeded => StatusCode::PAYMENT_REQUIRED,
            Self::SsrfBlocked => StatusCode::UNPROCESSABLE_ENTITY,
            Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::NotFound => "NOT_FOUND",
            Self::BadRequest => "BAD_REQUEST",
            Self::Conflict => "CONFLICT",
            Self::RateLimited => "RATE_LIMITED",
            Self::LoopDetected => "LOOP_DETECTED",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::SsrfBlocked => "SSRF_BLOCKED",
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiErrorBody {
    pub code: ErrorCode,
    pub message: String,
    /// Field-specific information, with no request body or credentials.
    #[serde(rename = "details")]
    pub params: HashMap<String, String>,
    pub request_id: String,
}

#[derive(Debug)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub params: HashMap<String, String>,
    pub request_id: Option<String>,
}

impl ApiError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            params: HashMap::new(),
            request_id: None,
        }
    }

    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, message)
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }

    #[must_use]
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    fn redacted_internal(request_id: String) -> Self {
        Self {
            code: ErrorCode::InternalError,
            message: INTERNAL_ERROR_MESSAGE.to_string(),
            params: HashMap::new(),
            request_id: Some(request_id),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    #[must_use]
    pub fn body(&self) -> ApiErrorBody {
        ApiErrorBody {
            code: self.code,
            message: self.message.clone(),
            params: self.params.clone(),
            request_id: self
                .request_id
                .clone()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| Uuid::new_v4().to_string()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.code.status_code();
        let body = self.body();
        let request_id = axum::http::HeaderValue::from_str(&body.request_id);
        let mut response = (status, Json(body)).into_response();
        if let Ok(value) = request_id {
            response.headers_mut().insert("x-request-id", value);
        }
        response
    }
}

impl From<sea_orm::DbErr> for ApiError {
    fn from(err: sea_orm::DbErr) -> Self {
        let request_id = Uuid::new_v4().to_string();
        tracing::error!(request_id = %request_id, error = %err, "database error");
        Self::redacted_internal(request_id)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        let request_id = Uuid::new_v4().to_string();
        tracing::error!(request_id = %request_id, error = ?err, "internal error");
        Self::redacted_internal(request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "postgres://user:hunter2@db.internal.example:5432/prod";

    async fn render(err: ApiError) -> (StatusCode, Option<String>, String) {
        let request_id = err.request_id.clone();
        let response = err.into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("error response body must be readable");
        let body = std::str::from_utf8(&bytes).expect("error response body must be UTF-8");
        (status, request_id, body.to_string())
    }

    fn assert_redacted_response(status: StatusCode, request_id: Option<String>, body: &str) {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let request_id = request_id.expect("redacted internal error must carry a request_id");
        assert_ne!(request_id, "");
        assert!(body.contains("INTERNAL_ERROR"));
        assert!(body.contains(INTERNAL_ERROR_MESSAGE));
        assert!(body.contains(request_id.as_str()));
        assert!(!body.contains(SECRET));
        assert!(!body.contains("hunter2"));
    }

    #[tokio::test]
    async fn db_err_response_redacts_raw_error_and_carries_request_id() {
        let err = ApiError::from(sea_orm::DbErr::Custom(SECRET.to_string()));
        assert_eq!(err.code, ErrorCode::InternalError);
        assert_eq!(err.message, INTERNAL_ERROR_MESSAGE);
        assert!(!err.to_string().contains(SECRET));

        let (status, request_id, body) = render(err).await;
        assert_redacted_response(status, request_id, &body);
    }

    #[tokio::test]
    async fn anyhow_response_redacts_raw_error_and_carries_request_id() {
        let err = ApiError::from(anyhow::Error::msg(SECRET.to_string()));
        assert_eq!(err.code, ErrorCode::InternalError);
        assert_eq!(err.message, INTERNAL_ERROR_MESSAGE);
        assert!(!err.to_string().contains(SECRET));

        let (status, request_id, body) = render(err).await;
        assert_redacted_response(status, request_id, &body);
    }

    #[test]
    fn redacted_internal_errors_get_distinct_request_ids() {
        let first = ApiError::from(anyhow::Error::msg("boom"));
        let second = ApiError::from(anyhow::Error::msg("boom"));

        assert_ne!(first.request_id, second.request_id);
        let request_id = first.request_id.as_deref().expect("request_id must be set");
        assert_ne!(request_id, "");
    }

    #[test]
    fn with_request_id_attaches_caller_supplied_id() {
        let err = ApiError::internal("explicit").with_request_id("req-123");

        assert_eq!(err.request_id.as_deref(), Some("req-123"));
        assert_eq!(err.message, "explicit");
    }
}
