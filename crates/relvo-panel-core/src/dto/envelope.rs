//! Success envelope, pagination, health and capabilities DTOs.
//!
//! Conventions frozen here (no spec source defined them; see `dto/mod.rs`):
//! - Success responses wrap payloads in `ApiResponse<T> { data, request_id }`.
//!   Errors reuse the frozen `crate::error::ApiErrorBody` untouched.
//! - Pagination is offset-based: `page` (1-based) + `per_page` query params,
//!   `PageResponse<T> { items, total, page, per_page }` in the body.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Default 1-based page when omitted.
pub const DEFAULT_PAGE: u32 = 1;
/// Default page size when omitted.
pub const DEFAULT_PER_PAGE: u32 = 20;
/// Hard cap applied by `PageQuery::effective_per_page`.
pub const MAX_PER_PAGE: u32 = 200;

/// Uniform success envelope for REST responses.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiResponse<T> {
    pub data: T,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn new(data: T) -> Self {
        Self {
            data,
            request_id: None,
        }
    }

    pub fn with_request_id(data: T, request_id: impl Into<String>) -> Self {
        Self {
            data,
            request_id: Some(request_id.into()),
        }
    }
}

/// Offset pagination + filter query parameters shared by list endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_page: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
}

impl PageQuery {
    /// Effective 1-based page number (minimum 1).
    #[must_use]
    pub fn effective_page(&self) -> u32 {
        self.page.unwrap_or(DEFAULT_PAGE).max(1)
    }

    /// Effective page size: default when omitted or zero, capped at
    /// `MAX_PER_PAGE`.
    #[must_use]
    pub fn effective_per_page(&self) -> u32 {
        match self.per_page {
            Some(0) | None => DEFAULT_PER_PAGE,
            Some(n) => n.min(MAX_PER_PAGE),
        }
    }

    /// Skip count for offset-based queries.
    #[must_use]
    pub fn offset(&self) -> u64 {
        u64::from(self.effective_page().saturating_sub(1)) * u64::from(self.effective_per_page())
    }
}

/// Paged list response body (placed inside `ApiResponse` by handlers).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PageResponse<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u32,
    pub per_page: u32,
}

impl<T> PageResponse<T> {
    #[must_use]
    pub fn new(items: Vec<T>, total: u64, page: u32, per_page: u32) -> Self {
        Self {
            items,
            total,
            page,
            per_page,
        }
    }
}

/// `GET /health` body. The only shape already pinned by the frontend
/// (`web/src/api/generated.ts`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthResponse {
    pub status: String,
}

impl HealthResponse {
    pub fn new(status: impl Into<String>) -> Self {
        Self {
            status: status.into(),
        }
    }

    #[must_use]
    pub fn ok() -> Self {
        Self::new("ok")
    }
}

/// `GET /api/v1/capabilities` body. Capability strings only: zero
/// edition checks and no paid-lock fields, per the community-edition
/// rule. The frontend fail-closed filters on `requiredCapability`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesResponse {
    pub capabilities: Vec<String>,
}

impl CapabilitiesResponse {
    #[must_use]
    pub fn new(capabilities: Vec<String>) -> Self {
        Self { capabilities }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_response_round_trip() {
        let body = ApiResponse::with_request_id(HealthResponse::ok(), "req-1");
        let json = serde_json::to_string(&body).expect("serialize");
        assert!(json.contains("\"request_id\":\"req-1\""));
        let back: ApiResponse<HealthResponse> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.data.status, "ok");
        assert_eq!(back.request_id.as_deref(), Some("req-1"));
    }

    #[test]
    fn api_response_omits_absent_request_id() {
        let json = serde_json::to_string(&ApiResponse::new(HealthResponse::ok())).expect("ser");
        assert!(!json.contains("request_id"), "{json}");
    }

    #[test]
    fn page_query_defaults_and_caps() {
        let q = PageQuery::default();
        assert_eq!(q.effective_page(), 1);
        assert_eq!(q.effective_per_page(), DEFAULT_PER_PAGE);
        assert_eq!(q.offset(), 0);

        let q = PageQuery {
            page: Some(0),
            per_page: Some(10_000),
            q: None,
            sort: None,
        };
        assert_eq!(q.effective_page(), 1);
        assert_eq!(q.effective_per_page(), MAX_PER_PAGE);

        let q: PageQuery = serde_json::from_str(r#"{"page":3,"per_page":50}"#).expect("de");
        assert_eq!(q.offset(), 100);
    }

    #[test]
    fn page_query_rejects_unknown_fields() {
        assert!(serde_json::from_str::<PageQuery>(r#"{"cursor":"x"}"#).is_err());
    }

    #[test]
    fn page_response_round_trip() {
        let page = PageResponse::new(vec!["a".to_string(), "b".to_string()], 42, 2, 2);
        let json = serde_json::to_string(&page).expect("ser");
        let back: PageResponse<String> = serde_json::from_str(&json).expect("de");
        assert_eq!(back.items.len(), 2);
        assert_eq!(back.total, 42);
        assert_eq!(back.page, 2);
    }

    #[test]
    fn health_response_matches_frontend_shape() {
        let json = serde_json::to_string(&HealthResponse::ok()).expect("ser");
        assert_eq!(json, r#"{"status":"ok"}"#);
    }

    #[test]
    fn capabilities_round_trip() {
        let caps = CapabilitiesResponse::new(vec!["cap.a".to_string()]);
        let back: CapabilitiesResponse =
            serde_json::from_str(&serde_json::to_string(&caps).expect("ser")).expect("de");
        assert_eq!(back.capabilities, vec!["cap.a".to_string()]);
    }
}
