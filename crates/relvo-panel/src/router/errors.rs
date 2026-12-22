//! Rejections from path, query, JSON, body limits and method dispatch can
//! otherwise be plain text. Keep the API contract at the outer HTTP boundary.
use axum::{
    Json,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use uuid::Uuid;

fn category(status: StatusCode) -> &'static str {
    match status {
        StatusCode::UNAUTHORIZED => "UNAUTHORIZED",
        StatusCode::FORBIDDEN => "FORBIDDEN",
        StatusCode::NOT_FOUND => "NOT_FOUND",
        StatusCode::TOO_MANY_REQUESTS => "RATE_LIMITED",
        StatusCode::CONFLICT => "CONFLICT",
        StatusCode::UNPROCESSABLE_ENTITY => "VALIDATION_FAILED",
        _ if status.is_server_error() => "INTERNAL_ERROR",
        _ => "BAD_REQUEST",
    }
}

/// Leave assets, installation endpoints, streams and successful responses
/// untouched. Never reflect parser diagnostics or a submitted value to clients.
pub async fn envelope(State(prefix): State<String>, request: Request, next: Next) -> Response {
    let in_api = request
        .uri()
        .path()
        .strip_prefix(&prefix)
        .is_some_and(|path| path.is_empty() || path.starts_with('/'));
    let response = next.run(request).await;
    let status = response.status();
    if !in_api || !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let candidate = to_bytes(body, 64 * 1024)
        .await
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(|v| v["code"].as_str().is_some_and(|s| !s.is_empty()) && v["message"].is_string());
    let mut value = candidate.unwrap_or_else(|| {
        json!({
            "code": category(status),
            "message": status.canonical_reason().unwrap_or("Request rejected")
        })
    });
    if status == StatusCode::INTERNAL_SERVER_ERROR {
        value["code"] = "INTERNAL_ERROR".into();
        value["message"] = "Internal server error".into();
    }
    let request_id = value["request_id"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128 && HeaderValue::from_str(s).is_ok())
        .or_else(|| {
            parts
                .headers
                .get("x-request-id")?
                .to_str()
                .ok()
                .filter(|s| !s.is_empty() && s.len() <= 128)
        })
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
    let details = value
        .get_mut("details")
        .filter(|v| v.is_object())
        .map_or_else(|| json!({}), Value::take);
    let error = json!({"code": value["code"], "message": value["message"], "details": details, "request_id": request_id});
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    parts
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if !parts.headers.contains_key("x-request-id")
        && let Ok(attempt) = HeaderValue::from_str(&request_id)
    {
        parts.headers.insert("x-request-id", attempt);
    }
    Response::from_parts(parts, Json(error).into_response().into_body())
}

#[cfg(test)]
#[path = "errors/tests.rs"]
mod tests;
