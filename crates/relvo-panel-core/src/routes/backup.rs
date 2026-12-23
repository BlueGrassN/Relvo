//! Super-admin HTTP routes for the `backup` service. These support
//! configuration (GET/PUT), encrypted export downloads, validation
//! and staging of base64 restore bundles, and on-demand delivery
//! to each configured destination.
//!
//! Mounted by the binary in the full-path API group at
//! `/api/v1/backup/...` (see `router()`). Every endpoint
//! requires security-admin authority (`system.admin` /
//! super-admin role, via `require_security_admin`): export
//! bytes are full-DB plaintext-equivalents and restore staging
//! prepares a boot-time DB swap, so neither may ride ordinary
//! subject scopes. The config read view exposes secrets only
//! as presence booleans (see [`config`]).

pub mod config;
pub mod secrets;
pub mod store;

use crate::backup::{events::BackupResult, scheduler::status::Destination};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::DateTime;
use relvo_crypto::Zeroizing;
use serde::Deserialize;

use crate::backup::{BackupManifest, BackupService, MAX_BUNDLE_BYTES};
use crate::dto::{ApiResponse, SecretString};
use crate::error::ApiError;
use crate::routes::auth::AuthSubjectExtractor;
use crate::security::admin::require_security_admin;
use crate::state::AppState;
use crate::traits::AuthSubject;

pub use config::{BackupConfigRequest, BackupConfigView};
pub use store::{ResolvedBackup, resolve_scheduler};

/// JSON body ceiling for restore calls: the base64 bundle plus
/// slack for the passphrase/JSON framing. Export responses are
/// binary downloads (no request body beyond the passphrase).
const MAX_ENCODED_BUNDLE: usize = MAX_BUNDLE_BYTES.div_ceil(3) * 4;
const MAX_RESTORE_BODY: usize = MAX_ENCODED_BUNDLE + 1_048_576;

fn backup_service(state: &AppState) -> Result<Arc<BackupService>, ApiError> {
    state
        .backup_service
        .clone()
        .ok_or_else(|| ApiError::internal("backup service not configured"))
}

async fn require_admin(state: &AppState, subject: &AuthSubject) -> Result<(), ApiError> {
    require_security_admin(&state.authorizer, subject, None).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRequest {
    passphrase: SecretString,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRequest {
    passphrase: SecretString,
    bundle_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushRequest {
    sink: String,
}

fn decode_bundle(encoded: &str) -> Result<Vec<u8>, ApiError> {
    if encoded.len() > MAX_ENCODED_BUNDLE {
        return Err(ApiError::bad_request("backup bundle too large"));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| ApiError::bad_request("bundle_base64 is not valid base64"))?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(ApiError::bad_request("backup bundle too large"));
    }
    Ok(bytes)
}

fn manifest_json(manifest: &BackupManifest) -> serde_json::Value {
    serde_json::to_value(manifest).unwrap_or(serde_json::Value::Null)
}

fn download_filename(manifest: &BackupManifest) -> String {
    let stamp = DateTime::from_timestamp(manifest.created_at_unix, 0).map_or_else(
        || "export".to_owned(),
        |dt| dt.format("%Y%m%dT%H%M%SZ").to_string(),
    );
    format!("relvo-backup-{stamp}.rvbk")
}

async fn get_config(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
) -> Result<Json<ApiResponse<BackupConfigView>>, ApiError> {
    require_admin(&state, &subject).await?;
    Ok(Json(ApiResponse::new(store::load_view(&state).await?)))
}

async fn put_config(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<BackupConfigRequest>,
) -> Result<Json<ApiResponse<BackupConfigView>>, ApiError> {
    require_admin(&state, &subject).await?;
    Ok(Json(ApiResponse::new(
        store::save_config(&state, body).await?,
    )))
}

/// Export under the same security-admin check and outcome journal as the UI.
pub async fn download(
    state: &AppState,
    subject: &AuthSubject,
    passphrase: &[u8],
) -> Result<(Vec<u8>, BackupManifest), ApiError> {
    require_admin(state, subject).await?;
    let result = backup_service(state)?.export_bytes(passphrase).await;
    BackupResult::Download {
        completed: result.is_ok(),
    }
    .record(&state.db, state.event_bus.as_ref())
    .await;
    result
}

async fn export_backup(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<ExportRequest>,
) -> Result<Response, ApiError> {
    let passphrase: Zeroizing<String> = body.passphrase.into_zeroizing();
    let (bytes, manifest) = download(&state, &subject, passphrase.as_bytes()).await?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(disposition) = axum::http::HeaderValue::from_str(&format!(
        "attachment; filename=\"{}\"",
        download_filename(&manifest)
    )) {
        headers.insert(header::CONTENT_DISPOSITION, disposition);
    }
    Ok((StatusCode::OK, headers, Body::from(bytes)).into_response())
}

async fn validate_restore(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<RestoreRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    require_admin(&state, &subject).await?;
    let RestoreRequest {
        bundle_base64,
        passphrase,
    } = body;
    let bytes = decode_bundle(&bundle_base64)?;
    drop(bundle_base64);
    let passphrase = passphrase.into_zeroizing();
    let report = backup_service(&state)?
        .validate_restore(&bytes, passphrase.as_bytes())
        .await?;
    Ok(Json(ApiResponse::new(serde_json::json!({
        "manifest": manifest_json(&report.manifest),
        "ca_verified": report.ca_verified,
        "requires_offline_import": report.requires_offline_import,
    }))))
}

async fn stage_restore(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<RestoreRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    require_admin(&state, &subject).await?;
    let RestoreRequest {
        bundle_base64,
        passphrase,
    } = body;
    let bytes = decode_bundle(&bundle_base64)?;
    drop(bundle_base64);
    let passphrase = passphrase.into_zeroizing();
    let report = backup_service(&state)?
        .stage_restore(&bytes, passphrase.as_bytes())
        .await?;
    Ok(Json(ApiResponse::new(serde_json::json!({
        "validation": {
            "manifest": manifest_json(&report.validation.manifest),
            "ca_verified": report.validation.ca_verified,
            "requires_offline_import": report.validation.requires_offline_import,
        },
        "restart_required": true,
    }))))
}

async fn push_now(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<PushRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    push(&state, &subject, &body.sink).await?;
    Ok(Json(ApiResponse::new(
        serde_json::json!({"sink": body.sink, "pushed": true}),
    )))
}

/// Push only to an already configured destination using its stored credentials.
pub async fn push(
    state: &AppState,
    subject: &AuthSubject,
    destination: &str,
) -> Result<(), ApiError> {
    require_admin(state, subject).await?;
    let sink = match destination {
        "telegram" => Destination::Telegram,
        "s3" => Destination::S3,
        "webdav" => Destination::Webdav,
        _ => return Err(ApiError::bad_request("unknown backup sink")),
    };
    let result = deliver(state, destination).await;
    BackupResult::Push {
        sink,
        completed: result.is_ok(),
    }
    .record(&state.db, state.event_bus.as_ref())
    .await;
    result
}

async fn deliver(state: &AppState, destination: &str) -> Result<(), ApiError> {
    let (passphrase, sink) = store::resolve_push(state, destination).await?;
    let (bytes, manifest) = backup_service(state)?.export_bytes(&passphrase).await?;
    let file_name = download_filename(&manifest);
    match sink {
        store::ResolvedSink::Telegram(cfg) => {
            crate::backup::tg::push_bytes(&cfg, &file_name, &bytes).await?;
        }
        store::ResolvedSink::S3(cfg) => {
            crate::backup::s3::push_bytes(&cfg, &file_name, &bytes).await?;
        }
        store::ResolvedSink::Webdav(cfg) => {
            crate::backup::webdav::push_bytes(&cfg, &file_name, &bytes).await?;
        }
    }
    Ok(())
}

/// Backup router (full `/api/v1/backup/...` paths, like
/// `routes/nodes.rs`). Restore bodies carry a base64 bundle up
/// to `MAX_BUNDLE_BYTES`, far past axum's 2 MiB default.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/backup/config", get(get_config).put(put_config))
        .route("/api/v1/backup/export", post(export_backup))
        .route("/api/v1/backup/push", post(push_now))
        .merge(
            Router::new()
                .route("/api/v1/backup/restore/validate", post(validate_restore))
                .route("/api/v1/backup/restore/stage", post(stage_restore))
                .layer(DefaultBodyLimit::max(MAX_RESTORE_BODY)),
        )
}
