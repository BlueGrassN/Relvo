//! HTTP preview of route imports using `crate::importer::parse_import`.
//!
//! `POST /api/v1/import/preview {format, content, context}` —
//! available to any authenticated subject (`AuthSubjectExtractor`
//! returns 401 when logged out). Preview returns rows and a report.
//! Only `POST /api/v1/routes/batch` persists the selected routes.
//! Unsupported schemas return the stable `IMPORT_UNSUPPORTED_FORMAT`
//! reason code. The parser accepts at most `MAX_IMPORT_BYTES` of
//! content. The JSON body limit leaves room for the enclosing request.

mod conflicts;
pub mod dto;

use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::post;
use serde::Serialize;
use std::io::{self, Write};

use crate::dto::{ApiResponse, BatchMode, BatchRoutesRequest, RouteCreateRequest};
use crate::error::ApiError;
use crate::importer::{
    ImportContext, ImportFormat, ImportWarning, MAX_IMPORT_BYTES, parse_import, warning,
};
use crate::routes::auth::AuthSubjectExtractor;
use crate::state::AppState;

pub use dto::{ImportPreviewRequest, ImportPreviewResponse, PreviewRow};

/// JSON framing headroom over the 1 MiB content cap.
const MAX_PREVIEW_BODY: usize = MAX_IMPORT_BYTES + 1_048_576;

// POST /routes/batch uses Axum Json's default limit, independent of the
// source file limit. Count compact UTF-8 JSON without buffering a second copy.
const MAX_BATCH_BODY: usize = 2 * 1024 * 1024;

struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn batch_size_warning(items: &[RouteCreateRequest]) -> Option<ImportWarning> {
    let mut size = ByteCount(0);
    serde_json::to_writer(&mut size, items).ok()?;
    let exceeds_limit = |mode| {
        let empty = BatchRoutesRequest {
            mode,
            items: Vec::new(),
        };
        // Replace the empty items array (two bytes) with the measured array.
        let frame = serde_json::to_vec(&empty).ok()?.len() - 2;
        Some(frame + size.0 > MAX_BATCH_BODY)
    };
    if !exceeds_limit(BatchMode::BestEffort)? {
        return None;
    }
    Some(if exceeds_limit(BatchMode::Atomic)? {
        warning(
            "batch_too_large",
            "items",
            "The accepted items exceed the 2 MiB request limit in both batch modes. Reduce the batch size. Atomicity applies to one request only.",
        )
    } else {
        warning(
            "best_effort_batch_too_large",
            "items",
            "The best_effort request exceeds the 2 MiB limit. Reduce the batch size. Compact atomic JSON fits but requires all items to succeed.",
        )
    })
}

/// Response mirror of the frontend preview seam
/// (`web/src/features/import/api.ts` `ImportPreviewOutcome`):
/// rows joined from the report with accepted DTO fields.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ImportPreviewOutcome {
    pub format: String,
    pub rows: Vec<ImportPreviewResponse>,
    pub report: crate::importer::ImportReport,
    pub items: Vec<crate::dto::RouteCreateRequest>,
}

fn build_rows(outcome: &crate::importer::ImportOutcome) -> Vec<PreviewRow> {
    let mut accepted = outcome.items.iter();
    outcome
        .report
        .items
        .iter()
        .map(|item| {
            let dto = if item.ok { accepted.next() } else { None };
            dto.map_or_else(
                || PreviewRow {
                    index: item.index,
                    external_ref: item.external_ref.clone(),
                    remark: None,
                    protocol: None,
                    listen: None,
                    targets: Vec::new(),
                    ok: item.ok,
                    warnings: item.warnings.clone(),
                    error: item.error.clone(),
                },
                |dto| PreviewRow {
                    index: item.index,
                    external_ref: item
                        .external_ref
                        .clone()
                        .or_else(|| dto.external_ref.clone()),
                    remark: Some(dto.remark.clone()),
                    protocol: Some(protocol_id(dto.protocol)),
                    listen: Some(listen_label(dto)),
                    targets: dto
                        .targets
                        .iter()
                        .map(|t| {
                            if t.host.contains(':') {
                                format!("[{}]:{}", t.host, t.port)
                            } else {
                                format!("{}:{}", t.host, t.port)
                            }
                        })
                        .collect(),
                    ok: item.ok,
                    warnings: item.warnings.clone(),
                    error: item.error.clone(),
                },
            )
        })
        .collect()
}

fn protocol_id(protocol: crate::dto::Protocol) -> String {
    serde_json::to_value(protocol)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "tcp".to_owned())
}

fn listen_label(dto: &crate::dto::RouteCreateRequest) -> String {
    if dto.listen_port_end > dto.listen_port_start && dto.listen_port_start > 0 {
        format!("{}-{}", dto.listen_port_start, dto.listen_port_end)
    } else if dto.listen_port_start > 0 {
        dto.listen_port_start.to_string()
    } else {
        dto.matcher_value.clone()
    }
}

async fn preview_import(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Json(body): Json<ImportPreviewRequest>,
) -> Result<Json<ApiResponse<ImportPreviewOutcome>>, ApiError> {
    Ok(Json(ApiResponse::new(
        preview(&state, &subject, body).await?,
    )))
}

/// Parse and check the same bounded import for callers with an authenticated subject.
pub async fn preview(
    state: &AppState,
    subject: &crate::traits::AuthSubject,
    body: ImportPreviewRequest,
) -> Result<ImportPreviewOutcome, ApiError> {
    let format = ImportFormat::from_id(&body.format).ok_or_else(|| {
        let mut err = ApiError::bad_request("unknown import format");
        err.params.insert("format".to_owned(), body.format.clone());
        err
    })?;
    if body.content.len() > MAX_IMPORT_BYTES {
        return Err(ApiError::bad_request("import content exceeds size limit"));
    }
    let ctx: ImportContext = body.context.into();
    let mut outcome = parse_import(format, body.content.as_bytes(), &ctx)
        .map_err(crate::importer::ImportParseError::into_api_error)?;
    let mut rows = build_rows(&outcome);
    conflicts::check(state, subject, &ctx, &mut outcome, &mut rows).await?;
    // Conflict checks can remove accepted items. Keep the final preview and
    // source indices intact regardless of the caller's intended batch mode.
    if let Some(issue) = batch_size_warning(&outcome.items) {
        outcome.report.warnings.push(issue);
    }
    Ok(ImportPreviewOutcome {
        format: outcome.format.id().to_owned(),
        rows,
        report: outcome.report,
        items: outcome.items,
    })
}

/// Import preview router (full `/api/v1/import/...` path).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/import/preview", post(preview_import))
        .layer(DefaultBodyLimit::max(MAX_PREVIEW_BODY))
}
