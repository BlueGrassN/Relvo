//! Import preview wire DTOs.
//!
//! Request mirrors the frontend seam
//! (`web/src/features/import/api.ts`): registry `format` id,
//! raw document `content` (the client reads the file; no
//! multipart), and the placement `context`. Response rows join
//! each `ImportItemReport` with its accepted DTO's display
//! fields so the preview table never needs source secrets.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dto::Protocol;
use crate::error::ApiErrorBody;
use crate::importer::{ImportContext, ImportWarning};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportContextRequest {
    pub workspace_id: Uuid,
    #[serde(default)]
    pub ingress_group_id: Option<Uuid>,
    #[serde(default)]
    pub pinned_ingress_node_id: Option<Uuid>,
    #[serde(default)]
    pub default_protocol: Protocol,
    #[serde(default)]
    pub allow_private_lan: bool,
}

impl From<ImportContextRequest> for ImportContext {
    fn from(req: ImportContextRequest) -> Self {
        Self {
            workspace_id: req.workspace_id,
            ingress_group_id: req.ingress_group_id,
            pinned_ingress_node_id: req.pinned_ingress_node_id,
            default_protocol: req.default_protocol,
            allow_private_lan: req.allow_private_lan,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportPreviewRequest {
    /// Explicit selector from [`crate::importer::FORMAT_REGISTRY`].
    pub format: String,
    /// Raw import document text (server cap `MAX_IMPORT_BYTES`).
    pub content: String,
    pub context: ImportContextRequest,
}

/// One joined preview row (frontend `PreviewRow` mirror).
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ImportPreviewResponse {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub targets: Vec<String>,
    pub ok: bool,
    pub warnings: Vec<ImportWarning>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

/// Alias kept for the handler's row builder.
pub type PreviewRow = ImportPreviewResponse;
