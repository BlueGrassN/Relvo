//! Route import parsers for third-party export formats.
//!
//! See [`FORMAT_REGISTRY`] for realm TOML, gost v3 YAML, generic JSON/CSV,
//! and explicitly selected direct templates for Flux/FLVX, Aurora and
//! Nyanpass. Only the subsets documented in docs/import-examples.md are
//! supported. Other export schemas return [`UnsupportedFormatImport`].
//!
//! The importer performs no DB writes and no route-service calls: it
//! parses untrusted bytes into `RouteCreateRequest` DTOs plus an
//! [`ImportReport`] (preview data). Callers feed accepted DTOs into
//! `BatchRoutesRequest`. Conflict detection against existing routes
//! uses the authenticated HTTP preview handler; only intra-file duplicates and
//! grammar/port/SSRF-literal prevalidation run here.
//!
//! Lossy-field policy: security-relevant drops (gost listener auth/TLS,
//! dialer, admission/bypass) reject the item; cosmetic drops (unknown
//! fields, unused top-level sections, single-target `selector`) warn.
//! Error messages never echo source values or raw parser text.

pub mod aurora;
pub mod build;
pub mod common;
pub mod csv_json;
pub mod flux;
pub mod generic_csv;
pub mod gost_v3;
pub mod nyanpass;
pub mod realm;
mod template;

pub(crate) use build::{RouteSeed, build_route, finish};
pub(crate) use common::{
    ItemFailure, ItemResult, count_alias_tokens, err_item, external_ref, file_error,
    normalize_listen_host, normalize_target_host, ok_item, parse_port, parse_protocol,
    require_utf8, sanitize_remark, split_host_port, value_present, warn_unsupported, warning,
};

use std::collections::HashMap;
use std::fmt;
use std::io::Read;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dto::{Protocol, RouteCreateRequest};
use crate::error::{ApiError, ApiErrorBody, ErrorCode};

/// Hard cap on one imported document, enforced at every boundary fn.
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;
/// Hard cap on items parsed from one document.
pub const MAX_IMPORT_ITEMS: usize = 2048;
/// Stable machine-readable code carried by [`UnsupportedFormatImport`].
pub const UNSUPPORTED_FORMAT_CODE: &str = "IMPORT_UNSUPPORTED_FORMAT";

/// Format selector. Support is restricted to the documented subsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    Flux,
    Aurora,
    Nyanpass,
    NyanpassLegacy,
    GostV3,
    Realm,
    GenericJson,
    GenericCsv,
}

impl ImportFormat {
    /// Stable registry id (`flux`, `gost_v3`, ...).
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Flux => "flux",
            Self::Aurora => "aurora",
            Self::Nyanpass => "nyanpass",
            Self::NyanpassLegacy => "nyanpass_legacy",
            Self::GostV3 => "gost_v3",
            Self::Realm => "realm",
            Self::GenericJson => "generic_json",
            Self::GenericCsv => "generic_csv",
        }
    }

    /// Whether a parser ships for the documented subset of this format.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(
            self,
            Self::Flux
                | Self::Aurora
                | Self::Nyanpass
                | Self::NyanpassLegacy
                | Self::GostV3
                | Self::Realm
                | Self::GenericJson
                | Self::GenericCsv
        )
    }

    /// Resolve a registry id to its format, if known.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        FORMAT_REGISTRY
            .iter()
            .find(|info| info.id == id)
            .map(|info| info.format)
    }
}

/// One machine-readable row of [`FORMAT_REGISTRY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatInfo {
    pub format: ImportFormat,
    pub id: &'static str,
    pub supported: bool,
}

/// Supported/unsupported matrix per format (single source of truth).
pub const FORMAT_REGISTRY: &[FormatInfo] = &[
    FormatInfo {
        format: ImportFormat::Flux,
        id: "flux",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::Aurora,
        id: "aurora",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::Nyanpass,
        id: "nyanpass",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::NyanpassLegacy,
        id: "nyanpass_legacy",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::GostV3,
        id: "gost_v3",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::Realm,
        id: "realm",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::GenericJson,
        id: "generic_json",
        supported: true,
    },
    FormatInfo {
        format: ImportFormat::GenericCsv,
        id: "generic_csv",
        supported: true,
    },
];

/// Caller-chosen placement for every imported route. `allow_private_lan`
/// is a ceiling: a file can never raise it, and public targets never
/// inherit it (see `target_allow_private`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportContext {
    pub workspace_id: Uuid,
    pub ingress_group_id: Option<Uuid>,
    pub pinned_ingress_node_id: Option<Uuid>,
    pub default_protocol: Protocol,
    pub allow_private_lan: bool,
}

/// Error for unsupported formats. The stable `code` and
/// `contract_change_request` strings support localized error messages
/// and requests for sample exports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsupportedFormatImport {
    pub format: ImportFormat,
    pub code: &'static str,
    pub contract_change_request: &'static str,
}

impl UnsupportedFormatImport {
    #[must_use]
    pub const fn new(format: ImportFormat, request: &'static str) -> Self {
        Self {
            format,
            code: UNSUPPORTED_FORMAT_CODE,
            contract_change_request: request,
        }
    }
}

impl fmt::Display for UnsupportedFormatImport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: format {} is not supported yet",
            self.code,
            self.format.id()
        )
    }
}

impl std::error::Error for UnsupportedFormatImport {}

/// Top-level import failure: unsupported format, oversize input, or a
/// document that cannot be parsed at all. Per-item failures never reach
/// here; they are reported inside [`ImportReport`].
#[derive(Debug)]
pub enum ImportParseError {
    Unsupported(UnsupportedFormatImport),
    Api(ApiError),
}

impl ImportParseError {
    /// Convert into the frozen error envelope carrier.
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        match self {
            Self::Api(err) => err,
            Self::Unsupported(err) => {
                let mut params = HashMap::new();
                params.insert("reason_code".to_string(), err.code.to_string());
                params.insert("format".to_string(), err.format.id().to_string());
                params.insert(
                    "contract_change_request".to_string(),
                    err.contract_change_request.to_string(),
                );
                let mut err =
                    ApiError::new(ErrorCode::BadRequest, "import format is not supported");
                err.params = params;
                err
            }
        }
    }
}

impl fmt::Display for ImportParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(err) => err.fmt(f),
            Self::Api(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ImportParseError {}

impl From<ApiError> for ImportParseError {
    fn from(err: ApiError) -> Self {
        Self::Api(err)
    }
}

impl From<UnsupportedFormatImport> for ImportParseError {
    fn from(err: UnsupportedFormatImport) -> Self {
        Self::Unsupported(err)
    }
}

/// One non-fatal finding. `code`/`field` are stable names only; messages
/// are fixed strings and never contain source values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportWarning {
    pub code: String,
    pub field: String,
    pub message: String,
}

/// Per-item preview row. Accepted rows correlate by order with
/// [`ImportOutcome::items`]; rejected rows exist only here.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportItemReport {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ImportWarning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiErrorBody>,
}

/// Preview/persistence report for one parsed document.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportReport {
    pub format: ImportFormat,
    pub total: usize,
    pub accepted: usize,
    pub rejected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ImportWarning>,
    pub items: Vec<ImportItemReport>,
}

/// Parsed document: accepted DTOs (in source order) plus the report.
#[derive(Debug, Clone, Serialize)]
pub struct ImportOutcome {
    pub format: ImportFormat,
    pub items: Vec<RouteCreateRequest>,
    pub report: ImportReport,
}

impl ImportOutcome {
    /// Wrap accepted DTOs for `BatchRoutesRequest` (caller's persistence).
    #[must_use]
    pub fn into_batch_request(self) -> crate::dto::BatchRoutesRequest {
        crate::dto::BatchRoutesRequest {
            mode: crate::dto::BatchMode::BestEffort,
            items: self.items,
        }
    }
}

/// Parse `bytes` (capped at [`MAX_IMPORT_BYTES`]) for `format`.
///
/// # Errors
/// Returns [`ImportParseError::Unsupported`] for unsupported export schemas,
/// and [`ImportParseError::Api`] for oversize input or unparseable docs.
pub fn parse_import(
    format: ImportFormat,
    bytes: &[u8],
    ctx: &ImportContext,
) -> Result<ImportOutcome, ImportParseError> {
    check_size(bytes, format)?;
    match format {
        ImportFormat::Realm => realm::parse(bytes, ctx).map_err(ImportParseError::from),
        ImportFormat::GostV3 => gost_v3::parse(bytes, ctx).map_err(ImportParseError::from),
        ImportFormat::GenericJson | ImportFormat::GenericCsv => {
            csv_json::parse(format, bytes, ctx).map_err(ImportParseError::from)
        }
        ImportFormat::Flux => flux::parse(bytes, ctx),
        ImportFormat::Aurora => aurora::parse(bytes, ctx),
        ImportFormat::Nyanpass | ImportFormat::NyanpassLegacy => {
            nyanpass::parse(format, bytes, ctx)
        }
    }
}

/// Bounded-read boundary: reads at most `MAX_IMPORT_BYTES + 1` bytes via
/// `.take(MAX + 1)` and rejects anything larger, mirroring the CLI
/// config-read precedent. Prefer this over `parse_import` for streams.
///
/// # Errors
/// Same failures as [`parse_import`], plus oversize/IO read failures.
pub fn parse_import_reader<R: Read>(
    format: ImportFormat,
    mut reader: R,
    ctx: &ImportContext,
) -> Result<ImportOutcome, ImportParseError> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take((MAX_IMPORT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| file_error(format, "io_error", "import input could not be read"))?;
    parse_import(format, &buf, ctx)
}

/// Best-effort sniff. Templates have no signature and must be selected
/// explicitly by [`ImportFormat`].
#[must_use]
pub fn detect_format(bytes: &[u8]) -> Option<ImportFormat> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text).trim();
    if trimmed.contains("[[endpoints]]") {
        Some(ImportFormat::Realm)
    } else if trimmed.contains("services:") && trimmed.contains("forwarder") {
        Some(ImportFormat::GostV3)
    } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
        Some(ImportFormat::GenericJson)
    } else {
        let first = trimmed.lines().next()?;
        let lower = first.to_ascii_lowercase();
        if lower.contains("listen_port") && lower.contains("target_host") {
            Some(ImportFormat::GenericCsv)
        } else {
            None
        }
    }
}

fn check_size(bytes: &[u8], format: ImportFormat) -> Result<(), ImportParseError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        Err(file_error(
            format,
            "import_too_large",
            "import document exceeds size limit",
        )
        .into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn test_ctx() -> ImportContext {
        ImportContext {
            workspace_id: Uuid::nil(),
            ingress_group_id: None,
            pinned_ingress_node_id: None,
            default_protocol: Protocol::Tcp,
            allow_private_lan: false,
        }
    }

    #[test]
    fn registry_marks_supported_formats() {
        assert!(ImportFormat::Realm.is_supported());
        assert!(ImportFormat::GostV3.is_supported());
        assert!(ImportFormat::GenericJson.is_supported());
        assert!(ImportFormat::GenericCsv.is_supported());
        assert!(ImportFormat::Flux.is_supported());
        assert!(ImportFormat::Aurora.is_supported());
        assert!(ImportFormat::Nyanpass.is_supported());
        assert!(ImportFormat::NyanpassLegacy.is_supported());
        for info in FORMAT_REGISTRY {
            assert_eq!(info.id, info.format.id());
            assert_eq!(info.supported, info.format.is_supported());
            assert_eq!(ImportFormat::from_id(info.id), Some(info.format));
        }
        assert_eq!(ImportFormat::from_id("nope"), None);
    }

    #[test]
    fn oversize_input_rejected_at_boundary() {
        let big = vec![b'x'; MAX_IMPORT_BYTES + 1];
        let err = parse_import(ImportFormat::GenericJson, &big, &test_ctx())
            .expect_err("oversize must fail");
        let msg = err.into_api_error().message;
        assert!(msg.contains("size"), "{msg}");
    }

    #[test]
    fn detect_supported_formats_only() {
        assert_eq!(detect_format(b"[[endpoints]]\n"), Some(ImportFormat::Realm));
        assert_eq!(detect_format(b"{\"a\":1}"), Some(ImportFormat::GenericJson));
        assert_eq!(
            detect_format(b"listen_port,target_host\n1,x\n"),
            Some(ImportFormat::GenericCsv)
        );
        assert_eq!(detect_format(b"{}"), Some(ImportFormat::GenericJson));
        assert_eq!(detect_format(&[0xff, 0xfe]), None);
    }

    #[test]
    fn guarded_reader_enforces_cap() {
        let data: &[u8] = b"[]";
        let out = parse_import_reader(ImportFormat::GenericJson, data, &test_ctx()).expect("ok");
        assert_eq!(out.report.total, 0);
    }

    #[test]
    fn split_host_port_brackets_and_errors() {
        assert_eq!(
            split_host_port("[::1]:8443").expect("v6"),
            ("::1".to_string(), 8443)
        );
        assert_eq!(
            split_host_port(":8080").expect("empty"),
            (String::new(), 8080)
        );
        assert!(split_host_port("::1:443").is_err());
        assert!(split_host_port("example.com").is_err());
        assert!(parse_port("0").is_err());
        assert!(parse_port("65536").is_err());
        assert!(parse_port("80").is_ok());
    }

    #[test]
    fn ssrf_literal_blocked_hostname_allowed() {
        let ctx = test_ctx();
        assert!(normalize_target_host("127.0.0.1", &ctx).is_err());
        assert!(normalize_target_host("169.254.169.254", &ctx).is_err());
        assert!(normalize_target_host("[::ffff:127.0.0.1]", &ctx).is_err());
        assert_eq!(
            normalize_target_host("Example.COM.", &ctx).expect("host"),
            "example.com"
        );
        let lan_ctx = ImportContext {
            allow_private_lan: true,
            ..ctx
        };
        assert!(normalize_target_host("192.168.1.5", &lan_ctx).is_ok());
        assert!(normalize_target_host("169.254.169.254", &lan_ctx).is_err());
    }

    #[test]
    fn cgnat_targets_get_allow_private_flag() {
        let lan_ctx = ImportContext {
            allow_private_lan: true,
            ..test_ctx()
        };
        for (host, port) in [("100.64.0.5", 18100), ("198.18.0.5", 18101)] {
            let doc =
                format!(r#"[{{"listen_port":{port},"target_host":"{host}","target_port":443}}]"#);
            let out = parse_import(ImportFormat::GenericJson, doc.as_bytes(), &lan_ctx)
                .expect("cgnat accepted under ceiling");
            assert_eq!(out.report.accepted, 1, "{host}");
            assert!(out.items[0].targets[0].allow_private_lan, "{host}");
            let denied = parse_import(ImportFormat::GenericJson, doc.as_bytes(), &test_ctx())
                .expect("parsed");
            assert_eq!(denied.report.accepted, 0, "{host} blocked by default");
        }
    }
}
