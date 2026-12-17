//! Generic JSON/CSV importer (Relvo-owned canonical schema).
//!
//! JSON: an array of objects, a single object, or `{"items": [...]}`.
//! CSV: header row plus data rows (`csv` crate, non-flexible columns).
//!
//! Fields: `listen_port` (required), `target_host` (required),
//! `target_port` (required), `name`/`remark`, `listen_host`,
//! `protocol` (`tcp|udp|tcp_udp`), `expires_at` (RFC 3339), `traffic_limit_bytes`,
//! `bandwidth_up_bps`, `bandwidth_down_bps` (exact units in the column
//! names; absent protocol uses [`ImportContext::default_protocol`]),
//! `tags` (JSON array; CSV `;`-separated). Unknown JSON keys reject the
//! item and unknown CSV headers reject the file (strict, mirroring DTO
//! `deny_unknown_fields`). No DNS resolution happens at import.

use serde_json::Value;

use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportWarning, ItemFailure, MAX_IMPORT_ITEMS,
    RouteSeed, build_route, err_item, external_ref, file_error, finish, normalize_listen_host,
    normalize_target_host, ok_item, parse_port, parse_protocol, sanitize_remark,
};
use crate::error::ApiError;

/// Meant as the closed field set for both generic shapes.
pub(crate) const ALLOWED_FIELDS: &[&str] = &[
    "name",
    "remark",
    "listen_host",
    "listen_port",
    "target_host",
    "target_port",
    "protocol",
    "traffic_limit_bytes",
    "expires_at",
    "bandwidth_up_bps",
    "bandwidth_down_bps",
    "tags",
];

pub(crate) const REQUIRED_FIELDS: &[&str] = &["listen_port", "target_host", "target_port"];

/// Normalized raw item shared by the JSON and CSV readers.
pub(crate) struct RawItem {
    pub(crate) name: Option<String>,
    pub(crate) listen_host: String,
    pub(crate) listen_port: String,
    pub(crate) target_host: String,
    pub(crate) target_port: String,
    pub(crate) protocol: Option<String>,
    pub(crate) expires_at: Option<String>,
    pub(crate) traffic_limit_bytes: Option<String>,
    pub(crate) bandwidth_up_bps: Option<String>,
    pub(crate) bandwidth_down_bps: Option<String>,
    pub(crate) tags: Vec<String>,
}

/// `true` for generic JSON, or CSV whose header names the schema.
#[must_use]
pub fn detect(bytes: &[u8]) -> bool {
    crate::importer::detect_format(bytes)
        .is_some_and(|f| matches!(f, ImportFormat::GenericJson | ImportFormat::GenericCsv))
}

fn invalid(field: &'static str) -> ItemFailure {
    ItemFailure::new("invalid_field", "field value is invalid", field)
}

fn parse_non_negative(raw: &str, field: &'static str) -> super::ItemResult<Option<i64>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let value: i64 = raw.parse().map_err(|_| invalid(field))?;
    // The browser sends the preview DTO back as JSON. Larger integers
    // may round to a different credit or rate during that round trip.
    if !(0..=9_007_199_254_740_991).contains(&value) {
        return Err(invalid(field));
    }
    Ok(Some(value))
}

fn validate_tags(tags: &[String]) -> super::ItemResult<Vec<String>> {
    if tags.len() > 32 {
        return Err(invalid("tags"));
    }
    let mut out = Vec::new();
    for tag in tags {
        let tag = tag.trim();
        if tag.is_empty() || tag.chars().count() > 64 {
            return Err(invalid("tags"));
        }
        out.push(tag.to_string());
    }
    Ok(out)
}

pub(crate) fn build_seed(
    raw: &RawItem,
    ctx: &ImportContext,
    index: usize,
    format: ImportFormat,
    warnings: &mut Vec<ImportWarning>,
) -> super::ItemResult<RouteSeed> {
    for field in REQUIRED_FIELDS {
        let value = match *field {
            "listen_port" => raw.listen_port.as_str(),
            "target_host" => raw.target_host.as_str(),
            _ => raw.target_port.as_str(),
        };
        if value.trim().is_empty() {
            return Err(ItemFailure::new(
                "missing_field",
                "required field is missing",
                field,
            ));
        }
    }
    let listen_port = parse_port(&raw.listen_port)?;
    let target_port = parse_port(&raw.target_port).map_err(|mut e| {
        e.field = "target_port".to_string();
        e
    })?;
    let listen_ip = normalize_listen_host(&raw.listen_host)?;
    let target_host = normalize_target_host(&raw.target_host, ctx)?;
    let protocol = match raw
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => parse_protocol(p)?,
        None => ctx.default_protocol,
    };
    let name = sanitize_remark(raw.name.as_deref().unwrap_or_default(), warnings);
    let expires_at = raw
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|d| d.to_utc())
                .map_err(|_| invalid("expires_at"))
        })
        .transpose()?;
    if expires_at.is_some_and(|d| d <= chrono::Utc::now()) {
        return Err(invalid("expires_at"));
    }
    Ok(RouteSeed {
        expires_at,
        remark: name,
        protocol,
        external_ref: super::template::listener_ref(
            format,
            ctx,
            protocol,
            listen_port,
            listen_ip.as_deref(),
        ),
        listen_ip_override: listen_ip,
        listen_port,
        target_host,
        target_port,
        source_index: index,
        tags: validate_tags(&raw.tags)?,
        traffic_limit_bytes: parse_non_negative(
            raw.traffic_limit_bytes.as_deref().unwrap_or_default(),
            "traffic_limit_bytes",
        )?,
        bandwidth_up_bps: parse_non_negative(
            raw.bandwidth_up_bps.as_deref().unwrap_or_default(),
            "bandwidth_up_bps",
        )?,
        bandwidth_down_bps: parse_non_negative(
            raw.bandwidth_down_bps.as_deref().unwrap_or_default(),
            "bandwidth_down_bps",
        )?,
    })
}

/// Dispatch between the JSON and CSV readers by `format`.
///
/// # Errors
/// File-level [`ApiError`] for malformed JSON/CSV structure, unknown or
/// duplicate CSV headers, missing required CSV headers, or too many items.
pub fn parse(
    format: ImportFormat,
    bytes: &[u8],
    ctx: &ImportContext,
) -> Result<ImportOutcome, ApiError> {
    match format {
        ImportFormat::GenericJson => parse_json(bytes, ctx),
        ImportFormat::GenericCsv => super::generic_csv::parse_csv(bytes, ctx),
        other => Err(file_error(
            other,
            "unsupported_format",
            "csv_json handles generic formats only",
        )),
    }
}

fn parse_json(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ApiError> {
    let format = ImportFormat::GenericJson;
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| file_error(format, "parse_error", "import document could not be parsed"))?;
    let objects: Vec<Value> = match value {
        Value::Array(items) => items,
        Value::Object(map) => {
            // Sole-key array wrapper only; any other `items` shape is
            // an unknown field and rejects per-item in json_item.
            if map.len() == 1
                && let Some(Value::Array(items)) = map.get("items")
            {
                items.clone()
            } else {
                vec![Value::Object(map)]
            }
        }
        _ => {
            return Err(file_error(
                format,
                "parse_error",
                "import document must be an array or object",
            ));
        }
    };
    if objects.len() > MAX_IMPORT_ITEMS {
        return Err(file_error(
            format,
            "too_many_items",
            "import document has too many items",
        ));
    }
    let mut items = Vec::new();
    let mut reports = Vec::new();
    for (index, obj) in objects.into_iter().enumerate() {
        let mut warnings = Vec::new();
        match json_item(&obj, ctx, index, &mut warnings) {
            Ok(seed) => {
                let ext = seed.external_ref.clone();
                items.push(build_route(ctx, format, seed));
                reports.push(ok_item(index, &ext, warnings));
            }
            Err(failure) => {
                let ext = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|n| external_ref(format, n));
                reports.push(err_item(index, ext, warnings, &failure));
            }
        }
    }
    Ok(finish(format, items, reports, Vec::new()))
}

fn json_str(obj: &serde_json::Map<String, Value>, key: &str) -> super::ItemResult<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ItemFailure::new(
            "invalid_field_type",
            "field must be a string",
            key,
        )),
    }
}

fn json_num_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> super::ItemResult<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u.to_string()))
            } else if let Some(i) = n.as_i64() {
                Ok(Some(i.to_string()))
            } else {
                Err(ItemFailure::new(
                    "invalid_field_type",
                    "field must be an integer",
                    key,
                ))
            }
        }
        Some(_) => Err(ItemFailure::new(
            "invalid_field_type",
            "field must be a string or integer",
            key,
        )),
    }
}

fn json_item(
    value: &Value,
    ctx: &ImportContext,
    index: usize,
    warnings: &mut Vec<ImportWarning>,
) -> super::ItemResult<RouteSeed> {
    let Value::Object(map) = value else {
        return Err(ItemFailure::new(
            "invalid_item",
            "item must be an object",
            "item",
        ));
    };
    for key in map.keys() {
        if !ALLOWED_FIELDS.contains(&key.as_str()) {
            return Err(ItemFailure::new(
                "unsupported_field",
                "field is not supported",
                "field",
            ));
        }
    }
    let name = json_str(map, "name")?.filter(|s| !s.trim().is_empty());
    let remark = json_str(map, "remark")?;
    let tags = match map.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(vals)) => {
            let mut tags = Vec::new();
            for v in vals {
                let Some(s) = v.as_str() else {
                    return Err(invalid("tags"));
                };
                tags.push(s.to_string());
            }
            tags
        }
        Some(Value::String(s)) => s.split(';').map(str::to_string).collect(),
        Some(_) => return Err(invalid("tags")),
    };
    let raw = RawItem {
        name: name.or(remark),
        listen_host: json_str(map, "listen_host")?.unwrap_or_default(),
        listen_port: json_num_str(map, "listen_port")?.unwrap_or_default(),
        target_host: json_str(map, "target_host")?.unwrap_or_default(),
        target_port: json_num_str(map, "target_port")?.unwrap_or_default(),
        protocol: json_str(map, "protocol")?,
        expires_at: json_str(map, "expires_at")?,
        traffic_limit_bytes: json_num_str(map, "traffic_limit_bytes")?,
        bandwidth_up_bps: json_num_str(map, "bandwidth_up_bps")?,
        bandwidth_down_bps: json_num_str(map, "bandwidth_down_bps")?,
        tags,
    };
    build_seed(&raw, ctx, index, ImportFormat::GenericJson, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::Protocol;
    use crate::importer::tests::test_ctx;

    const JSON_OK: &str = include_str!("../../tests/fixtures/importers/generic.json");
    const JSON_BAD: &str = include_str!("../../tests/fixtures/importers/generic-invalid.json");

    #[test]
    fn expiry_keeps_the_instant_and_rejects_expired_or_ambiguous_rows() {
        let doc = r#"{"listen_port":18090,"target_host":"example.com","target_port":443,"expires_at":"2099-01-02T08:00:00+08:00"}"#;
        let out = parse_json(doc.as_bytes(), &test_ctx()).unwrap();
        let expiry = out.items[0].expires_at.unwrap();
        assert_eq!(expiry.to_rfc3339(), "2099-01-02T00:00:00+00:00");
        let csv = "listen_port,target_host,target_port,expires_at\n18090,example.com,443,2099-01-02T00:00:00Z\n18091,example.com,443,2020-01-01T00:00:00Z\n18092,example.com,443,2099-02-01";
        let out = parse(ImportFormat::GenericCsv, csv.as_bytes(), &test_ctx()).unwrap();
        assert_eq!(out.report.rejected, 2);
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.items[0].expires_at, Some(expiry));
    }

    #[test]
    fn different_listeners_and_placements_survive_remark_collisions() {
        let file = r#"[{"name":"北京","listen_port":18080,"target_host":"example.org","target_port":443},
                       {"name":"上海","listen_port":18081,"target_host":"example.org","target_port":443}]"#;
        let mut ctx = test_ctx();
        let first = parse_json(file.as_bytes(), &ctx).unwrap();
        assert_eq!(first.report.accepted, 2);
        let id = &first.items[0].external_ref;
        assert_ne!(id, &first.items[1].external_ref);
        let renamed = parse_json(file.replace("北京", "new").as_bytes(), &ctx).unwrap();
        assert_eq!(id, &renamed.items[0].external_ref);
        ctx.ingress_group_id = Some(uuid::Uuid::new_v4());
        let moved = parse_json(file.as_bytes(), &ctx).unwrap();
        assert_ne!(id, &moved.items[0].external_ref);
    }

    #[test]
    fn avoid_lossy_numbers_in_browser_import_receipts() {
        let csv = "listen_port,target_host,target_port,traffic_limit_bytes,bandwidth_down_bps\n18080,example.org,80,9007199254740991,8000000\n18081,example.org,80,9007199254740993,8000000\n18082,example.org,80,1000,9007199254740993";
        let out = parse(ImportFormat::GenericCsv, csv.as_bytes(), &test_ctx()).unwrap();
        assert_eq!(out.report.rejected, 2);
        assert_eq!(
            out.items[0].traffic_limit_bytes,
            Some(9_007_199_254_740_991)
        );
    }

    #[test]
    fn parses_generic_json() {
        let out = parse(ImportFormat::GenericJson, JSON_OK.as_bytes(), &test_ctx()).expect("json");
        assert_eq!(out.report.accepted, 2);
        assert_eq!(out.items[0].remark, "alpha");
        assert_eq!(out.items[0].listen_port_start, 18080);
        assert_eq!(out.items[0].tags, ["edge", "web"]);
        assert_eq!(out.items[0].bandwidth_down_bps, Some(1_000_000));
        assert_eq!(out.items[1].protocol, Protocol::Udp);
        assert_eq!(out.items[1].traffic_limit_bytes, Some(1_073_741_824));
        assert!(detect(JSON_OK.as_bytes()));
    }

    #[test]
    fn invalid_json_items_rejected_per_item() {
        let out = parse(ImportFormat::GenericJson, JSON_BAD.as_bytes(), &test_ctx()).expect("json");
        assert_eq!(out.report.accepted, 0);
        let reasons: Vec<&str> = out
            .report
            .items
            .iter()
            .filter_map(|i| i.error.as_ref())
            .map(|e| e.params.get("reason_code").map_or("", String::as_str))
            .collect();
        assert_eq!(
            reasons,
            ["invalid_port", "unsupported_field", "missing_field"]
        );
        // The unknown key's value/name must not leak into messages.
        let rendered = serde_json::to_string(&out.report).expect("json");
        assert!(!rendered.contains("mystery_field"));
    }

    #[test]
    fn bom_json_parses_and_detects() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(JSON_OK.as_bytes());
        let out = parse(ImportFormat::GenericJson, &bytes, &test_ctx()).expect("bom json");
        assert_eq!(out.report.accepted, 2);
        assert_eq!(
            crate::importer::detect_format(&bytes),
            Some(ImportFormat::GenericJson)
        );
        assert!(detect(&bytes));
    }

    #[test]
    fn items_wrapper_only_sole_key_array_unwraps() {
        let wrapped = r#"{"items":[{"name":"w","listen_port":18090,"target_host":"example.com","target_port":443}]}"#;
        let out =
            parse(ImportFormat::GenericJson, wrapped.as_bytes(), &test_ctx()).expect("wrapped");
        assert_eq!(out.report.accepted, 1);
        for doc in [
            r#"{"listen_port":18091,"target_host":"example.com","target_port":443,"items":123}"#,
            r#"{"listen_port":18092,"target_host":"example.com","target_port":443,"items":[]}"#,
            r#"{"items":123}"#,
        ] {
            let out =
                parse(ImportFormat::GenericJson, doc.as_bytes(), &test_ctx()).expect("parsed");
            assert_eq!(out.report.accepted, 0, "{doc}");
            let err = out.report.items[0].error.as_ref().expect("error");
            assert_eq!(
                err.params.get("reason_code").map(String::as_str),
                Some("unsupported_field")
            );
        }
    }

    #[test]
    fn blank_name_falls_back_to_remark() {
        let doc = r#"[{"name":"  ","remark":"fallback","listen_port":18093,"target_host":"example.com","target_port":443}]"#;
        let out = parse(ImportFormat::GenericJson, doc.as_bytes(), &test_ctx()).expect("json");
        assert_eq!(out.report.accepted, 1);
        assert_eq!(out.items[0].remark, "fallback");
    }
}
