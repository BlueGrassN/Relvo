//! Generic CSV reader for the Relvo-owned canonical schema (see
//! `csv_json` for the field list). Blank rows are skipped. A ragged
//! row fails individually, while unknown or duplicate headers reject
//! the file. Required headers are `listen_port`, `target_host` and
//! `target_port`.

use super::csv_json::{ALLOWED_FIELDS, REQUIRED_FIELDS, RawItem, build_seed};
use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportWarning, ItemFailure, MAX_IMPORT_ITEMS,
    build_route, err_item, external_ref, file_error, finish, ok_item, require_utf8,
};
use crate::error::ApiError;
/// Closed-schema header checks: unknown/duplicate headers and missing
/// required headers are file-level errors (no header text is echoed).
fn validate_headers(headers: &[String]) -> Result<(), ApiError> {
    let format = ImportFormat::GenericCsv;
    let mut used = std::collections::HashSet::new();
    for header in headers {
        if !ALLOWED_FIELDS.contains(&header.as_str()) {
            return Err(file_error(
                format,
                "unsupported_field",
                "CSV header is not supported",
            ));
        }
        if !used.insert(header.clone()) {
            return Err(file_error(
                format,
                "duplicate_field",
                "CSV header is duplicated",
            ));
        }
    }
    for required in REQUIRED_FIELDS {
        if !headers.iter().any(|h| h == required) {
            let mut err = file_error(format, "missing_field", "required CSV header is missing");
            err.params
                .insert("field".to_string(), (*required).to_string());
            return Err(err);
        }
    }
    Ok(())
}

/// Parse the generic CSV shape; see module docs.
///
/// # Errors
/// File-level for bad headers/encoding/size; per-row failures report inline.
pub(crate) fn parse_csv(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ApiError> {
    let format = ImportFormat::GenericCsv;
    let text = require_utf8(bytes, format)?;
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let headers = reader
        .headers()
        .map_err(|_| file_error(format, "parse_error", "CSV header could not be parsed"))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect::<Vec<String>>();
    validate_headers(&headers)?;
    let col = |name: &str| headers.iter().position(|h| h == name);
    let mut items = Vec::new();
    let mut reports = Vec::new();
    let mut index = 0usize;
    for record in reader.records() {
        if index >= MAX_IMPORT_ITEMS && record.is_err() {
            return Err(file_error(
                format,
                "too_many_items",
                "import document has too many items",
            ));
        }
        let Ok(record) = record else {
            let failure = ItemFailure::new("csv_row_error", "CSV row is malformed", "row");
            reports.push(err_item(index, None, Vec::new(), &failure));
            index += 1;
            continue;
        };
        let get = |name: &str| {
            col(name)
                .and_then(|i| record.get(i))
                .unwrap_or_default()
                .to_string()
        };
        if headers.iter().all(|h| get(h).trim().is_empty()) {
            continue;
        }
        if index >= MAX_IMPORT_ITEMS {
            return Err(file_error(
                format,
                "too_many_items",
                "import document has too many items",
            ));
        }
        let name = get("name");
        let remark = get("remark");
        let tags = get("tags");
        let raw = RawItem {
            name: Some(if name.trim().is_empty() { remark } else { name }),
            listen_host: get("listen_host"),
            listen_port: get("listen_port"),
            target_host: get("target_host"),
            target_port: get("target_port"),
            protocol: Some(get("protocol")),
            expires_at: Some(get("expires_at")),
            traffic_limit_bytes: Some(get("traffic_limit_bytes")),
            bandwidth_up_bps: Some(get("bandwidth_up_bps")),
            bandwidth_down_bps: Some(get("bandwidth_down_bps")),
            tags: if tags.trim().is_empty() {
                Vec::new()
            } else {
                tags.split(';').map(|t| t.trim().to_string()).collect()
            },
        };
        let mut warnings: Vec<ImportWarning> = Vec::new();
        let ext_fallback = raw
            .name
            .as_ref()
            .filter(|n| !n.trim().is_empty())
            .map(|n| external_ref(format, n));
        match build_seed(&raw, ctx, index, format, &mut warnings) {
            Ok(built) => {
                let ext = built.external_ref.clone();
                items.push(build_route(ctx, format, built));
                reports.push(ok_item(index, &ext, warnings));
            }
            Err(failure) => reports.push(err_item(index, ext_fallback, warnings, &failure)),
        }
        index += 1;
    }
    Ok(finish(format, items, reports, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::Protocol;
    use crate::importer::tests::test_ctx;

    const CSV_OK: &str = include_str!("../../tests/fixtures/importers/generic.csv");
    const CSV_BAD: &str = include_str!("../../tests/fixtures/importers/generic-invalid.csv");

    #[test]
    fn parses_generic_csv() {
        let out = parse_csv(CSV_OK.as_bytes(), &test_ctx()).expect("csv");
        assert_eq!(out.report.accepted, 2);
        assert_eq!(out.items[0].remark, "csv-alpha");
        assert_eq!(out.items[0].bandwidth_up_bps, Some(5_000_000));
        assert_eq!(out.items[0].tags, ["edge", "web"]);
        assert_eq!(out.items[1].protocol, Protocol::TcpUdp);
        assert_eq!(out.items[1].traffic_limit_bytes, Some(2048));
    }

    #[test]
    fn invalid_csv_rows_rejected_and_unknown_header_file_error() {
        let out = parse_csv(CSV_BAD.as_bytes(), &test_ctx()).expect("csv");
        assert_eq!(out.report.accepted, 0);
        assert_eq!(out.report.rejected, 2);
        let reasons: Vec<&str> = out
            .report
            .items
            .iter()
            .filter_map(|i| i.error.as_ref())
            .map(|e| e.params.get("reason_code").map_or("", String::as_str))
            .collect();
        assert_eq!(reasons, ["csv_row_error", "unsupported_protocol"]);
        let bad_header = "name,listen_port,target_host,target_port,secret_col\nx,1,y,2,z\n";
        let err = parse_csv(bad_header.as_bytes(), &test_ctx()).expect_err("unknown header");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("unsupported_field")
        );
        assert!(!format!("{err:?}").contains("secret_col"));
    }
}
