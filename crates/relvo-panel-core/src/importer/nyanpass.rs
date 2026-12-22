//! [Nyanpass batch rules](https://nyanpass.pages.dev/reference/forward_rule/)
//! documents a legacy, import-only, single-target template with the form
//! `name#listen_port#target_host#target_port`. Empty listen ports request
//! automatic assignment and cannot become fixed Relvo routes.
//! Relvo also accepts those same four named values in a JSON array.
//! The newer three-field schema follows the public FLVX compatibility
//! fixtures linked from docs/import-examples.md.

use serde::Deserialize;

use super::template::{self, Row, Rows, invalid_row, json};
use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportParseError, ItemResult,
    UnsupportedFormatImport, parse_port,
};

/// Extended JSON fields require separate evidence.
pub const CONTRACT_CHANGE_REQUEST: &str =
    "Only the documented four-field legacy rules and three-field destination rules are supported";

/// This JSON subset requires explicit selection.
#[must_use]
pub const fn detect_new(_bytes: &[u8]) -> bool {
    false
}

/// The legacy text has no signature. Require explicit template selection.
#[must_use]
pub const fn detect_legacy(_bytes: &[u8]) -> bool {
    false
}

/// Neither variant is automatically selected.
#[must_use]
pub const fn detect(bytes: &[u8]) -> bool {
    detect_new(bytes) || detect_legacy(bytes)
}

/// Parse explicitly selected legacy text, JSON arrays or JSON Lines.
///
/// # Errors
/// Fails for unrecognized schemas, invalid text or document limits.
pub fn parse(
    format: ImportFormat,
    bytes: &[u8],
    ctx: &ImportContext,
) -> Result<ImportOutcome, ImportParseError> {
    let text = template::document(bytes, format)?;
    match format {
        ImportFormat::NyanpassLegacy
            if text.trim_start().starts_with('[') && text.trim_end().ends_with(']') =>
        {
            let mut rows = Rows::new(format, ctx);
            for json::Object(rule) in array::<LegacyRule>(text, format)? {
                let listen = rule.listen_port.to_string();
                rows.push(legacy_row(
                    &rule.name,
                    &listen,
                    &rule.target_host,
                    &rule.target_port.to_string(),
                ))?;
            }
            Ok(rows.finish(DIRECT_NOTICE))
        }
        ImportFormat::NyanpassLegacy => {
            template::parse(format, text, ctx, CONTRACT_CHANGE_REQUEST, parse_row)
        }
        ImportFormat::Nyanpass => parse_rules(text, ctx),
        _ => Err(UnsupportedFormatImport::new(format, CONTRACT_CHANGE_REQUEST).into()),
    }
}

const DIRECT_NOTICE: &str = "Direct routes use the selected protocol and placement. References are generated. The template has no source IDs, bind addresses, tunnel mode, status, policies or limits.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRule {
    name: String,
    listen_port: i64,
    target_host: String,
    target_port: i64,
}

fn array<'a, T: Deserialize<'a>>(
    text: &'a str,
    format: ImportFormat,
) -> Result<Vec<json::Object<T>>, ImportParseError> {
    let values = serde_json::from_str::<Vec<json::Object<T>>>(text)
        .map_err(|_| UnsupportedFormatImport::new(format, CONTRACT_CHANGE_REQUEST))?;
    if values.is_empty() {
        return Err(UnsupportedFormatImport::new(format, CONTRACT_CHANGE_REQUEST).into());
    }
    template::limit(format, values.len())?;
    Ok(values)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    listen_port: i64,
    dest: Vec<String>,
}

fn parse_rules(text: &str, ctx: &ImportContext) -> Result<ImportOutcome, ImportParseError> {
    let format = ImportFormat::Nyanpass;
    let mut rows = Rows::new(format, ctx);
    let mut push = |rule: Rule| {
        let listen = rule.listen_port.to_string();
        rows.push(match rule.dest.as_slice() {
            [remote] => template::endpoint(&rule.name, &listen, remote),
            _ => Err(template::multiple_targets()),
        })
    };
    if text.trim_start().starts_with('[') {
        for json::Object(rule) in array::<Rule>(text, format)? {
            push(rule)?;
        }
    } else {
        for (index, line) in text.lines().enumerate() {
            template::limit(format, index + 1)?;
            push(json::decode(line, format, CONTRACT_CHANGE_REQUEST)?)?;
        }
    }
    Ok(rows.finish(DIRECT_NOTICE))
}

fn parse_row(line: &str) -> ItemResult<Row<'_>> {
    let mut parts = line.split('#');
    let (Some(name), Some(listen), Some(host), Some(port), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(invalid_row());
    };
    legacy_row(name, listen, host, port)
}

fn legacy_row<'a>(name: &'a str, listen: &'a str, host: &str, port: &str) -> ItemResult<Row<'a>> {
    if host.contains(',') {
        return Err(template::multiple_targets());
    }
    template::decimal(port, "target_port")?;
    let target_port = parse_port(port)?;
    Ok(Row {
        name,
        listen,
        host: host.to_owned(),
        target_port,
    })
}
