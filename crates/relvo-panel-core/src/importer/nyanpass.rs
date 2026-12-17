//! [Nyanpass batch rules](https://nyanpass.pages.dev/reference/forward_rule/)
//! documents a legacy, import-only, single-target template with the form
//! `name#listen_port#target_host#target_port`. Empty listen ports request
//! automatic assignment and cannot become fixed Relvo routes.
//! The three-field JSON Lines subset is pinned to the public FLVX
//! compatibility fixtures linked from docs/import-examples.md.

use serde::Deserialize;

use super::template::{self, Row, Rows, invalid_row, json};
use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportParseError, ItemResult,
    UnsupportedFormatImport, parse_port,
};

/// Extended JSON fields require separate evidence.
pub const CONTRACT_CHANGE_REQUEST: &str = "CCR-M3-W1-05-NYANPASS: only legacy text and the three-field dest, listen_port, name JSON Lines template are supported";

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

/// Parse explicitly selected legacy text or JSON Lines.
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
        ImportFormat::NyanpassLegacy => {
            template::parse(format, text, ctx, CONTRACT_CHANGE_REQUEST, parse_row)
        }
        ImportFormat::Nyanpass => parse_lines(text, ctx),
        _ => Err(UnsupportedFormatImport::new(format, CONTRACT_CHANGE_REQUEST).into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    listen_port: i64,
    dest: Vec<String>,
}

fn parse_lines(text: &str, ctx: &ImportContext) -> Result<ImportOutcome, ImportParseError> {
    let format = ImportFormat::Nyanpass;
    let mut rows = Rows::new(format, ctx);
    for (index, line) in text.lines().enumerate() {
        template::limit(format, index + 1)?;
        let rule: Rule = json::decode(line, format, CONTRACT_CHANGE_REQUEST)?;
        let listen = rule.listen_port.to_string();
        rows.push(match rule.dest.as_slice() {
            [remote] => template::endpoint(&rule.name, &listen, remote),
            _ => Err(template::multiple_targets()),
        })?;
    }
    Ok(rows.finish(
        "Direct routes use the selected protocol and placement. References are generated. The three-field JSON template has no source IDs, bind addresses, tunnel mode, status, policies or limits.",
    ))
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
