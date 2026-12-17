//! Validation and preview of fixed-port direct routes. Source parsers
//! supply the record grammar and protocol selection.

pub(super) mod json;

use std::net::Ipv6Addr;

use super::{
    ImportContext, ImportFormat, ImportItemReport, ImportOutcome, ImportParseError, ImportWarning,
    ItemFailure, ItemResult, MAX_IMPORT_ITEMS, RouteSeed, UnsupportedFormatImport, build_route,
    check_size, err_item, external_ref, file_error, finish, normalize_target_host, ok_item,
    parse_port, require_utf8, sanitize_remark, split_host_port, warning,
};
use crate::dto::{Protocol, RouteCreateRequest};

pub(super) struct Row<'a> {
    pub name: &'a str,
    pub listen: &'a str,
    pub host: String,
    pub target_port: u32,
}

pub(super) fn invalid_row() -> ItemFailure {
    ItemFailure::new("invalid_row", "invalid direct route template", "row")
}

pub(super) fn multiple_targets() -> ItemFailure {
    ItemFailure::new(
        "multiple_targets",
        "exactly one target is required",
        "target",
    )
}

/// Rust integer parsing accepts a leading '+'. Both text syntaxes use
/// ordinary decimal digits only. Range checking stays in `parse_port`.
pub(super) fn decimal(value: &str, field: &str) -> ItemResult<()> {
    if !(1..=5).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ItemFailure::new(
            "invalid_port",
            "fixed decimal port required",
            field,
        ));
    }
    Ok(())
}

pub(super) fn endpoint<'a>(name: &'a str, listen: &'a str, remote: &str) -> ItemResult<Row<'a>> {
    if remote.trim() != remote {
        return Err(invalid_row());
    }
    if remote.contains(',') {
        return Err(multiple_targets());
    }
    // split_host_port handles bracketed IPv6 and bounds the port. Reject
    // signed ports and bracketed DNS names in every endpoint grammar.
    if let Some((_, port)) = remote.rsplit_once(':') {
        decimal(port, "target_port")?;
    }
    let (host, target_port) = split_host_port(remote)?;
    if remote.starts_with('[') && host.parse::<Ipv6Addr>().is_err() {
        return Err(ItemFailure::new(
            "invalid_target_host",
            "brackets require an IPv6 address",
            "target",
        ));
    }
    Ok(Row {
        name,
        listen,
        host,
        target_port,
    })
}

/// A listener is unique for the chosen placement and protocol within
/// a workspace. Keep references stable across renames and reordering.
pub(super) fn listener_ref(
    format: ImportFormat,
    ctx: &ImportContext,
    protocol: Protocol,
    port: u32,
    listen_ip: Option<&str>,
) -> String {
    let protocol = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::TcpUdp => "tcp_udp",
    };
    let group = ctx
        .ingress_group_id
        .map(|id| id.to_string())
        .unwrap_or_default();
    let node = ctx
        .pinned_ingress_node_id
        .map(|id| id.to_string())
        .unwrap_or_default();
    let mut key = format!("{protocol}:{port}:{group}:{node}");
    if let Some(ip) = listen_ip {
        key.push('@');
        key.push_str(ip);
    }
    external_ref(format, &key)
}

fn validate(
    row: &Row<'_>,
    ctx: &ImportContext,
    format: ImportFormat,
    index: usize,
    warnings: &mut Vec<ImportWarning>,
) -> ItemResult<RouteSeed> {
    if row.name.trim().is_empty()
        || row.host.trim() != row.host
        || unsafe_chars(row.name)
        || unsafe_chars(&row.host)
    {
        return Err(invalid_row());
    }
    decimal(row.listen, "listen_port")?;
    let listen_port = parse_port(row.listen)?;
    if row.target_port == 25 {
        return Err(ItemFailure::new(
            "invalid_port",
            "outbound port 25 is blocked",
            "target_port",
        ));
    }
    let target_host = normalize_target_host(&row.host, ctx)?;
    Ok(RouteSeed {
        remark: sanitize_remark(row.name, warnings),
        protocol: ctx.default_protocol,
        listen_ip_override: None,
        listen_port,
        target_host,
        target_port: row.target_port,
        external_ref: listener_ref(format, ctx, ctx.default_protocol, listen_port, None),
        source_index: index,
        tags: Vec::new(),
        expires_at: None,
        traffic_limit_bytes: None,
        bandwidth_up_bps: None,
        bandwidth_down_bps: None,
    })
}

fn unsafe_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{feff}'))
}

pub(super) fn document(bytes: &[u8], format: ImportFormat) -> Result<&str, ImportParseError> {
    check_size(bytes, format)?;
    let text = require_utf8(bytes, format)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        return Err(file_error(format, "parse_error", "import document is empty").into());
    }
    Ok(text)
}

pub(super) fn limit(format: ImportFormat, count: usize) -> Result<(), ImportParseError> {
    if count > MAX_IMPORT_ITEMS {
        return Err(file_error(
            format,
            "too_many_items",
            "import document has too many items",
        )
        .into());
    }
    Ok(())
}

pub(super) struct Rows<'a> {
    format: ImportFormat,
    ctx: &'a ImportContext,
    reports: Vec<ImportItemReport>,
    items: Vec<RouteCreateRequest>,
}

impl<'a> Rows<'a> {
    pub(super) fn new(format: ImportFormat, ctx: &'a ImportContext) -> Self {
        Self {
            format,
            ctx,
            reports: Vec::new(),
            items: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, row: ItemResult<Row<'_>>) -> Result<(), ImportParseError> {
        let index = self.reports.len();
        limit(self.format, index + 1)?;
        let mut warnings = Vec::new();
        match row.and_then(|row| validate(&row, self.ctx, self.format, index, &mut warnings)) {
            Ok(seed) => {
                self.reports
                    .push(ok_item(index, &seed.external_ref, warnings));
                self.items.push(build_route(self.ctx, self.format, seed));
            }
            Err(failure) => self
                .reports
                .push(err_item(index, None, Vec::new(), &failure)),
        }
        Ok(())
    }

    pub(super) fn finish(self, message: &'static str) -> ImportOutcome {
        let notice = warning("direct_template", "format", message);
        finish(self.format, self.items, self.reports, vec![notice])
    }
}

pub(super) fn parse(
    format: ImportFormat,
    text: &str,
    ctx: &ImportContext,
    request: &'static str,
    parse_row: fn(&str) -> ItemResult<Row<'_>>,
) -> Result<ImportOutcome, ImportParseError> {
    let trimmed = text.trim();
    // A bracketed IPv6 endpoint can start a Flux record and a name
    // can start with '['. Neither template ends with a closing bracket.
    if trimmed.starts_with('{') || (trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(UnsupportedFormatImport::new(format, request).into());
    }
    let mut rows = Rows::new(format, ctx);
    for line in text.lines() {
        rows.push(if unsafe_chars(line) {
            Err(invalid_row())
        } else {
            parse_row(line)
        })?;
    }
    Ok(rows.finish(
        "Direct routes use the selected protocol and placement. References are generated. Source IDs, bind addresses, tunnel mode, status, policies and limits are unavailable.",
    ))
}
