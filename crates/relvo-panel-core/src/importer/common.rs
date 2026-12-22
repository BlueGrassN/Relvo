//! Shared import prevalidation helpers: host/port grammar mirroring
//! route validation and SSRF-literal checks via relvo-core. DTO
//! construction lives in `build.rs`. The parent module re-exports both
//! sets of helpers for use within this crate.

use std::collections::HashMap;
use std::net::IpAddr;

use super::{ImportContext, ImportFormat, ImportItemReport, ImportWarning};
use crate::dto::Protocol;
use crate::error::{ApiError, ApiErrorBody, ErrorCode};
/// File-level error with a stable reason code and no source text.
pub(crate) fn file_error(format: ImportFormat, reason: &str, message: &str) -> ApiError {
    let mut params = HashMap::new();
    params.insert("format".to_string(), format.id().to_string());
    params.insert("reason_code".to_string(), reason.to_string());
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message);
    err.params = params;
    err
}

/// UTF-8 gate for text formats; the error carries no input bytes.
pub(crate) fn require_utf8(bytes: &[u8], format: ImportFormat) -> Result<&str, ApiError> {
    std::str::from_utf8(bytes).map_err(|_| {
        file_error(
            format,
            "invalid_encoding",
            "import document is not valid UTF-8",
        )
    })
}

/// Per-item prevalidation failure, converted to a report row by parsers.
#[derive(Debug)]
pub(crate) struct ItemFailure {
    pub reason: &'static str,
    pub message: &'static str,
    pub code: ErrorCode,
    pub field: String,
}

impl ItemFailure {
    pub(crate) fn new(reason: &'static str, message: &'static str, field: &str) -> Self {
        Self {
            reason,
            message,
            code: ErrorCode::ValidationFailed,
            field: field.to_string(),
        }
    }

    pub(crate) fn ssrf(message: &'static str) -> Self {
        Self {
            reason: "ssrf_blocked",
            message,
            code: ErrorCode::SsrfBlocked,
            field: "target".to_string(),
        }
    }
}

pub(crate) type ItemResult<T> = Result<T, ItemFailure>;

pub(crate) fn warning(code: &str, field: &str, message: &str) -> ImportWarning {
    ImportWarning {
        code: code.to_string(),
        field: field.to_string(),
        message: message.to_string(),
    }
}

/// Unsupported-field warning: the field is dropped, never echoed by
/// value. Untrusted key names are echoed only when they look like
/// short schema identifiers; anything else collapses to `"field"`.
pub(crate) fn warn_unsupported(field: &str) -> ImportWarning {
    let shown = if field.len() <= 64
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        field
    } else {
        "field"
    };
    warning(
        "unsupported_field",
        shown,
        "field is not imported and was dropped",
    )
}

pub(crate) fn ok_item(
    index: usize,
    external_ref: &str,
    warnings: Vec<ImportWarning>,
) -> ImportItemReport {
    ImportItemReport {
        index,
        external_ref: Some(external_ref.to_string()),
        ok: true,
        warnings,
        error: None,
    }
}

pub(crate) fn err_item(
    index: usize,
    external_ref: Option<String>,
    mut warnings: Vec<ImportWarning>,
    err: &ItemFailure,
) -> ImportItemReport {
    let mut params = HashMap::new();
    params.insert("reason_code".to_string(), err.reason.to_string());
    params.insert("field".to_string(), err.field.clone());
    let body = ApiErrorBody {
        code: err.code,
        message: err.message.to_string(),
        params,
        request_id: uuid::Uuid::new_v4().to_string(),
    };
    ImportItemReport {
        index,
        external_ref,
        ok: false,
        warnings: std::mem::take(&mut warnings),
        error: Some(body),
    }
}

/// Parse a port under the same `1..=65535` bound as route validation.
pub(crate) fn parse_port(raw: &str) -> ItemResult<u32> {
    let value: u32 = raw
        .trim()
        .parse()
        .map_err(|_| ItemFailure::new("invalid_port", "port is not a number", "port"))?;
    if (1..=65_535).contains(&value) {
        Ok(value)
    } else {
        Err(ItemFailure::new(
            "invalid_port",
            "port out of range",
            "port",
        ))
    }
}

/// Bracket-aware `host:port` split (`[v6]:port`, `host:port`, `:port`).
pub(crate) fn split_host_port(raw: &str) -> ItemResult<(String, u32)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(ItemFailure::new(
            "invalid_host_port",
            "address must be host:port",
            "address",
        ));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(ItemFailure::new(
                "invalid_host_port",
                "address must be host:port",
                "address",
            ));
        };
        let Some(port_raw) = after.strip_prefix(':') else {
            return Err(ItemFailure::new(
                "invalid_host_port",
                "address must be host:port",
                "address",
            ));
        };
        return Ok((
            host.to_string(),
            parse_port(port_raw).map_err(|mut e| {
                e.field = "address".to_string();
                e
            })?,
        ));
    }
    let Some((host, port_raw)) = raw.rsplit_once(':') else {
        return Err(ItemFailure::new(
            "missing_port",
            "address has no port",
            "address",
        ));
    };
    if host.contains(':') {
        return Err(ItemFailure::new(
            "invalid_host_port",
            "IPv6 address must be bracketed",
            "address",
        ));
    }
    Ok((
        host.to_string(),
        parse_port(port_raw).map_err(|mut e| {
            e.field = "address".to_string();
            e
        })?,
    ))
}

/// Listen host -> DTO override: wildcard/empty becomes `None`, anything
/// else must be an IP literal (mirrors route scalar validation).
pub(crate) fn normalize_listen_host(host: &str) -> ItemResult<Option<String>> {
    let host = host.trim();
    if host.is_empty() || matches!(host, "0.0.0.0" | "::" | "*") {
        return Ok(None);
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(Some(ip.to_canonical().to_string())),
        Err(_) => Err(ItemFailure::new(
            "invalid_listen_host",
            "listen host must be an IP address",
            "listen_host",
        )),
    }
}

/// Target host check without DNS: IP literals go through the shared
/// relvo-core SSRF gate (`ctx.allow_private_lan` ceiling); hostnames go
/// through the shared grammar check and are normalized (lowercase,
/// trailing dot stripped). DNS itself is never resolved at import.
pub(crate) fn normalize_target_host(host: &str, ctx: &ImportContext) -> ItemResult<String> {
    let host = host.trim();
    if host.is_empty() {
        return Err(ItemFailure::new(
            "missing_field",
            "target host is required",
            "target",
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if relvo_core::dns::is_ssrf_forbidden_ip(&ip, ctx.allow_private_lan) {
            return Err(ItemFailure::ssrf("target IP is forbidden"));
        }
        return Ok(relvo_core::dns::normalize_target_host(host));
    }
    if relvo_core::dns::valid_target_host(host) {
        Ok(relvo_core::dns::normalize_target_host(host))
    } else {
        Err(ItemFailure::new(
            "invalid_target_host",
            "target host syntax is invalid",
            "target",
        ))
    }
}

/// `allow_private_lan` on the DTO, derived single-source from
/// relvo-core: true exactly for literals the ceiling permits but the
/// default policy forbids (private, CGNAT `100.64/10`, benchmarking
/// `198.18/15`, …). Hostnames and public IPs always get `false`;
/// cloud-metadata/special ranges stay forbidden under both policies.
pub(crate) fn target_allow_private(host: &str, ctx: &ImportContext) -> bool {
    if !ctx.allow_private_lan {
        return false;
    }
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    relvo_core::dns::is_ssrf_forbidden_ip(&ip, false)
        && !relvo_core::dns::is_ssrf_forbidden_ip(&ip, true)
}

/// Trim the remark and truncate (with warning) past 256 chars.
pub(crate) fn sanitize_remark(raw: &str, warnings: &mut Vec<ImportWarning>) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() > 256 {
        warnings.push(warning("truncated_field", "remark", "remark was truncated"));
        trimmed.chars().take(256).collect()
    } else {
        trimmed.to_string()
    }
}

/// Mint a stable `external_ref`: format prefix plus a sanitized key
/// (alphanumerics and `-._:` kept, everything else becomes `-`).
pub(crate) fn external_ref(format: ImportFormat, key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 16);
    out.push_str(format.id());
    out.push(':');
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | ':' | '@') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.chars().count() > 160 {
        out.chars().take(160).collect()
    } else {
        out
    }
}

/// Protocol grammar shared by gost/generic (`tcp|udp|tcp_udp|tcp+udp`).
pub(crate) fn parse_protocol(raw: &str) -> ItemResult<Protocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "tcp_udp" | "tcp+udp" | "udp_tcp" | "tcp/udp" => Ok(Protocol::TcpUdp),
        _ => Err(ItemFailure::new(
            "unsupported_protocol",
            "protocol is not supported",
            "protocol",
        )),
    }
}
/// Count `&anchor` definitions and `*alias` references by token scan.
/// Tokens split on whitespace plus `[]{},:"'` so flow-glued forms
/// (`"k":*a`, `{*a: 1}`, `&big [`) cannot hide references. Quoted
/// scalars can false-positive; the budget is intentionally low.
pub(crate) fn count_alias_tokens(text: &str) -> (usize, usize) {
    let (mut anchors, mut aliases) = (0usize, 0usize);
    let mut token = String::new();
    let valid = |rest: &str| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    let flush = |tok: &str, anchors: &mut usize, aliases: &mut usize| {
        if let Some(rest) = tok.strip_prefix('*') {
            if valid(rest) {
                *aliases += 1;
            }
        } else if let Some(rest) = tok.strip_prefix('&')
            && valid(rest)
        {
            *anchors += 1;
        }
    };
    for ch in text.chars() {
        if ch.is_whitespace() || matches!(ch, '[' | ']' | '{' | '}' | ',' | ':' | '"' | '\'') {
            flush(&token, &mut anchors, &mut aliases);
            token.clear();
        } else {
            token.push(ch);
        }
    }
    flush(&token, &mut anchors, &mut aliases);
    (anchors, aliases)
}

pub(crate) fn value_present(v: &serde_yaml_ng::Value) -> bool {
    use serde_yaml_ng::Value;
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Sequence(s) => !s.is_empty(),
        Value::Mapping(m) => !m.is_empty(),
        Value::Tagged(t) => value_present(&t.value),
        Value::Number(_) => true,
    }
}
