//! realm TOML importer (`[[endpoints]] listen/remote`, upstream v2.9.6
//! `examples/basic.toml`/`full.toml` shapes). One endpoint maps to one
//! direct route; realm has no name/protocol/auth fields, so protocol
//! comes from [`ImportContext::default_protocol`] and unknown keys
//! warn-drop. A non-empty `extra_remotes` rejects the item as
//! `multiple_targets` (mirroring gost; never reduce to the first
//! remote), and non-empty `interface`/`listen_interface` reject as
//! `unsupported_interface` (widening the bind). `balance`/`through`
//! alone warn-drop. Top-level sections other than `endpoints`
//! (e.g. `[network]`) are file-level warnings and are ignored.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportWarning, MAX_IMPORT_ITEMS, RouteSeed,
    build_route, err_item, external_ref, file_error, finish, normalize_listen_host,
    normalize_target_host, ok_item, require_utf8, split_host_port, warn_unsupported,
};
use crate::error::ApiError;

// No `Debug`: endpoint extras hold arbitrary `toml::Value`s.
#[derive(Deserialize)]
struct RealmDoc {
    endpoints: Option<Vec<RealmEndpoint>>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Deserialize)]
struct RealmEndpoint {
    listen: Option<String>,
    remote: Option<String>,
    extra_remotes: Option<Vec<String>>,
    interface: Option<String>,
    listen_interface: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

/// `true` when the document carries a realm `[[endpoints]]` table.
#[must_use]
pub fn detect(bytes: &[u8]) -> bool {
    bytes
        .windows(b"[[endpoints]]".len())
        .any(|w| w == b"[[endpoints]]")
}

/// Parse a realm TOML document into direct routes.
///
/// # Errors
/// File-level [`ApiError`] for invalid UTF-8/TOML, a missing
/// `endpoints` array, or more than [`MAX_IMPORT_ITEMS`] endpoints.
/// Per-endpoint failures are reported in the outcome report.
pub fn parse(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ApiError> {
    let format = ImportFormat::Realm;
    let text = require_utf8(bytes, format)?;
    let doc: RealmDoc = toml::from_str(text)
        .map_err(|_| file_error(format, "parse_error", "import document could not be parsed"))?;
    let Some(endpoints) = doc.endpoints else {
        return Err(file_error(
            format,
            "missing_field",
            "realm document has no endpoints",
        ));
    };
    if endpoints.len() > MAX_IMPORT_ITEMS {
        return Err(file_error(
            format,
            "too_many_items",
            "import document has too many items",
        ));
    }
    let file_warnings: Vec<ImportWarning> = doc.extra.keys().map(|k| warn_unsupported(k)).collect();
    let mut items = Vec::new();
    let mut reports = Vec::new();
    for (index, ep) in endpoints.into_iter().enumerate() {
        let warnings: Vec<ImportWarning> = ep.extra.keys().map(|k| warn_unsupported(k)).collect();
        let ext = match (&ep.listen, &ep.remote) {
            (Some(l), Some(r)) => Some(external_ref(format, &format!("{l}->{r}"))),
            _ => None,
        };
        let outcome = parse_endpoint(&ep, ctx, index);
        match outcome {
            Ok(seed) => {
                let ext_ref = seed.external_ref.clone();
                items.push(build_route(ctx, format, seed));
                reports.push(ok_item(index, &ext_ref, warnings));
            }
            Err(failure) => reports.push(err_item(index, ext, warnings, &failure)),
        }
    }
    Ok(finish(format, items, reports, file_warnings))
}

fn parse_endpoint(
    ep: &RealmEndpoint,
    ctx: &ImportContext,
    index: usize,
) -> super::ItemResult<RouteSeed> {
    let listen_raw = ep.listen.as_deref().ok_or_else(|| {
        super::ItemFailure::new("missing_field", "listen address is required", "listen")
    })?;
    if ep.extra_remotes.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(super::ItemFailure::new(
            "multiple_targets",
            "endpoint has multiple remotes",
            "extra_remotes",
        ));
    }
    if ep
        .interface
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(super::ItemFailure::new(
            "unsupported_interface",
            "interface bind is not imported",
            "interface",
        ));
    }
    if ep
        .listen_interface
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(super::ItemFailure::new(
            "unsupported_interface",
            "interface bind is not imported",
            "listen_interface",
        ));
    }
    let remote_raw = ep.remote.as_deref().ok_or_else(|| {
        super::ItemFailure::new("missing_field", "remote address is required", "remote")
    })?;
    let (listen_host, listen_port) = split_host_port(listen_raw)?;
    let listen_ip = normalize_listen_host(&listen_host)?;
    let (target_host_raw, target_port) = split_host_port(remote_raw)?;
    let target_host = normalize_target_host(&target_host_raw, ctx)?;
    Ok(RouteSeed {
        remark: String::new(),
        protocol: ctx.default_protocol,
        external_ref: super::template::listener_ref(
            ImportFormat::Realm,
            ctx,
            ctx.default_protocol,
            listen_port,
            listen_ip.as_deref(),
        ),
        listen_ip_override: listen_ip,
        listen_port,
        target_host,
        target_port,
        source_index: index,
        tags: Vec::new(),
        expires_at: None,
        traffic_limit_bytes: None,
        bandwidth_up_bps: None,
        bandwidth_down_bps: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::Protocol;
    use crate::importer::tests::test_ctx;

    const BASIC: &str = include_str!("../../tests/fixtures/importers/realm-basic.toml");
    const INVALID: &str = include_str!("../../tests/fixtures/importers/realm-invalid.toml");

    #[test]
    fn parses_basic_endpoints() {
        let out = parse(BASIC.as_bytes(), &test_ctx()).expect("valid realm");
        assert_eq!(out.report.total, 2);
        assert_eq!(out.report.accepted, 2);
        assert_eq!(out.items[0].listen_port_start, 5000);
        assert_eq!(out.items[0].listen_port_end, 5000);
        assert_eq!(out.items[0].matcher_value, "5000");
        assert_eq!(out.items[0].targets[0].host, "1.1.1.1");
        assert_eq!(out.items[0].targets[0].port, 443);
        assert_eq!(out.items[0].protocol, Protocol::Tcp);
        assert!(out.items[0].listen_ip_override.is_none());
        assert_eq!(
            out.items[1].listen_ip_override.as_deref(),
            Some("127.0.0.2")
        );
        assert_eq!(out.items[1].targets[0].host, "www.google.com");
        let ext = out.items[0].external_ref.clone().expect("ref");
        assert!(ext.starts_with("realm:"), "{ext}");
    }

    #[test]
    fn invalid_endpoints_rejected_per_item() {
        let out = parse(INVALID.as_bytes(), &test_ctx()).expect("parsed");
        assert_eq!(out.report.accepted, 0);
        assert_eq!(out.report.rejected, 2);
        let reasons: Vec<&str> = out
            .report
            .items
            .iter()
            .filter_map(|i| i.error.as_ref())
            .map(|e| e.params.get("reason_code").map_or("", String::as_str))
            .collect();
        assert_eq!(reasons, ["invalid_port", "missing_field"]);
    }

    #[test]
    fn missing_endpoints_is_file_error_and_detect_works() {
        assert!(detect(BASIC.as_bytes()));
        assert!(!detect(b"[network]\n"));
        let err = parse(b"[network]\nno_tcp = true\n", &test_ctx()).expect_err("no endpoints");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("missing_field")
        );
    }

    #[test]
    fn honored_default_protocol_and_top_level_warning() {
        let ctx = ImportContext {
            default_protocol: Protocol::Udp,
            ..test_ctx()
        };
        let out = parse(BASIC.as_bytes(), &ctx).expect("valid");
        assert_eq!(out.items[0].protocol, Protocol::Udp);
        let with_section = "[[endpoints]]\nlisten = \"0.0.0.0:5000\"\nremote = \"1.1.1.1:443\"\nweird = 1\n[network]\nno_tcp = true\n";
        let out = parse(with_section.as_bytes(), &test_ctx()).expect("valid");
        assert_eq!(out.report.accepted, 1);
        assert_eq!(out.report.items[0].warnings.len(), 1);
        assert_eq!(out.report.warnings.len(), 1);
        assert_eq!(out.report.items[0].warnings[0].field, "weird");
        assert_eq!(out.report.warnings[0].field, "network");
    }

    #[test]
    fn full_extra_remotes_rejected_not_reduced() {
        let doc = include_str!("../../tests/fixtures/importers/realm-full.toml");
        let out = parse(doc.as_bytes(), &test_ctx()).expect("parsed");
        assert_eq!(out.report.total, 2);
        assert_eq!(out.report.accepted, 1);
        let err = out.report.items[0].error.as_ref().expect("error");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("multiple_targets")
        );
        // balance warn-drops; plain second endpoint (through) accepted.
        assert_eq!(out.items[0].listen_port_start, 5001);
    }

    #[test]
    fn interface_fields_rejected() {
        let doc = include_str!("../../tests/fixtures/importers/realm-interface.toml");
        let out = parse(doc.as_bytes(), &test_ctx()).expect("parsed");
        assert_eq!(out.report.accepted, 0);
        for item in &out.report.items {
            let err = item.error.as_ref().expect("error");
            assert_eq!(
                err.params.get("reason_code").map(String::as_str),
                Some("unsupported_interface")
            );
        }
        let rendered = format!("{out:?}");
        assert!(!rendered.contains("eth0"));
        assert!(!rendered.contains("eth1"));
    }
}
