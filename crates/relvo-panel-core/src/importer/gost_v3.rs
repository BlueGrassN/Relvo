//! gost v3 YAML importer, `services[]` port-forward subset only
//! (upstream v3.3.3 `gost.yml` shape).
//!
//! Lossy policy: listener/handler auth (inline `auth` and `auther`
//! references), listener TLS, any `dialer`, and `admission`/`bypass`
//! are security-relevant drops (`security_field_present`), so items
//! using them are rejected (never silently downgraded). `chain`
//! references reject as `unsupported_chain` (topology needs a node
//! mapping) and a non-empty service `interface` rejects as
//! `unsupported_interface` (widening the bind). A `selector` on a
//! single-target forwarder, unknown cosmetic fields, and unused
//! top-level sections (`chains`, `hops`, `tls`, ...) warn-drop.
//! Multi-node forwarders reject: community routes hold exactly one
//! target (see `services/route/scalars.rs`). Proxy handlers
//! (`http`, `socks5`, ...) reject as `unsupported_handler`.
//!
//! YAML anchors/aliases expand during deserialization, so documents
//! with more than 16 anchor definitions or alias references are
//! rejected before parsing (billion-laughs mitigation); the 1 MiB cap
//! bounds the residual. Auth/TLS values are deserialized as opaque
//! [`serde_yaml_ng::Value`]s and are never inspected, stored, logged,
//! or echoed; source structs intentionally have no `Debug` impl.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportWarning, ItemFailure, MAX_IMPORT_ITEMS,
    RouteSeed, build_route, count_alias_tokens, err_item, external_ref, file_error, finish,
    normalize_listen_host, normalize_target_host, ok_item, parse_protocol, require_utf8,
    sanitize_remark, split_host_port, value_present, warn_unsupported,
};
use crate::dto::Protocol;
use crate::error::ApiError;

/// Alias/anchor budget for one document (see module docs).
pub const MAX_YAML_ALIASES: usize = 16;

type YamlValue = serde_yaml_ng::Value;

// No `Debug` on any source struct below: they can hold auth material.
#[derive(Deserialize)]
struct GostDoc {
    services: Option<Vec<GostService>>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Deserialize)]
struct GostService {
    name: Option<String>,
    addr: Option<String>,
    handler: Option<GostHandler>,
    listener: Option<GostListener>,
    forwarder: Option<GostForwarder>,
    dialer: Option<YamlValue>,
    resolver: Option<YamlValue>,
    interface: Option<YamlValue>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Deserialize)]
struct GostHandler {
    #[serde(rename = "type")]
    kind: Option<String>,
    auth: Option<YamlValue>,
    auther: Option<YamlValue>,
    chain: Option<YamlValue>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Deserialize)]
struct GostListener {
    #[serde(rename = "type")]
    kind: Option<String>,
    tls: Option<YamlValue>,
    auth: Option<YamlValue>,
    auther: Option<YamlValue>,
    chain: Option<YamlValue>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Deserialize)]
struct GostForwarder {
    nodes: Option<Vec<GostNode>>,
    selector: Option<YamlValue>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

#[derive(Deserialize)]
struct GostNode {
    addr: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, YamlValue>,
}

/// `true` when heuristics spot a gost-style `services:`+`forwarder:` doc.
#[must_use]
pub fn detect(bytes: &[u8]) -> bool {
    crate::importer::detect_format(bytes) == Some(ImportFormat::GostV3)
}

fn security_failure(field: &'static str) -> ItemFailure {
    ItemFailure::new(
        "security_field_present",
        "security-relevant field is not imported",
        field,
    )
}

/// Parse a gost v3 YAML document (`services[]` subset).
///
/// # Errors
/// File-level [`ApiError`] for invalid UTF-8/YAML, alias-budget
/// overflow, a missing `services` array, or too many items.
pub fn parse(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ApiError> {
    let format = ImportFormat::GostV3;
    let text = require_utf8(bytes, format)?;
    let (anchors, aliases) = count_alias_tokens(text);
    if anchors > MAX_YAML_ALIASES || aliases > MAX_YAML_ALIASES {
        return Err(file_error(
            format,
            "yaml_alias_limit_exceeded",
            "YAML anchor/alias budget exceeded",
        ));
    }
    let doc: GostDoc = serde_yaml_ng::from_str(text)
        .map_err(|_| file_error(format, "parse_error", "import document could not be parsed"))?;
    let Some(services) = doc.services else {
        return Err(file_error(
            format,
            "missing_field",
            "gost document has no services",
        ));
    };
    if services.len() > MAX_IMPORT_ITEMS {
        return Err(file_error(
            format,
            "too_many_items",
            "import document has too many items",
        ));
    }
    let file_warnings: Vec<ImportWarning> = doc.extra.keys().map(|k| warn_unsupported(k)).collect();
    let mut items = Vec::new();
    let mut reports = Vec::new();
    for (index, svc) in services.into_iter().enumerate() {
        let mut warnings = Vec::new();
        match parse_service(&svc, ctx, index, &mut warnings) {
            Ok(seed) => {
                let ext = seed.external_ref.clone();
                items.push(build_route(ctx, format, seed));
                reports.push(ok_item(index, &ext, warnings));
            }
            Err(failure) => {
                let ext = svc
                    .name
                    .as_ref()
                    .map(|n| external_ref(format, n))
                    .or_else(|| svc.addr.as_ref().map(|a| external_ref(format, a)));
                reports.push(err_item(index, ext, warnings, &failure));
            }
        }
    }
    Ok(finish(format, items, reports, file_warnings))
}

/// Security-relevant presence checks: reject the item, never downgrade.
/// Chain references need a node mapping this parse layer cannot
/// supply: distinct reason code from auth (security) failures.
fn chain_failure(field: &'static str) -> ItemFailure {
    ItemFailure::new("unsupported_chain", "chain topology is not imported", field)
}

/// Service `interface` binds the listen socket to one NIC; widening
/// it to the wildcard override is exposure-widening, so it rejects.
fn interface_failure() -> ItemFailure {
    ItemFailure::new(
        "unsupported_interface",
        "interface bind is not imported",
        "interface",
    )
}

fn check_security(svc: &GostService) -> super::ItemResult<()> {
    let present = |v: &Option<YamlValue>| v.as_ref().is_some_and(value_present);
    if let Some(h) = &svc.handler {
        if present(&h.auth) || present(&h.auther) {
            return Err(security_failure(if present(&h.auth) {
                "handler.auth"
            } else {
                "handler.auther"
            }));
        }
        if present(&h.chain) {
            return Err(chain_failure("handler.chain"));
        }
    }
    if let Some(l) = &svc.listener {
        if present(&l.auth) || present(&l.auther) {
            return Err(security_failure(if present(&l.auth) {
                "listener.auth"
            } else {
                "listener.auther"
            }));
        }
        if present(&l.tls) {
            return Err(security_failure("listener.tls"));
        }
        if present(&l.chain) {
            return Err(chain_failure("listener.chain"));
        }
    }
    if present(&svc.dialer) {
        return Err(security_failure("dialer"));
    }
    if present(&svc.interface) {
        return Err(interface_failure());
    }
    for key in ["admission", "bypass"] {
        if svc.extra.get(key).is_some_and(value_present) {
            return Err(security_failure(key));
        }
    }
    Ok(())
}

/// Handler/listener kind gate plus protocol resolution (listener wins,
/// handler next, gost default `tcp` last). TLS listeners are a
/// security rejection; proxy handlers have no route equivalent.
fn resolve_protocol(svc: &GostService) -> super::ItemResult<Protocol> {
    if let Some(kind) = svc
        .handler
        .as_ref()
        .and_then(|h| h.kind.as_deref())
        .filter(|k| !k.is_empty())
        && !matches!(kind.to_ascii_lowercase().as_str(), "tcp" | "udp")
    {
        return Err(ItemFailure::new(
            "unsupported_handler",
            "handler type is not a port forwarder",
            "handler.type",
        ));
    }
    let listener_kind = svc
        .listener
        .as_ref()
        .and_then(|l| l.kind.clone())
        .filter(|k| !k.is_empty());
    if let Some(kind) = &listener_kind {
        let lower = kind.to_ascii_lowercase();
        if matches!(lower.as_str(), "tls" | "dtls" | "tcptls" | "udptls") {
            return Err(security_failure("listener.tls"));
        }
        if !matches!(lower.as_str(), "tcp" | "udp") {
            return Err(ItemFailure::new(
                "unsupported_listener",
                "listener type is not supported",
                "listener.type",
            ));
        }
    }
    let handler_kind = svc
        .handler
        .as_ref()
        .and_then(|h| h.kind.clone())
        .filter(|k| !k.is_empty());
    match (listener_kind.as_deref(), handler_kind.as_deref()) {
        (Some(k), _) | (None, Some(k)) => parse_protocol(k),
        (None, None) => Ok(Protocol::Tcp),
    }
}

/// Cosmetic warn-drops for one service (values never echoed).
fn collect_cosmetic_warnings(svc: &GostService, warnings: &mut Vec<ImportWarning>) {
    for key in ["resolver", "hosts"] {
        if svc.extra.contains_key(key) || (key == "resolver" && svc.resolver.is_some()) {
            warnings.push(warn_unsupported(key));
        }
    }
    for key in svc.extra.keys() {
        if !matches!(key.as_str(), "admission" | "bypass" | "resolver" | "hosts") {
            warnings.push(warn_unsupported(key));
        }
    }
    if let Some(h) = &svc.handler {
        for key in h.extra.keys() {
            warnings.push(warn_unsupported(&format!("handler.{key}")));
        }
    }
    if let Some(l) = &svc.listener {
        for key in l.extra.keys() {
            warnings.push(warn_unsupported(&format!("listener.{key}")));
        }
    }
}

fn parse_service(
    svc: &GostService,
    ctx: &ImportContext,
    index: usize,
    warnings: &mut Vec<ImportWarning>,
) -> super::ItemResult<RouteSeed> {
    check_security(svc)?;
    let protocol = resolve_protocol(svc)?;
    collect_cosmetic_warnings(svc, warnings);
    // Listen address.
    let addr = svc
        .addr
        .as_deref()
        .ok_or_else(|| ItemFailure::new("missing_field", "service addr is required", "addr"))?;
    let (listen_host, listen_port) = split_host_port(addr)?;
    let listen_ip = normalize_listen_host(&listen_host)?;
    // Forwarder: exactly one node.
    let forwarder = svc.forwarder.as_ref().ok_or_else(|| {
        ItemFailure::new(
            "missing_field",
            "service forwarder is required",
            "forwarder",
        )
    })?;
    for key in forwarder.extra.keys() {
        warnings.push(warn_unsupported(&format!("forwarder.{key}")));
    }
    let nodes = forwarder
        .nodes
        .as_ref()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            ItemFailure::new(
                "missing_field",
                "forwarder node target is required",
                "forwarder.nodes",
            )
        })?;
    if nodes.len() > 1 {
        return Err(ItemFailure::new(
            "multiple_targets",
            "service has multiple targets",
            "forwarder.nodes",
        ));
    }
    if forwarder.selector.as_ref().is_some_and(value_present) {
        warnings.push(super::warning(
            "unsupported_field",
            "forwarder.selector",
            "selector is not imported and was dropped",
        ));
    }
    let node = &nodes[0];
    for key in node.extra.keys() {
        if key != "name" {
            warnings.push(warn_unsupported(&format!("forwarder.nodes.{key}")));
        }
    }
    let node_addr = node.addr.as_deref().ok_or_else(|| {
        ItemFailure::new(
            "missing_field",
            "forwarder node addr is required",
            "forwarder.nodes.addr",
        )
    })?;
    let (target_host_raw, target_port) = split_host_port(node_addr)?;
    let target_host = normalize_target_host(&target_host_raw, ctx)?;
    let name = svc.name.clone().unwrap_or_default();
    let remark = sanitize_remark(&name, warnings);
    Ok(RouteSeed {
        remark,
        protocol,
        external_ref: super::template::listener_ref(
            ImportFormat::GostV3,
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

    const SERVICES: &str = include_str!("../../tests/fixtures/importers/gost-services.yaml");
    const INVALID: &str = include_str!("../../tests/fixtures/importers/gost-invalid.yaml");
    const SECRET: &str = include_str!("../../tests/fixtures/importers/gost-secret.yaml");
    const BOMB: &str = include_str!("../../tests/fixtures/importers/gost-alias-bomb.yaml");

    #[test]
    fn parses_tcp_and_udp_services() {
        let out = parse(SERVICES.as_bytes(), &test_ctx()).expect("valid gost");
        assert_eq!(out.report.accepted, 2);
        assert_eq!(out.items[0].remark, "web-tcp");
        assert_eq!(out.items[0].protocol, Protocol::Tcp);
        assert_eq!(out.items[0].listen_port_start, 8080);
        assert!(out.items[0].listen_ip_override.is_none());
        assert_eq!(out.items[0].targets[0].host, "1.1.1.1");
        assert_eq!(out.items[1].remark, "dns-udp");
        assert_eq!(out.items[1].protocol, Protocol::Udp);
        assert_eq!(out.items[1].targets[0].port, 53);
        assert!(detect(SERVICES.as_bytes()));
    }

    #[test]
    fn invalid_services_rejected_per_item() {
        let out = parse(INVALID.as_bytes(), &test_ctx()).expect("parsed");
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
            ["invalid_port", "unsupported_handler", "multiple_targets"]
        );
    }

    #[test]
    fn secret_fixture_rejected_without_leaking_secret() {
        let out = parse(SECRET.as_bytes(), &test_ctx()).expect("parsed");
        assert_eq!(out.report.accepted, 0);
        let err = out.report.items[0].error.as_ref().expect("error");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("security_field_present")
        );
        let rendered = format!("{out:?}");
        let json = serde_json::to_string(&out.report).expect("json");
        for needle in [
            "fixture-secret-token-xyz",
            "fixture-user",
            "fixture-cert.pem",
        ] {
            assert!(!rendered.contains(needle), "leaked {needle} in Debug");
            assert!(!json.contains(needle), "leaked {needle} in JSON");
        }
    }

    #[test]
    fn alias_bomb_rejected_before_parse() {
        let err = parse(BOMB.as_bytes(), &test_ctx()).expect_err("bomb must fail");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("yaml_alias_limit_exceeded")
        );
        let many = format!("services: []\nx: [{}]\n", vec!["*a"; 20].join(", "));
        let err2 = parse(many.as_bytes(), &test_ctx()).expect_err("alias heavy");
        assert_eq!(
            err2.params.get("reason_code").map(String::as_str),
            Some("yaml_alias_limit_exceeded")
        );
    }

    #[test]
    fn top_level_sections_warn_and_selector_drops() {
        let doc = "services:\n  - name: s1\n    addr: \":8080\"\n    forwarder:\n      selector:\n        strategy: round\n      nodes:\n        - addr: \"1.1.1.1:443\"\nchains:\n  - name: c1\n";
        let out = parse(doc.as_bytes(), &test_ctx()).expect("valid");
        assert_eq!(out.report.accepted, 1);
        assert_eq!(out.report.warnings.len(), 1);
        assert_eq!(out.report.warnings[0].field, "chains");
        assert!(
            out.report.items[0]
                .warnings
                .iter()
                .any(|w| w.field == "forwarder.selector")
        );
    }

    #[test]
    fn missing_services_is_file_error() {
        let err = parse(b"chains: []\n", &test_ctx()).expect_err("no services");
        assert_eq!(
            err.params.get("reason_code").map(String::as_str),
            Some("missing_field")
        );
    }

    #[test]
    fn alias_glued_key_and_wide_forms_rejected() {
        for fixture in [
            include_str!("../../tests/fixtures/importers/gost-alias-glued.yaml"),
            include_str!("../../tests/fixtures/importers/gost-alias-key.yaml"),
            include_str!("../../tests/fixtures/importers/gost-alias-wide.yaml"),
        ] {
            let err = parse(fixture.as_bytes(), &test_ctx()).expect_err("alias budget");
            assert_eq!(
                err.params.get("reason_code").map(String::as_str),
                Some("yaml_alias_limit_exceeded")
            );
        }
    }

    #[test]
    fn auther_chain_interface_rejected_without_leaks() {
        let cases: [(&str, &str, &str); 3] = [
            (
                include_str!("../../tests/fixtures/importers/gost-auther.yaml"),
                "security_field_present",
                "auther-secret-name-xyz",
            ),
            (
                include_str!("../../tests/fixtures/importers/gost-chain.yaml"),
                "unsupported_chain",
                "chain-secret-name-xyz",
            ),
            (
                include_str!("../../tests/fixtures/importers/gost-interface.yaml"),
                "unsupported_interface",
                "eth0",
            ),
        ];
        for (doc, reason, needle) in cases {
            let out = parse(doc.as_bytes(), &test_ctx()).expect("parsed");
            assert_eq!(out.report.accepted, 0, "{reason}");
            let err = out.report.items[0].error.as_ref().expect("error");
            assert_eq!(
                err.params.get("reason_code").map(String::as_str),
                Some(reason)
            );
            let rendered = format!("{out:?}");
            let json = serde_json::to_string(&out.report).expect("json");
            assert!(!rendered.contains(needle), "leaked {needle}");
            assert!(!json.contains(needle), "leaked {needle} in JSON");
            assert!(!json.contains("fixture-secret-token-xyz"));
        }
    }
}
