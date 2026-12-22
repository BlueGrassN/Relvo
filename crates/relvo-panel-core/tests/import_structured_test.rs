//! Synthetic public-schema fixtures. Reproduction and field provenance
//! are pinned in docs/import-examples.md. No live panel or account.

use relvo_panel_core::dto::Protocol;
use relvo_panel_core::importer::{
    ImportContext, ImportFormat, ImportParseError, MAX_IMPORT_BYTES, MAX_IMPORT_ITEMS,
    UNSUPPORTED_FORMAT_CODE, parse_import, parse_import_reader,
};
use serde_json::{Value, json};
use uuid::Uuid;

const FLVX: &str = include_str!("import_structured/flvx.json");
const AURORA: &str = include_str!("import_structured/aurora.json");
const NY: &str = include_str!("import_structured/nyanpass.jsonl");
const FIXTURES: [(ImportFormat, &str); 3] = [
    (ImportFormat::Flux, FLVX),
    (ImportFormat::Aurora, AURORA),
    (ImportFormat::Nyanpass, NY),
];

fn context() -> ImportContext {
    ImportContext {
        workspace_id: Uuid::new_v4(),
        ingress_group_id: Some(Uuid::new_v4()),
        pinned_ingress_node_id: Some(Uuid::new_v4()),
        default_protocol: Protocol::Tcp,
        allow_private_lan: false,
    }
}

fn changed(doc: &str, path: &str, value: Value) -> String {
    let mut parsed: Value = serde_json::from_str(doc).expect("fixture");
    *parsed.pointer_mut(path).expect("field exists") = value;
    parsed.to_string()
}

fn unsupported(format: ImportFormat, doc: &str) {
    let error = parse_import(format, doc.as_bytes(), &context()).expect_err("unsupported");
    assert!(matches!(&error, ImportParseError::Unsupported(item)
        if item.format == format && item.code == UNSUPPORTED_FORMAT_CODE));
    let error = error.into_api_error();
    assert!(!format!("{error:?}").contains("secret"));
}

fn rejected(format: ImportFormat, doc: &str) {
    let out = parse_import(format, doc.as_bytes(), &context()).expect("preview");
    assert_eq!(out.report.accepted, 0);
    assert_eq!(out.report.rejected, 1);
    assert!(out.items.is_empty());
    assert!(out.report.items[0].external_ref.is_none());
    assert!(out.report.items[0].error.is_some());
    let serialized = serde_json::to_string(&out).expect("response");
    for hidden in ["example.org", "secret", "source-owner", "source-entry"] {
        assert!(!serialized.contains(hidden));
    }
}

#[test]
fn structured_templates_validate_placement_and_drop_source_bookkeeping() {
    let ctx = context();
    for (format, doc) in FIXTURES {
        let text = format!("\u{feff}{}", doc.replace('\n', "\r\n"));
        let out = parse_import_reader(format, text.as_bytes(), &ctx).expect("structured");
        assert_eq!(out.format, format);
        assert_eq!(
            out.report.accepted,
            if format == ImportFormat::Nyanpass {
                2
            } else {
                1
            }
        );
        assert_eq!(out.report.rejected, 0);
        assert_eq!(out.report.warnings[0].code, "direct_template");
        let serialized = serde_json::to_string(&out).expect("response");
        for hidden in [
            "source-owner",
            "source-entry",
            "entry.example.org",
            "inFlow",
            "outFlow",
        ] {
            assert!(!serialized.contains(hidden));
        }
        let item = &out.items[0];
        assert_eq!(item.workspace_id, ctx.workspace_id);
        assert_eq!(item.ingress_group_id, ctx.ingress_group_id);
        assert_eq!(item.pinned_ingress_node_id, ctx.pinned_ingress_node_id);
        assert_eq!(
            item.protocol,
            if format == ImportFormat::Aurora {
                Protocol::TcpUdp
            } else {
                Protocol::Tcp
            }
        );
        assert_eq!(item.listen_port_start, 18080);
        assert_eq!(item.listen_port_end, 18080);
        assert_eq!(item.matcher_value, "18080");
        assert_eq!(item.listen_ip_override, None);
        assert_eq!(item.targets.len(), 1);
        let host = if format == ImportFormat::Aurora {
            "1.1.1.1"
        } else {
            "example.org"
        };
        assert_eq!(item.targets[0].host, host);
        assert_eq!(item.targets[0].port, 443);
        assert!(item.hops.is_empty());
        assert!(!item.targets[0].allow_private_lan);
        assert_eq!(item.external_ref, out.report.items[0].external_ref);
        assert_eq!(
            item.metadata,
            Some(json!({"source_format":format.id(),"source_index":0}))
        );
    }
}

#[test]
fn unsupported_schemas_and_duplicate_keys_reject_the_entire_document() {
    for (format, doc) in FIXTURES {
        for (other, text) in FIXTURES {
            if format != other {
                unsupported(format, text);
            }
        }
        for variant in [
            doc.replacen('{', r#"{"secret":true,"#, 1),
            format!("[{doc}]"),
            format!("{doc}{{}}"),
        ] {
            unsupported(format, &variant);
        }
        let error =
            parse_import_reader(format, vec![0; MAX_IMPORT_BYTES + 1].as_slice(), &context())
                .expect_err("cap");
        assert_eq!(
            error.into_api_error().params["reason_code"],
            "import_too_large"
        );
    }
    unsupported(
        ImportFormat::Flux,
        &FLVX.replace("\"status\": 1", "\"status\": 0, \"status\": 1"),
    );
    unsupported(
        ImportFormat::Flux,
        &changed(FLVX, "/forwards/0/forwardPorts/0", json!([3, 18080])),
    );
    unsupported(
        ImportFormat::Aurora,
        &AURORA.replace("\"num\":", "\"num\": 1, \"num\":"),
    );
    unsupported(
        ImportFormat::Aurora,
        &changed(AURORA, "/data/port/config", json!([])),
    );
    unsupported(
        ImportFormat::Nyanpass,
        &NY.replace("\"name\":", "\"name\":\"secret\",\"name\":"),
    );
    unsupported(
        ImportFormat::Nyanpass,
        r#"["secret",18080,["example.org:443"]]"#,
    );
}

#[test]
fn flvx_requires_partial_backup_and_explicit_policies() {
    let format = ImportFormat::Flux;
    for section in [
        "users",
        "nodes",
        "userTunnels",
        "speedLimits",
        "configs",
        "permissions",
    ] {
        let mut parsed: Value = serde_json::from_str(FLVX).expect("fixture");
        parsed[section] = json!([{"secret":"secret"}]);
        unsupported(format, &parsed.to_string());
    }
    for field in ["status", "proxyProtocol", "strategy", "tunnelId", "id"] {
        let mut parsed: Value = serde_json::from_str(FLVX).expect("fixture");
        parsed["forwards"][0]
            .as_object_mut()
            .expect("rule")
            .remove(field);
        unsupported(format, &parsed.to_string());
    }
    for (pointer, value) in [
        ("/version", json!("2.0")),
        ("/exportedAt", json!(0)),
        ("/tunnels", json!([])),
        ("/forwards", json!([])),
        ("/forwards/0/forwardPorts/0/port", json!("18080")),
        ("/tunnels/0/chainTunnels/0/chainType", json!(1)),
    ] {
        unsupported(format, &changed(FLVX, pointer, value));
    }
    for field in [
        "speedId",
        "ipSpeedId",
        "ipMaxConn",
        "proxyProtocol",
        "proxyProtocolSend",
        "proxyProtocolReceive",
    ] {
        let mut parsed: Value = serde_json::from_str(FLVX).expect("fixture");
        parsed["forwards"][0][field] = json!(1);
        rejected(format, &parsed.to_string());
    }
}

#[test]
fn flvx_checks_ownership_mode_and_single_port_without_guessing() {
    for (pointer, value) in [
        ("/tunnels/0/type", json!(2)),
        ("/tunnels/0/relayAuthMode", json!("required")),
        ("/tunnels/0/status", json!(0)),
        ("/tunnels/0/protocol", json!("quic")),
        ("/tunnels/0/flow", json!(3)),
        ("/tunnels/0/trafficRatio", json!(2)),
        ("/tunnels/0/chainTunnels", json!([])),
        ("/tunnels/0/chainTunnels/0/nodeId", json!(9)),
        ("/tunnels/0/chainTunnels/0/chainType", json!("3")),
        ("/tunnels/0/chainTunnels/0/tunnelId", json!(5)),
        ("/forwards/0/status", json!(-1)),
        ("/forwards/0/tunnelId", json!(99)),
        ("/forwards/0/forwardPorts", json!(null)),
        (
            "/forwards/0/forwardPorts",
            json!([{"nodeId":3,"port":18080},{"nodeId":3,"port":18081}]),
        ),
        ("/forwards/0/forwardPorts/0/port", json!(0)),
        ("/forwards/0/forwardPorts/0/nodeId", json!(9)),
        ("/forwards/0/strategy", json!("secret")),
        (
            "/forwards/0/remoteAddr",
            json!("secret.net:443,example.org:8080"),
        ),
        (
            "/forwards/0/remoteAddr",
            json!("[::ffff:169.254.169.254]:80"),
        ),
        ("/forwards/0/remoteAddr", json!("example.org:25")),
        ("/forwards/0/name", json!("secret\nextra")),
    ] {
        rejected(ImportFormat::Flux, &changed(FLVX, pointer, value));
    }
}

#[test]
fn flvx_ambiguous_ids_fail_the_file_and_item_errors_keep_order() {
    for (field, reason, count) in [
        ("tunnels", "invalid_source_id", 2),
        ("forwards", "invalid_source_id", 2),
        ("forwards", "too_many_items", MAX_IMPORT_ITEMS + 1),
    ] {
        let mut doc: Value = serde_json::from_str(FLVX).expect("fixture");
        doc[field] = Value::Array(vec![doc[field][0].clone(); count]);
        let error = parse_import(ImportFormat::Flux, doc.to_string().as_bytes(), &context())
            .expect_err("ambiguous");
        assert_eq!(error.into_api_error().params["reason_code"], reason);
    }
    let mut doc: Value = serde_json::from_str(FLVX).expect("fixture");
    let mut forwards = vec![doc["forwards"][0].clone(); 3];
    forwards[0]["status"] = json!(0);
    forwards[1]["id"] = json!(7);
    forwards[2]["id"] = json!(8);
    doc["forwards"] = Value::Array(forwards);
    let out =
        parse_import(ImportFormat::Flux, doc.to_string().as_bytes(), &context()).expect("mixed");
    assert_eq!(out.report.accepted, 1);
    assert_eq!(out.report.rejected, 2);
    assert!(out.report.items[1].ok);
    assert_eq!(
        out.items[0].metadata.as_ref().expect("meta")["source_index"],
        1
    );
    assert_eq!(
        out.report.items[2].error.as_ref().expect("dup").params["reason_code"],
        "duplicate_item"
    );
}

#[test]
fn aurora_preserves_protocol_instead_of_the_caller_default() {
    for (wire, protocol) in [
        ("TCP", Protocol::Tcp),
        ("UDP", Protocol::Udp),
        ("ALL", Protocol::TcpUdp),
    ] {
        let text = AURORA.replace("ALL", wire);
        let out = parse_import(ImportFormat::Aurora, text.as_bytes(), &context()).expect("port");
        let item = &out.items[0];
        assert_eq!(item.protocol, protocol);
        assert_eq!(item.remark, "Aurora 18080");
        assert!(out.report.warnings[0].message.contains("SOCAT"));
    }
}

#[test]
fn aurora_rejects_policy_mismatches_and_incomplete_graphql() {
    for (pointer, value) in [
        ("/data/port/id", json!(4)),
        ("/data/port/isActive", json!(false)),
        ("/data/port/serverId", json!(0)),
        ("/data/port/externalNum", json!(18081)),
        ("/data/port/num", json!(0)),
        ("/data/port/config", json!({"quota":1})),
        ("/data/port/config", json!({"ingress_limit":1})),
        ("/data/port/config", json!({"valid_until":123})),
        ("/data/port/forwardRule/portId", json!(8)),
        ("/data/port/forwardRule/isActive", json!(false)),
        ("/data/port/forwardRule/method", json!("GOST")),
        ("/data/port/forwardRule/config/type", json!("tcp")),
        ("/data/port/forwardRule/config/remote_port", json!(65536)),
        ("/data/port/forwardRule/config/remote_port", json!(25)),
        (
            "/data/port/forwardRule/config/remote_address",
            json!("::ffff:169.254.169.254"),
        ),
    ] {
        rejected(ImportFormat::Aurora, &changed(AURORA, pointer, value));
    }
    for text in [
        AURORA.replace("\"externalNum\": null,", ""),
        AURORA.replace("\"type\":", "\"secret\": true, \"type\":"),
        AURORA.replace("\"data\":", "\"errors\":[\"secret\"],\"data\":"),
        changed(AURORA, "/data/port/config", json!({"secret":42})),
    ] {
        unsupported(ImportFormat::Aurora, &text);
    }
}

#[test]
fn nyanpass_json_lines_only_allows_three_fields_and_fixed_single_destinations() {
    let format = ImportFormat::Nyanpass;
    for doc in [
        NY.replace("18080", "\"18080\""),
        NY.replace("18080", "18080.5"),
        NY.replace("\"dest\":", "\"tls\":{},\"dest\":"),
        NY.replace("\"dest\":", "\"targets\":"),
        NY.replace(
            "],\"listen_port\"",
            "],\"token\":\"secret\",\"listen_port\"",
        ),
        NY.replace('\n', ""),
    ] {
        unsupported(format, &doc);
    }
    let line = NY.lines().next().expect("first");
    for doc in [
        line.replace("18080", "0"),
        line.replace("18080", "-1"),
        line.replace("18080", "65536"),
        line.replace("example.org:443", "secret.net:25"),
        line.replace("example.org:443", "[::1]:443"),
        line.replace("example.org:443", "a:443\",\"b:443"),
        line.replace("example.org:443", "a:443,b:443"),
        line.replace("web", "secret\\u2028host"),
    ] {
        rejected(format, &doc);
    }
    let too_many = format!("{line}\n").repeat(MAX_IMPORT_ITEMS + 1);
    let err = parse_import(format, too_many.as_bytes(), &context()).expect_err("cap");
    assert_eq!(err.into_api_error().params["reason_code"], "too_many_items");
}

#[test]
fn flvx_and_aurora_use_the_effective_protocol_for_domain_targets() {
    let aurora = AURORA.replace("1.1.1.1", "example.org");
    for (wire, protocol) in [("UDP", Protocol::Udp), ("ALL", Protocol::TcpUdp)] {
        let selected = ImportContext {
            default_protocol: protocol,
            ..context()
        };
        let tcp = context();
        let doc = aurora.replace("ALL", wire);
        for (format, source, ctx) in [
            (ImportFormat::Flux, FLVX, &selected),
            (ImportFormat::Aurora, doc.as_str(), &tcp),
        ] {
            let out = parse_import(format, source.as_bytes(), ctx).expect("domain");
            assert_eq!(out.report.rejected, 1);
            let error = out.report.items[0].error.as_ref().expect("reason");
            assert_eq!(error.params["reason_code"], "udp_target_requires_ip");
            assert!(out.into_batch_request().items.is_empty());
        }
        let tcp_doc = aurora.replace("ALL", "TCP");
        let out = parse_import(ImportFormat::Aurora, tcp_doc.as_bytes(), &selected).expect("TCP");
        assert_eq!(out.items[0].protocol, Protocol::Tcp);
        assert_eq!(out.items[0].targets[0].host, "example.org");
        let ipv6 = doc.replace("example.org", "2606:4700:4700::1111");
        let out = parse_import(ImportFormat::Aurora, ipv6.as_bytes(), &tcp).expect("IPv6");
        assert_eq!(out.items[0].protocol, protocol);
        assert_eq!(out.items[0].targets[0].host, "2606:4700:4700::1111");
    }
}

#[test]
fn nyanpass_arrays_are_distinct_bounded_and_report_the_source_index() {
    let old = ImportFormat::NyanpassLegacy;
    let new = ImportFormat::Nyanpass;
    let legacy = include_str!("import_structured/nyanpass_legacy.json");
    let current = include_str!("import_structured/nyanpass.json");
    let ctx = context();
    unsupported(old, current);
    unsupported(new, legacy);
    for (format, doc, equivalent) in [
        (
            old,
            legacy,
            "web#18080#example.org#443\nDNS#18081#dns.example.org#53",
        ),
        (new, current, NY),
    ] {
        let preview = parse_import(format, doc.as_bytes(), &ctx).unwrap();
        let reference = parse_import(format, equivalent.as_bytes(), &ctx).unwrap();
        assert_eq!(preview.report.accepted, 2);
        assert_eq!(
            serde_json::to_value(preview.items).unwrap(),
            serde_json::to_value(reference.items).unwrap()
        );
        let bad = doc.replace("18080", "0");
        let preview = parse_import(format, bad.as_bytes(), &ctx).unwrap();
        assert_eq!(preview.report.rejected, 1);
        assert_eq!(
            preview.items[0].metadata.as_ref().unwrap()["source_index"],
            1
        );
        for invalid in [
            "[]".to_owned(),
            r#"[["secret",1,"a",2]]"#.to_owned(),
            doc.replacen('{', r#"{"token":"secret","#, 1),
            doc.replacen('{', r#"{"name":"secret","#, 1),
            doc.replace("18080", r#""18080""#),
        ] {
            unsupported(format, &invalid);
        }
        let first: Value = serde_json::from_str(doc).unwrap();
        let many = serde_json::to_vec(&vec![&first[0]; MAX_IMPORT_ITEMS + 1]).unwrap();
        let error = parse_import(format, &many, &ctx)
            .unwrap_err()
            .into_api_error();
        assert_eq!(error.params["reason_code"], "too_many_items");
    }
}
