//! Synthetic records from the Flux-Panel and FLVX clipboard serializers
//! linked by `importer::flux`, and the single-target template documented at
//! <https://nyanpass.pages.dev/reference/forward_rule/>. There is no
//! associated account, panel export, or live network dependency.

use relvo_panel_core::dto::{PortMapMode, Protocol};
use relvo_panel_core::importer::{
    ImportContext, ImportFormat, ImportParseError, MAX_IMPORT_BYTES, MAX_IMPORT_ITEMS,
    UNSUPPORTED_FORMAT_CODE, detect_format, parse_import, parse_import_reader,
};
use uuid::Uuid;

const FLUX: ImportFormat = ImportFormat::Flux;
const LEGACY: ImportFormat = ImportFormat::NyanpassLegacy;
const FIXTURES: [(ImportFormat, &str); 2] = [
    (FLUX, include_str!("import_templates/flux.txt")),
    (LEGACY, include_str!("import_templates/nyanpass_legacy.txt")),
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

#[test]
fn templates_build_direct_batch_items_with_context_and_file_warning() {
    let ctx = context();
    for (fmt, text) in FIXTURES {
        assert_eq!(detect_format(text.as_bytes()), None);
        assert_eq!(ImportFormat::from_id(fmt.id()), Some(fmt));
        let document = format!("\u{feff}{}", text.replace('\n', "\r\n"));
        let out = parse_import_reader(fmt, document.as_bytes(), &ctx).expect("supported");
        assert_eq!(out.format, fmt);
        assert_eq!(out.report.total, 2);
        assert_eq!(out.report.accepted, 2);
        assert_eq!(out.report.rejected, 0);
        assert_eq!(out.report.warnings.len(), 1);
        let warning = &out.report.warnings[0];
        assert_eq!(warning.code, "direct_template");
        assert_eq!(warning.field, "format");
        for omitted in ["IDs", "bind", "tunnel", "status", "policies", "limits"] {
            assert!(warning.message.contains(omitted));
        }
        for (index, item) in out.items.iter().enumerate() {
            assert_eq!(item.workspace_id, ctx.workspace_id);
            assert_eq!(item.ingress_group_id, ctx.ingress_group_id);
            assert_eq!(item.pinned_ingress_node_id, ctx.pinned_ingress_node_id);
            assert_eq!(item.protocol, Protocol::Tcp);
            assert_eq!(item.port_map_mode, PortMapMode::OneToOne);
            assert!(item.hops.is_empty());
            assert!(item.listen_ip_override.is_none());
            assert_eq!(item.targets.len(), 1);
            assert!(!item.targets[0].allow_private_lan);
            assert!(item.traffic_limit_bytes.is_none());
            assert!(item.bandwidth_up_bps.is_none());
            assert!(item.bandwidth_down_bps.is_none());
            assert_eq!(item.external_ref, out.report.items[index].external_ref);
            let key = item.external_ref.as_ref().expect("generated reference");
            assert!(key.starts_with(fmt.id()));
            assert!(!key.contains(&item.remark));
            let metadata = item.metadata.as_ref().expect("source");
            assert_eq!(metadata["source_format"], fmt.id());
            assert_eq!(metadata["source_index"], index);
        }
        let batch = out.into_batch_request();
        assert_eq!(batch.items.len(), 2);
        let web = &batch.items[0];
        assert_eq!(web.remark, "Web 入口");
        assert_eq!(web.matcher_value, "18080");
        assert_eq!(web.listen_port_start, 18080);
        assert_eq!(web.listen_port_end, 18080);
        assert_eq!(web.targets[0].host, "edge.example.org");
        assert_eq!(web.targets[0].port, 443);
        let dns = &batch.items[1];
        assert_eq!(dns.remark, "DNS");
        assert_eq!(dns.listen_port_start, 18081);
        assert_eq!(dns.targets[0].host, "2606:4700:4700::1111");
        assert_eq!(dns.targets[0].port, 53);
    }
}

#[test]
fn listener_identity_is_independent_of_names_and_order() {
    let ctx = context();
    for (fmt, text) in FIXTURES {
        let first = parse_import(fmt, text.as_bytes(), &ctx).expect("initial");
        let reversed = text
            .lines()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
            .replace("DNS", "Web 入口");
        let same = parse_import(fmt, reversed.as_bytes(), &ctx).expect("reordered");
        assert_eq!(same.report.accepted, 2);
        assert_eq!(first.items[0].external_ref, same.items[1].external_ref);
        assert_eq!(first.items[1].external_ref, same.items[0].external_ref);
        let udp = ImportContext {
            default_protocol: Protocol::Udp,
            ..ctx
        };
        let changed = parse_import(fmt, text.as_bytes(), &udp).expect("UDP");
        assert_eq!(changed.report.rejected, 1);
        assert_eq!(changed.items[0].remark, "DNS");
        assert_ne!(first.items[1].external_ref, changed.items[0].external_ref);
        let duplicate = text.replace("18081", "18080");
        let out = parse_import(fmt, duplicate.as_bytes(), &ctx).expect("duplicate");
        assert_eq!(out.report.accepted, 1);
        assert_eq!(out.report.rejected, 1);
        assert_eq!(out.items[0].remark, "Web 入口");
        let error = out.report.items[1].error.as_ref().expect("rejected");
        assert_eq!(error.params["reason_code"], "duplicate_item");
    }
}

#[test]
fn malformed_rows_cannot_inject_an_extra_target_protocol_or_limit() {
    for (fmt, cases) in [
        (
            FLUX,
            &[
                "example.org:443|secret|",
                "example.org:443|secret",
                "example.org:443|secret|0",
                "example.org:443|secret|+1",
                "example.org:443|secret|1|udp",
                "example.org:443|secret|80-81",
                "example.org:443|secret|65536",
                "example.org:443|secret|12x",
                "example.org:443||8080",
                "example.org:443|secret\rkey|8080",
                "a.example:123,b.example:443|secret|8080",
                "example.org:25|secret|8080",
                "example.org:+80|secret|8080",
                "example.org:0|secret|8080",
                "example.org:65536|secret|8080",
                "https://example.org:443|secret|8080",
                "[example.org]:443|secret|8080",
                "2001:db8::1:443|secret|8080",
                ":443|secret|8080",
                "secret#8080#example.org#443",
            ][..],
        ),
        (
            LEGACY,
            &[
                "secret##example.org#443",
                "secret#0#example.org#443",
                "secret#-1#example.org#443",
                "secret# 1#example.org#443",
                "secret#65536#example.org#443",
                "secret#8080#example.org#443#10Mbps",
                "secret#8080#example.org",
                "secret#8080##443",
                "secret#8080#example.org#0",
                "secret#8080#example.org#+443",
                "secret#8080#example.org#65536",
                "secret#8080#example.org#25",
                "secret#8080#a.example,b.example#80",
                "secret#8080#example.org:123#80",
                "secret\u{2028}injected#8080#example.org#80",
                " #8080#example.org#80",
                "example.org:443|secret|8080",
            ][..],
        ),
    ] {
        let out = parse_import(fmt, cases.join("\n").as_bytes(), &context()).expect("report");
        assert_eq!(out.report.rejected, cases.len(), "{fmt:?}");
        assert!(out.items.is_empty());
        for (index, row) in out.report.items.iter().enumerate() {
            assert_eq!(row.index, index);
            assert!(!row.ok);
            assert!(row.external_ref.is_none());
            assert!(row.error.is_some());
        }
        let report = serde_json::to_string(&out.report).expect("serialize");
        assert!(!report.contains("secret"));
        assert!(!report.contains("example.org"));
    }
}

#[test]
fn private_lan_is_an_explicit_ceiling_and_metadata_stays_blocked() {
    let ctx = context();
    for (fmt, text) in [
        (
            FLUX,
            "10.0.0.20:443|lan|1\n[::ffff:169.254.169.254]:80|meta|2\nexample.org:80|web|65535",
        ),
        (
            LEGACY,
            "lan#1#10.0.0.20#443\nmeta#2#::ffff:169.254.169.254#80\nweb#65535#example.org#80",
        ),
    ] {
        let default = parse_import(fmt, text.as_bytes(), &ctx).expect("report");
        assert_eq!(default.report.rejected, 2);
        let lan = ImportContext {
            allow_private_lan: true,
            ..ctx
        };
        let out = parse_import(fmt, text.as_bytes(), &lan).expect("report");
        assert_eq!(out.report.rejected, 1);
        assert_eq!(out.report.accepted, 2);
        assert!(out.items[0].targets[0].allow_private_lan);
        assert!(!out.items[1].targets[0].allow_private_lan);
        assert_eq!(out.items[1].listen_port_start, 65535);
        let error = out.report.items[1].error.as_ref().expect("metadata");
        assert_eq!(error.params["reason_code"], "ssrf_blocked");
    }
}

#[test]
fn templates_reject_unrecognized_json_exports() {
    for fmt in [FLUX, LEGACY, ImportFormat::Nyanpass, ImportFormat::Aurora] {
        for doc in [
            r#"{"name":"not a template","listen_port":80}"#,
            r#"[{"remote":"[::1]:443|secret|123"}]"#,
            "\u{feff}  {}\n{}",
        ] {
            let err = parse_import(fmt, doc.as_bytes(), &context()).expect_err("unsupported");
            assert!(matches!(err, ImportParseError::Unsupported(item)
                if item.code == UNSUPPORTED_FORMAT_CODE && item.format == fmt));
        }
    }
}

#[test]
fn bounds_include_failed_rows_and_reader_input() {
    let ctx = context();
    for fmt in [FLUX, LEGACY] {
        for (bytes, reason) in [
            (b"  \r\n".to_vec(), "parse_error"),
            (vec![0xff], "invalid_encoding"),
            (vec![b'x'; MAX_IMPORT_BYTES + 1], "import_too_large"),
            (
                "bad\n".repeat(MAX_IMPORT_ITEMS + 1).into_bytes(),
                "too_many_items",
            ),
        ] {
            let err = parse_import_reader(fmt, bytes.as_slice(), &ctx).expect_err("file error");
            assert_eq!(err.into_api_error().params["reason_code"], reason);
        }
        let at_limit = "bad\n".repeat(MAX_IMPORT_ITEMS);
        let out = parse_import(fmt, at_limit.as_bytes(), &ctx).expect("cap");
        assert_eq!(out.report.rejected, MAX_IMPORT_ITEMS);
    }
}

#[test]
fn direct_udp_rejects_hostnames_before_reserving_ports_or_building_a_batch() {
    for protocol in [Protocol::Udp, Protocol::TcpUdp] {
        let ctx = ImportContext {
            default_protocol: protocol,
            ..context()
        };
        for (format, source) in [
            (FLUX, "hidden.example:443|hidden|8080\n1.1.1.1:443|web|8080"),
            (
                LEGACY,
                "hidden#8080#hidden.example#443\nweb#8080#1.1.1.1#443",
            ),
            (
                ImportFormat::Nyanpass,
                r#"{"dest":["hidden.example:443"],"listen_port":8080,"name":"hidden"}
{"dest":["1.1.1.1:443"],"listen_port":8080,"name":"web"}"#,
            ),
            (
                ImportFormat::GenericJson,
                r#"[{"target_host":"hidden.example","target_port":443,"listen_port":8080},{"target_host":"1.1.1.1","target_port":443,"listen_port":8080}]"#,
            ),
            (
                ImportFormat::GenericCsv,
                "target_host,target_port,listen_port\nhidden.example,443,8080\n1.1.1.1,443,8080",
            ),
            (
                ImportFormat::Realm,
                "[[endpoints]]\nlisten = '0.0.0.0:8080'\nremote = 'hidden.example:443'\n[[endpoints]]\nlisten = '0.0.0.0:8080'\nremote = '1.1.1.1:443'",
            ),
        ] {
            let out = parse_import(format, source.as_bytes(), &ctx).expect("preview");
            assert_eq!(
                (out.report.rejected, out.report.accepted),
                (1, 1),
                "{format:?}"
            );
            let first = &out.report.items[0];
            assert_eq!(
                first.error.as_ref().expect("domain").params["reason_code"],
                "udp_target_requires_ip"
            );
            assert!(first.external_ref.is_none());
            assert!(
                !serde_json::to_string(&out)
                    .expect("response")
                    .contains("hidden")
            );
            let batch = out.into_batch_request();
            assert_eq!(batch.items.len(), 1);
            let route = &batch.items[0];
            assert_eq!(route.protocol, protocol);
            assert_eq!(route.targets[0].host, "1.1.1.1");
            assert_eq!(route.metadata.as_ref().expect("source")["source_index"], 1);
        }
    }
}

#[test]
fn source_protocol_overrides_are_validated_even_with_a_tcp_default() {
    for (format, source) in [
        (
            ImportFormat::GenericJson,
            r#"[{"target_host":"hidden.example","target_port":443,"listen_port":8080,"protocol":"tcp_udp"}]"#,
        ),
        (
            ImportFormat::GostV3,
            r#"services:
  - name: hidden
    addr: ":8080"
    listener: {type: udp}
    handler: {type: udp}
    forwarder:
      nodes:
        - addr: "hidden.example:443"
"#,
        ),
    ] {
        let out = parse_import(format, source.as_bytes(), &context()).expect("preview");
        assert_eq!(
            out.report.items[0].error.as_ref().expect("domain").params["reason_code"],
            "udp_target_requires_ip"
        );
        assert!(out.into_batch_request().items.is_empty());
    }
}
